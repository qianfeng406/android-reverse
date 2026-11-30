# D0–D7 使用说明

## V2 完整运行

从工具目录运行以下命令。Windows 主机需能运行项目 Python、ADB、SSH 和 SCP。实时夹具使用已安装 Frida 的 Kali、已授权的 Android 设备、可连接的 Frida 隧道，以及已部署的测试库和 runner。静态输入为同一 ELF 的反汇编文本。额外启用教学样本路径对照时，Python 还需安装 Unicorn 和 pyelftools。

实验配置示例。文件路径相对于此 JSON。设备上的 `device_runner` 接受库路径和一个整数输入，每次调用输出一行 `RESULT: N`。采集用的 runner 另由夹具配置指定，启动后等待探针就绪。

```json
{
  "function": "route_score",
  "module": "libroute_fla.so",
  "binary": "build/libroute_fla.so",
  "disasm": "build/route_fla.disasm.txt",
  "d1": "captures/d1.jsonl",
  "fixture_capture": "capture-route.json",
  "runner_spec": "runner.json",
  "device_runner": "/data/local/tmp/route_runner",
  "fixture_path_check": true,
  "quality_targets": {"max_reachable_state_slot_writes": 0}
}
```

`runner.json` 在设备模式下可写为 `{"inputs":[0,1,-5,127],"timeout":15}`。填入实验所需的全部输入。修复副本与原件均以哈希命名上传，驱动器核对设备端字节。需要核对 runner 实测副作用时，增加 `observable_fields` 并由 runner 输出相应字段。[夹具配置示例](tasks/fixture_capture.example.json) · [采集限制与定点用法](tasks/V2_CAPTURE.md) · [质检门槛](tasks/V2_GATES.md)

```powershell
python pipeline_v2.py experiment.json --output work/run-01 --collect-fixture --use-model
python cli.py stage --from-stage 7 --output work/run-01
```

第一条命令在 D0 固定输入后采集 D1，D2 根据图索引发出 D3 计划，再用新调用采值。D4 推导后继，D5 生成补丁计划，D6 核对副本及行为，D7 审阅冻结候选。第二条命令只核对交付产物和审阅绑定关系。进程返回 0 表示达成交付条件，返回 2 时查看 `attempt.json` 的最后一条事件及对应的反馈或质检报告。

**接入自己的采集环境**时可提供已有 D1，在第一条命令结束后取 `compiled_probe_plan.json`。按相同模块、函数和计划采集 D3，再执行第二条。需要脚本诊断或在线终审的运行加 `--use-model`。

```powershell
python pipeline_v2.py experiment.json --output work/run-02
python pipeline_v2.py experiment.json --output work/run-02 --d3 captures/d3.jsonl --use-model
```

| 要检查的内容 | 查看或执行 |
| --- | --- |
| 冻结的 D1 版本、完整调用数、图与首次新增边 | `indexed_trace.json`、`graph_summary.json`；按地址或事件序号查询见[索引接口](tasks/V2_INDEX.md) |
| 某个条件是否已有同次调用的值与路径 | `probe_reuse.py`，按来源、位点、角色和字段查询 |
| 哪些后继有证据，哪些还需补采 | `transition_rules.json`、`unresolved_rules.json`、`v2_issue_feedback.json`（出现问题时生成） |
| 实际改动、原件和副本的可观察差异 | `patch_plan.json`、`repaired.so`、`verification_report.json`，可选 `v2_path_check.json` |
| 最终状态、模型来源与花费 | `v2_quality_report.json` 中的 `status` 和 `model`，历次调度见 `attempt.json` |

同一配置和目录可续跑。正常续跑使用已封存的 D1 版本，`--verify-shard` 额外逐字节校验分片。已有有效 D3 产物时可直接续做后续阶段。更换二进制或实验契约时选新目录。启用教学夹具时，D3 缺证可由调度器另开一轮补采，默认最多一次，可用 `--max-recollections 0..3` 调整。每轮证据单独归档。新增执行语义须经过实现和回归才可参与证明。

## 当前工具能做什么

D0/D1 可为一个 **ARM64 ELF `.so` 中的已知函数**建立静态指令与 CFG，采集该函数一次调用期间执行线程的 Stalker block/call/ret 事件，并将多次运行归一化到同一二进制偏移。D2 根据图和状态读写提出分发结构候选。D3 编译定点探针计划并归一化同轮采集；D4 依据静态指令推导转移并核对观测。D5 对可证明安全的直接边生成补丁计划；D6 在副本上实施、重建 CFG，并用指定 runner 做行为差分。

**安装了 APK 并不等于可以直接运行本工具 trace。** 当前采集器需要：

| 条件 | 当前要求 |
| --- | --- |
| 进程 | 应用已启动，已知 PID，Frida host 能连接该进程 |
| 目标库 | 目标 `.so` 已加载；提供模块名及本地同版本 `.so` 文件 |
| 目标函数 | D1 和 D3 可按导出符号 `--symbol` 或已知入口 `--offset` 加字节数 `--function-size` 附加 |
| 静态导出 | 提供覆盖完整函数的同版 `llvm-objdump` 风格文本。D0 可按带大小的函数符号导出，也可按下文的 RVA 和长度导出 |
| 采集时机 | 先附加并加载脚本，再触发目标函数调用；当前脚本不会替应用主动调用函数 |
| 参数与返回 | 首版把第一个参数和返回值按有符号 32 位整数记录，适合 `lesson_score(int32_t)`；其他签名需要扩展采集策略 |
| 调用结构 | 同一线程的目标函数递归/嵌套调用会报错；跨线程调用按线程和调用 ID 区分 |

每次采集从函数入口持续到该次调用返回。D1 可用 `--range-start` 和 `--range-end` 将记录的块起点限定在模块相对的左闭右开区间。越界时采集器会记录边界事件，并保留调用和返回事件。采集前请核对本地与设备 SO 的 SHA-256。

### D0 按 RVA 接入无符号函数

从 IDA 取得函数入口的模块相对偏移（RVA）和完整字节数。在 `pipeline_v2.py` 的实验 JSON 中保留 `function` 作为显示名，加入 `"function_rva": "0x3cf38"` 和 `"function_size": 212`。两个字段须成对填写，接受十进制整数或十六进制字符串。修改范围后应使用新的实验输出目录。

也可以从工具目录单独执行 D0：

```powershell
python cli.py init --binary libtarget.so --output work/target
python cli.py static --binary libtarget.so --disasm function.disasm.txt --function sub_3CF38 --function-rva 0x3cf38 --function-size 0xd4 --output work/target
```

RVA 模式适用于最低加载段虚地址为零的小端 AArch64 ELF64 共享对象。范围须四字节对齐，完全落在有文件内容的可执行加载段内。D0 以带大小的函数符号确认边界。缺少符号时，要求 `.eh_frame` 中有唯一且精确覆盖该范围的展开记录（FDE）。反汇编须逐条覆盖全范围，脚本核对助记符以及文本中附带的机器码，并从 ELF 解码实际操作数。

检查 `instruction_table.json` 或 `static_cfg.json` 的 `data.function_range` 可看到起止 RVA、边界来源和机器码摘要。缺少边界证据时 D0 会报告原因。用同一范围采集 D1 时，将下文命令中的 `--symbol target_function` 替换为 `--offset 0x3cf38 --function-size 0xd4`，需要限制块记录时再加 `--range-start 0x3cf38 --range-end 0x3d00c`。

## 离线运行与验收

在 `reverce` 目录准备 Python 3.8+，安装 `tomli`、`pyelftools`、`capstone`。仓库内 `tests/fixtures/lesson_score` 保存自编译 demo 样本、同版本反汇编、旧 trace 和源码，便于干净克隆后重复运行：

```powershell
python -m pip install tomli pyelftools capstone
python deobfuscation-tool/cli.py init --binary deobfuscation-tool/tests/fixtures/lesson_score/libflatten_fla_android.so --output deobfuscation-tool/work/lesson
python deobfuscation-tool/cli.py static --binary deobfuscation-tool/tests/fixtures/lesson_score/libflatten_fla_android.so --disasm deobfuscation-tool/tests/fixtures/lesson_score/lesson_score_trace_disasm.txt --function lesson_score --output deobfuscation-tool/work/lesson
python deobfuscation-tool/cli.py import-legacy --binary deobfuscation-tool/tests/fixtures/lesson_score/libflatten_fla_android.so --log deobfuscation-tool/tests/fixtures/lesson_score/lesson_score_trace_raw.log --output deobfuscation-tool/work/lesson
python deobfuscation-tool/cli.py stage --output deobfuscation-tool/work/lesson --from-stage 1
python deobfuscation-tool/cli.py discover --output deobfuscation-tool/work/lesson
python deobfuscation-tool/cli.py stage --output deobfuscation-tool/work/lesson --from-stage 2
python -m unittest discover -s deobfuscation-tool -p 'test_*.py' -v
```

成功后输出目录包含 `binary_manifest.json`、`instruction_table.json`、`static_cfg.json`、`raw_trace.json`、`structure_candidates.json`、`probe_plan.json` 和 `observed_graph.dot`。安装 Graphviz 后可用 `dot -Tsvg deobfuscation-tool/work/lesson/observed_graph.dot -o deobfuscation-tool/work/lesson/observed_graph.svg` 查看图；虚线只代表相邻观察事件，不代表已证明的直接 CFG 边。`stage --from-stage 2` 只验证 D2 保存的产物，不会自动运行 D3。旧 trace 缺少的线程、调用和块终点字段保持缺失标记。

## D2 结构发现

`discover` 默认选择 `shared_return_comparison_chain_v1`，在同一份 D0/D1 上检查共享回流比较链的栈槽与寄存器两种载体。原有七个 `--rules` 开关继续控制证据类别。选择器决定运行哪些完整配方。

| 操作 | 参数 |
| --- | --- |
| 默认检查两种载体 | 使用普通 `pipeline_v2.py` 或 `cli.py discover` 命令 |
| 只启用栈槽配方 | 实验 JSON 填写 `"d2_strategy": "stack_comparison_chain_v1"`，或给流水线加 `--d2-strategy stack_comparison_chain_v1` |
| 只启用寄存器配方 | 实验 JSON 填写 `"d2_strategy": "register_comparison_chain_v1"` |
| 单独回放 D2 | 给 `cli.py discover` 加 `--strategy` 与所选配方名。切换实验配置时使用独立输出目录 |

在 `structure_candidates.json` 中先看 `selected_candidate`，再看 `d2_composition.bindings` 的入口、载体和 A–F 角色。六个角色依次对应区域、载体、来源写入、路由消费、执行佐证和反例检查。同一寄存器可能先保存业务数据、再保存状态，使用 `writer_points` 中的写入位置与 `comparison_points` 中的消费位置区分。图中的相邻观察事件只代表执行顺序，实际跳转仍须核对静态 CFG。

在 V2 流水线上，`--use-model` 允许对有证据的未解释路由或会改变采点的歧义进行诊断。核对 `v2_issue_feedback.json` 的 `root_cause`、`action`、`model.status` 和在线调用数。D2 接受候选后，D3 根据载体编译探针，D4 为栈槽或寄存器选择对应的静态推导策略。寄存器首版支持每个写入来源都能确定唯一常量和直接比较路径的情形。

可选运行 `python deobfuscation-tool/cli.py discover --output deobfuscation-tool/work/lesson --use-model`，使用本机 Codex CLI 按 `config/default.toml` 发起独立的只读结构提案；长任务可追加 `--model-timeout 240`。提案经引用和函数范围校验后保存为 `model_proposal.json`。模型可在 `checks_requested` 中列出 `rule:<规则名>` 来选择可选规则；图、复现与状态证据所需的五条核心规则始终执行，最终产物记录实际规则。模型不能直接修改 CFG 或探针地址；不加开关时完全离线运行。Codex 退出、超时或输出不合格式会明确失败。在线调用需要本机 CLI 可用及其登录状态；回归测试使用模拟子进程，不依赖实时模型输出。

## 对正在运行的应用采集

1. 从目标 APK 或设备取得与运行版本一致的 ARM64 `.so`，确定导出函数名或入口 RVA 与长度，准备完整反汇编文本。对照本地和设备文件的 SHA-256。
2. 启动应用，取得 PID；确认目标库已经加载。启动可连接的 Frida server，或使用环境已有的 Frida 连接方式。在 host 上安装与 server 兼容的 `frida` Python 包。
3. 在目标函数**下一次调用之前**启动采集命令。这里的 `--device` 是 Frida host 可到达的 server 地址，`--run-id` 是本次采集的唯一标识：

```powershell
python deobfuscation-tool/host_collect.py --device 127.0.0.1:27042 --pid 1234 --script deobfuscation-tool/collect.js --module libtarget.so --symbol target_function --run-id capture-1 --output deobfuscation-tool/work/capture-1.jsonl
```

4. 操作应用触发函数。函数调用完成后，结束采集进程；只导入包含完整 `enter → events → leave` 的采集文件。先用目标 `.so` 执行 `init` 和 `static`，再导入：

```powershell
python deobfuscation-tool/cli.py import-capture --binary path/to/libtarget.so --module libtarget.so --capture deobfuscation-tool/work/capture-1.jsonl --output deobfuscation-tool/work/target
python deobfuscation-tool/cli.py stage --output deobfuscation-tool/work/target --from-stage 1
```

同一二进制的新采集使用新的 `--run-id`，导入时加 `--merge`。工具拒绝重复 run ID、缺失或乱序事件、跨调用事件，以及不匹配的本地二进制产物。采集错误会写入 JSONL；导入遇到错误记录时失败。

## D3 定点采集与 D4 转移推导

先完成上面的 D0–D2 命令。`plan-probes` 从已选结构候选、指令和 CFG 自动补齐入口及状态写入点，写入 `compiled_probe_plan.json`。目标进程加载同版 SO 后，采集器按导出符号或入口 RVA 与长度附加。采集器就绪后再触发函数调用。

```powershell
python deobfuscation-tool/cli.py plan-probes --output deobfuscation-tool/work/lesson
python deobfuscation-tool/host_probe.py --device 127.0.0.1:27042 --pid 1234 --script deobfuscation-tool/collect_probes.js --plan deobfuscation-tool/work/lesson/compiled_probe_plan.json --module libflatten_fla_android.so --symbol lesson_score --run-id probe-1 --output deobfuscation-tool/work/probe-1.jsonl
```

`--pid` 是运行中进程的 PID，`--device` 是 Frida host 可达的 server 地址。`--module` 对应已加载的库，无导出符号时可用 `--offset` 和 `--function-size` 指定入口和范围。`--run-id` 标识这一轮采集，`--output` 使用新的 JSONL 路径。采集受调用数、事件数、数据量和时间预算约束。采集结束后再运行：

```powershell
python deobfuscation-tool/cli.py import-probes --capture deobfuscation-tool/work/probe-1.jsonl --output deobfuscation-tool/work/lesson
python deobfuscation-tool/cli.py stage --output deobfuscation-tool/work/lesson --from-stage 3
python deobfuscation-tool/cli.py infer --output deobfuscation-tool/work/lesson
python deobfuscation-tool/cli.py stage --output deobfuscation-tool/work/lesson --from-stage 4
```

产物是 `transition_observations.json`、`transition_rules.json` 和 `unresolved_rules.json`。原始 JSONL 留在采集路径，归一化产物保存其路径和 SHA-256；转移观测按运行、线程、调用及来源块出现序号配对，并要求探针事件发生在该次来源块与下个块事件之间。`router_observations` 保留分发读取事件，`route.dispatch_reads` 将其关联到转移；D4 遇到读取值与写入值冲突会标记 `contradicted`。`quality` 标明缺失或歧义。

按 `compiled_probe_plan.json` 中的 `strategy` 读取结果。

| 策略 | D3 在哪里采值 | 下一步 |
| --- | --- | --- |
| `stack_slot_v1` | `SP/X29` 栈槽的 `STR/STUR` 写与 `LDR/LDUR` 读 | D4 推导条件、分发路径和目标，再交 D5 核查副作用 |
| `register_v1` | 到达分发器的最后一次寄存器定义执行后采值，每条选中比较执行前采寄存器操作数 | D4 核对原始采集、静态状态写入和逐块路由。检查 `transition_rules.json` 的 `writer_path`、`comparison_facts`（位于 alternative 内）及 `route_path`，再由 D5 审计可改写的边 |

查看一条寄存器观测时，从 `origin.source_block` 开始，依次看 `transfer.site/value`、`route.dispatch_reads` 和 `route.eventual_target`。最后一项可能是跳板。日志保留了落点对应的块事件，可返回原始采集逐条核对。查询单个来源时，在上面的 `host_probe.py` 命令追加 `--structure <structure_candidates.json> --window-source <来源块RVA>`，并使用新运行标识和输出路径。覆盖范围与实际样例见[寄存器状态采集](D3_REGISTER_ACCEPTANCE.md)。

若反馈为 `entry_write_unobserved`，先检查首个模块块事件是否已越过入口写指令。自有测试 runner 可导出一个单次调用目标的包装函数，在 `host_probe.py` 命令上加 `--runner-wrapper-symbol <包装函数导出名>`。保留目标库、目标符号或 RVA 及原计划。包装函数须在主程序中导出、在同一线程用 `BL/BLR` 调用目标一次、传入同一首个 32 位整数参数并原样返回其 32 位结果。将直接调用放在可测的包装函数序言之后。入口探针此时挂在包装函数上，原目标第一条指令也能采样。原始 `enter.runner_wrapper` 记录实际模块和导出名。调用次数、控制流或参数/返回值不符时，该次记录会被标记为截断。

计划中的 `unsupported` 列出无法采样的来源。D4 栈槽规则中的 `route_path` 供 D5 审计将跳过的指令。`static_proven` 表示在支持的指令语义与 D2 候选区域内完成了静态推导，`observed_and_static_proven` 还表示本轮观测与之吻合。

### 寄存器样本的 D5–D7

已备好原 ELF、静态列表、D1、同一计划的 D3 原始文件及行为 runner 后，从工具目录执行以下命令。保留 D3 原文件，D4 会核验哈希并重放事件。

```powershell
python pipeline_v2.py experiment.json --output work/register-case --d3 captures/full.jsonl --verify-shard --use-model
python cli.py stage --from-stage 7 --output work/register-case
```

当目标是显式 RVA 和长度界定的独立叶函数，且 ABI 为 `void f(uint32_t, uint8_t *out)` 时，可附加下面的实验配置。D6 对声明的缓冲区逐次核对访问顺序、偏移、宽度和值，检查栈与保留寄存器，并将报告交给 D7。真实设备 runner 仍需输出 `OBSERVABLES` 中的 `output`。整数返回函数可使用常规 `RESULT` 差分。该缓冲区验证器的范围、补丁样例和适用边界见[寄存器比较链验收](REGISTER_REPAIR.md)。

```json
{
  "buffer_path_check": {"size": 4},
  "quality_targets": {
    "runner_profile": "device",
    "required_observable_fields": ["output"],
    "require_path_check": true
  }
}
```

需要模型辅助审查时，指定一条已生成规则：

```powershell
python deobfuscation-tool/cli.py review-rules --output deobfuscation-tool/work/lesson --source 0x17e0 --use-model --model-timeout 240
```

该命令按 `config/default.toml` 启动独立、只读的 Codex CLI 任务，将该规则的指令切片和有限条观测提交给模型。模型的意见保存在 `rule_reviews.json`，可报告疑点和建议补采的指令地址；它不修改 `transition_rules.json`，也不充当静态证明。离线重放用 `--saved path/to/review.json` 替代 `--use-model`，保存文件须含与当前请求完全相同的 `request` 和已核查证据引用的 `proposal`。不同来源重复执行会在 `rule_reviews.json` 中累计，D4 规则变化时旧审查自动失效。

### 按需模型诊断

`discover`、`plan-probes`、`infer`、`plan-patch`、`verify-patch` 均可追加 `--model-policy on_blocker`。默认 `off` 不调用模型。启用后，脚本先执行原本的确定性阶段；仅在 D2 无候选/候选并列、D3 探针策略不支持、D4 规则未解、D5 补丁语义未解或 D6 真实行为差异等条件下，才调用配置中的只读 `codex exec`。采集丢事件、设备离线、哈希过期和旧字节不符不交给模型猜测。触发规则见 [模型介入设计核查](MODEL_INTERVENTION_DESIGN.md)。例如：

```powershell
python deobfuscation-tool/cli.py infer --output deobfuscation-tool/work/lesson --model-policy on_blocker --model-timeout 240
```

诊断保存到 `model_diagnostic_reviews.json`，包含请求、提案或调用错误；已成功的相同请求按哈希复用。离线测试可加 `--model-saved path/to/saved.json`，文件须包含与本次阻塞完全一致的 `request` 和经校验的 `proposal`。模型只建议已登记规则、请求列出的探针地址或新策略开发方向；它不改变 `transition_rules`、`patch_plan`、修复 `.so` 或 `verification_report` 的状态。没有阻塞时即使启用该选项，也不会启动模型。

首版只验证 demo 的共享回跳、栈状态槽、同块条件选择和比较链。间接 `BR/BLR`、跨块状态计算、多局部分发及递归目标函数会保持未解或采集报错。D3 采集的是原始位向量与执行路径，不记录函数参数和返回值；需结合 D1 结果判断测试输入覆盖。单次采集目前覆盖一个 PID，重新采集时用新 `--run-id` 和新 JSONL 路径；`import-probes` 会以本轮文件替换旧 D3 产物。

D4 对 `MVN/AND/LSR/MUL` 的目标寄存器使用保守未知值，允许后续状态常量覆盖该值后继续证明转移；未知值若参与状态或条件仍输出未解。第二个样本的首轮阻塞、修复和设备验证见 [route_score 泛化测试](GENERALIZATION_ROUTE_SCORE.md)。

可复现的设备验收、实际观测数量和局限见 [D3/D4 验收](D3_D4_ACCEPTANCE.md)。

## D5 补丁规划与 D6 验证

先完成 D0–D4，并确认 `stage --from-stage 4` 通过。本版 D5 使用 `arm64_direct_edges_v1`，只处理 demo 形态的入口状态写入、单后继回跳和 `CSEL → STR → B` 双后继回跳。它核对 ELF 原字节、D4 规则、分发路径指令、状态栈槽别名和目标块活跃值；无法证明安全时在 `patch_plan.json` 保留 `unresolved`，D6 拒绝实施不完整计划。

```powershell
python deobfuscation-tool/cli.py plan-patch --binary path/to/original.so --output path/to/results
python deobfuscation-tool/cli.py stage --output path/to/results --from-stage 5
python deobfuscation-tool/cli.py verify-patch --binary path/to/original.so --patched-binary path/to/results/patched.so --runner-spec path/to/runner_spec.json --output path/to/results
python deobfuscation-tool/cli.py stage --output path/to/results --from-stage 6
```

`--patched-binary` 必须与原件是不同路径；补丁只写入新文件。D6 核对输入哈希、补丁旧字节、新分支的解码目标及撤销哈希，并在 `verification_report.json` 内保存修复指令表、CFG 与逐输入差分。`stage --from-stage 6` 只有报告为 `passed` 且修复文件哈希仍匹配时通过。

若 D5 计划不完整，D6 的错误会列出未解来源数及首个来源和原因；完整清单在 `patch_plan.json`，对应的转移证明失败在 `unresolved_rules.json`。根据原因回到 D4 补指令语义或回到 D5 补安全审计，再重跑 D5/D6。

D5 的 `cleanup` 子计划基于模拟边补丁后的可达 CFG，记录安全的跳板、状态栈槽死写入及纯寄存器死值清理；无法证明的清理项单独记录原因。D6 重新核查证明并应用计划。报告的 `reachable_graph` 是真实入口可达图，`display_graph` 仅折叠单入口 NOP 节点以便阅读。demo 实测见[D5/D6 验收](D5_D6_ACCEPTANCE.md)。

Android demo 的 runner 可用 `android_runner.c` 经 NDK 编译，推送到设备后写入以下 JSON；本机实际执行示例见 [D5/D6 验收](D5_D6_ACCEPTANCE.md)。

```json
{
  "command": ["adb", "shell", "/data/local/tmp/deobf_android_runner", "{binary}", "{input}"],
  "original_binary": "/data/local/tmp/deobf_original.so",
  "patched_binary": "/data/local/tmp/deobf_patched.so",
  "inputs": [0, 1, 2, 5, 10, 30, -5],
  "timeout": 15
}
```

设备上两份库须分别对应当前原件与新生成的修复文件；runner 以独立进程加载指定库并输出 `RESULT:<整数>`。省略 `--runner-spec` 时仍可完成静态检查，但行为状态为 `not_run`，不能通过 D6 闸门。当前行为对比只覆盖返回值、退出码和标准错误；需要检查文件、网络或全局状态副作用的函数应扩展 runner 和比较字段。首版遇到未知内存操作、调用、间接跳转或其他分发结构会拒绝自动补丁，保留证据供新策略处理。

## 每阶段的维护要求

每完成一个功能或阶段，同时更新本说明的命令、适用范围和失败处理，更新开发计划中的完成状态，并留下可复现的验收结果。先运行固定测试和相应样本，再提交源码、文档和小型夹具到 Git；本地 `work/`、依赖缓存和设备原始数据不提交。
