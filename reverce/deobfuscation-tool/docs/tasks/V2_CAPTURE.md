# V2 在线采集和 D3 证据复用

D1 和 D3 host CLI 默认使用 10 次调用、每次 100,000 条明细、64 MiB JSONL 和 30 秒采集窗口。输入白名单在设备入口判断。调用和明细额度在设备端检查，host 预留每个已写入调用的结束标记空间，按实际 UTF-8 JSONL 字节和墙钟兜底。主机输出 READY 后可触发 runner。独立的 summary 记录停止原因、有效和截断调用、已写字节及收到的事件数。

D1 保留全量模式；指定半开函数范围时，设备只发范围内 block、call/ret 和范围外边界。D3 全量模式沿用既有计划；指定来源和当前 D2 结构时，只发这些来源至下一个路由出口或调用/模块边界的窗口。探针仍绑定同一次调用和同一来源序号。事件索引只对发出的事件连续编号。

设备或 host 截断时发每调用 truncated 标记，带最后可靠索引和原因。后续 leave 不替换截断标记；已完成调用可独立使用。设备断连或脚本异常由 host 结束尚未完成的调用。D1 V2 索引识别截断和边界，旧严格导入继续用于全量、完整记录。D3 导入验证计划和调用边界，对截断调用保留诊断和无效证明记录。

证据查询要求当前编译计划、位点、角色、采值时刻和字段；可选精确调用与来源序号。只使用已配对的完整记录。根据缺失原因返回复用、重采、重编或不支持。相同 D1 输入不充当过去的采值；新的实时采集使用独立 run ID。

验收覆盖本地模拟 host 和设备事件预算、并发调用截断、边界后的假转移、计划过期、已知值复用及缺失值重采。设备端开销、Frida IPC 在途队列与 host 持有量分别记录可测数据。

## 命令和限制

- D1 的 `--range-start`、`--range-end` 使用 D0 的模块偏移。在相同输入下可省略两项，以对照全量日志。
- 两阶段均可指定导出 `--symbol`，或给出已知 ARM64 函数的 `--offset` 和 `--function-size`。偏移以加载模块基址为准，长度以字节计。设备验证整段处于模块内单个可执行映射，D3 host 另校验已知入口和探针地址。两种入口方式均要求操作者核对设备与 D0 文件哈希，并从源代码或反汇编确认函数符合有符号 32 位整数参数和返回值约定。
- D3 的 `--window-source` 接收编译计划中的来源块偏移，可重复指定。与 `--structure` 一起使用，host 会校验 D2 结构身份。
- 两阶段共用 `--max-calls`、`--max-events`、`--max-bytes`、`--timeout`、`--input` 和 `--summary`。等待 READY 再触发 runner。需要独立部署 host 脚本时一并复制 `capture_host.py`、`capture_device.js`；使用 D3 定点模式时也复制 `probe.py`。
- `probe_reuse.py --plan PLAN --observations OBS --source OFFSET --site OFFSET --role decision --field w8` 查询现有记录。`--structure` 用于校验计划在当前 D2 产物中是否仍然有效。省略 `--observations` 时检查计划是否能够采集指定字段。查询具体来源出现可加 `--run-id`、`--thread-id`、`--invocation-id`、`--source-ordinal`。

设备统计中的 generated_events 计量 D1 已被 Stalker 交付的事件或 D3 已执行的 callout，sent_detail_events 计量筛选后的明细；完整达到调用额度并收齐设备状态时提供这组统计。D1 外部范围过滤和 D3 窗口管理分别保留 Stalker 的事件生成及块级插桩开销。Frida 传输队列没有独立字节上限。D3 离线导入逐行哈希并限制原始输入大小，调用归组及观察产物仍驻留内存。

本地验收通过 `node test_capture_device.js` 和 `python -m unittest test_v2_capture test_probe test_pipeline_d3_d4 test_tool`。

## route_score 实采核对

2026-11-30 在同一 Android 样本上用九个输入分别完成全量和定点 D3，`focus-a.jsonl` 仅选择来源 `0x1624`。定点 576 条明细、136,093 字节，全量 24,361 条明细、5,768,768 字节。两份日志分别配对后，该来源各有九条完整记录，每条的状态写入位点为 `0x164c`、W8 为 `0x77703393`、路由目标为 `0x1940`。对定点日志查询该状态写入返回九条可复用记录。定点日志中 `0x1940` 仅出现为终点，未采其状态写入。D1 另以每调用 30 条明细实测，九次调用均留下 `device_event_limit` 截断标记。偏移入口的边界检查由本地模拟覆盖。

## 教学样本设备适配器

`fixture_capture.py` 通过本机 ADB 与现有 Kali SSH/Frida 转发采集两份教学样本。复制 [描述文件示例](fixture_capture.example.json) 并填写本机路径和 Kali 地址。相对 binary 路径从描述文件目录解析，`pythonpath` 可省略。多个 ADB 设备时明确指定 `adb_serial`。Kali 需要 Python、Frida Python 包和 GNU timeout。

```powershell
python fixture_capture.py --spec route-fixture.json --phase d1 --output work/route-d1.jsonl --run-id route-live-d1
python fixture_capture.py --spec route-fixture.json --phase d3 --plan work/route/compiled_probe_plan.json --output work/route-d3.jsonl --run-id route-live-d3
```

lesson 描述使用 `fixture: lesson_score`、`libflatten_fla_android.so` 和 `/data/local/tmp/trace_runner_android`。route 使用 `/data/local/tmp/route_trace_runner`。runner 与库须事先部署。双端库 SHA-256 在采集前后核对，D3 同时校验计划中的函数与二进制身份。`offset: true` 以 ELF 中已验证的函数入口和长度采集。适配器在 READY 后释放 runner，校验每个输入恰有一个结果，并发布 JSONL、summary 和 runner log。Kali 文件位于每次独立创建的临时目录；失败时关闭子进程并尝试回收该目录。连接故障时 Kali 上的 collector 自带硬超时。批次总超时由 `timeout` 控制，两个启动步骤各受 `ready_timeout` 限制。

`python -m unittest test_fixture_capture` 覆盖 READY 失败清理、哈希差异、输出冲突和成功发布。
