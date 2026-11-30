'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function pointer(raw) {
  const value = BigInt(raw);
  return {
    add: delta => pointer(value + BigInt(delta)),
    sub: other => pointer(value - BigInt(other)),
    compare: other => value === BigInt(other) ? 0 : value < BigInt(other) ? -1 : 1,
    toString: () => '0x' + value.toString(16),
    toInt32: () => Number(BigInt.asIntN(32, value)),
  };
}

function capture(plan, options) {
  const messages = [];
  const module = {name: 'fixture', base: pointer(0x1000), size: 0x100};
  module.getExportByName = () => module.base.add(0x10);
  const runner = {name: 'runner', base: pointer(0x2000), size: 0x100};
  runner.getExportByName = name => {
    if (name !== 'call_target') throw new Error('unknown runner wrapper');
    return runner.base.add(0x40);
  };
  const modules = [module, runner];
  let hook;
  let attached;
  let transformer;
  const world = {
    rpc: {},
    ptr: pointer,
    Process: {
      arch: 'arm64',
      mainModule: runner,
      getModuleByName: () => module,
      findModuleByAddress: address => modules.find(owner => address.compare(owner.base) >= 0 &&
        address.compare(owner.base.add(owner.size)) < 0) ?? null,
      findRangeByAddress: address => {
        const owner = modules.find(item => address.compare(item.base) >= 0 &&
          address.compare(item.base.add(item.size)) < 0);
        return owner && {base: owner.base, size: owner.size, protection: 'r-x'};
      },
    },
    Interceptor: {attach: (entry, callbacks) => { attached = entry.toString(); hook = callbacks; }},
    Stalker: {
      follow: (_tid, options) => { transformer = options.transform; },
      unfollow: () => {},
      flush: () => {},
    },
    send: event => { messages.push(JSON.parse(JSON.stringify(event))); },
  };
  const script = ['capture_device.js', 'collect_probes.js']
    .map(file => fs.readFileSync(__dirname + '/' + file, 'utf8')).join('\n');
  vm.runInNewContext(script, world);
  world.rpc.exports.configure('fixture', 'f', 'register-test', plan, options);
  const invocation = {threadId: 12};
  hook.onEnter.call(invocation, [pointer(1)]);
  const context = {x0: pointer(1), x19: pointer(0x12)};
  return {
    attached,
    messages,
    // Model Stalker ordering by executing an instruction's effect at its iterator.keep position.
    block(instructions, owner = module.name) {
      let current;
      const execution = [];
      const base = modules.find(item => item.name === owner).base;
      transformer({
        next() {
          current = instructions.shift();
          if (!current) return null;
          const [offset, mnemonic] = current;
          return {address: base.add(offset), size: 4, mnemonic};
        },
        putCallout(callout) { execution.push(callout); },
        keep() {
          const [, , registers] = current;
          execution.push(() => {
            for (const [register, raw] of Object.entries(registers || {})) context[register] = pointer(raw);
          });
        },
      });
      execution.forEach(op => op(context));
    },
    leave(result = 0) { hook.onLeave.call(invocation, pointer(result)); },
  };
}

const plan = {
  strategy: 'register_v1',
  plan_id: 'register-plan',
  blocks: {'0x10': '0x18', '0x18': '0x1c', '0x1c': '0x28', '0x28': '0x30', '0x30': '0x34'},
  sources: [{source_block: '0x10', end_exclusive: '0x18', entry: true, path: ['0x10', '0x18', '0x1c']}],
  probes: [
    {role: 'state_write', phase: 'after', block: '0x10', source_block: '0x10', site: '0x14',
      registers: ['w19'], location: 'w19', width: 32},
    {role: 'dispatcher_read', phase: 'before', block: '0x1c', source_block: null, site: '0x20',
      registers: ['w19', 'w23'], location: 'w19', width: 32},
  ],
};

const runtime = capture(plan, {max_calls: 1, max_events: 30,
                               window: {sources: ['0x10'], router: ['0x1c']}});
assert.equal(runtime.attached, '0x1010');
for (const high of [7n, 9n]) {
  // One transformed block can cross static leaders. The shared path must remain visible.
  const state = (high << 16n) | 0x53n;
  runtime.block([
    [0x10, 'mov', {x19: 0x53}],
    [0x14, 'movk', {x19: state}],
    [0x18, 'nop'],
    [0x1c, 'mov', {x23: 0xabcdef0100070053n}],
    [0x20, 'cmp', {x19: 0x1, x23: 0x2}],
    [0x24, 'b.ne'],
  ]);
  runtime.block([[0x28, 'nop'], [0x2c, 'b']]);
  runtime.block([[0x30, 'ret']]);
}
runtime.leave();
const events = runtime.messages;
assert.deepEqual(events.map(row => row.type), [
  'enter', 'block', 'probe', 'block', 'block', 'probe', 'block',
  'boundary', 'block', 'probe', 'block', 'block', 'probe', 'block', 'leave', 'capture_status',
]);
const blocks = events.filter(row => row.type === 'block');
assert.deepEqual(blocks.map(row => [row.start.module_offset, row.end_exclusive.module_offset]), [
  ['0x10', '0x18'], ['0x18', '0x1c'], ['0x1c', '0x28'], ['0x28', '0x30'],
  ['0x10', '0x18'], ['0x18', '0x1c'], ['0x1c', '0x28'], ['0x28', '0x30'],
]);
assert.equal(blocks[2].raw_start.module_offset, '0x10');
assert.equal(events.find(row => row.type === 'boundary').reason, 'window_gap');

const writes = events.filter(row => row.role === 'state_write');
assert.deepEqual(writes.map(row => [row.phase, row.block, row.source_ordinal, row.values.w19.hex]),
                 [['after', '0x10', 1, '0x00070053'], ['after', '0x10', 2, '0x00090053']]);
const reads = events.filter(row => row.role === 'dispatcher_read');
assert.deepEqual(reads.map(row => [row.phase, row.block, row.values.w19.hex, row.values.w23.hex]),
                 [['before', '0x1c', '0x00070053', '0x00070053'],
                  ['before', '0x1c', '0x00090053', '0x00070053']]);
assert.ok(events.slice(0, -1).every((row, i) => row.event_index === i + 1));
assert.throws(() => capture({...plan, probes: [{...plan.probes[0], phase: 'before'}]}, {}),
              /invalid ARM64 register probe plan/);

const missing = capture(plan, {max_calls: 1, max_events: 30});
missing.block([[0x10, 'nop'], [0x14, 'movk', {x19: 0x70053}]]);
missing.block([[0x18, 'nop'], [0x1c, 'nop'], [0x20, 'cmp'], [0x24, 'b.eq']]);
missing.leave();
const incompleteRead = missing.messages.find(row => row.role === 'dispatcher_read');
assert.deepEqual(incompleteRead.values, {w19: {width: 32, hex: '0x00070053'}});

const limited = capture(plan, {max_calls: 1, max_events: 1});
limited.block([[0x10, 'nop'], [0x14, 'movk', {x19: 0x70053}]]);
limited.leave();
assert.deepEqual(limited.messages.map(row => row.type), ['enter', 'block', 'truncated', 'capture_status']);
assert.equal(limited.messages[2].last_reliable_event_index, 2);

const entryPlan = {...plan, probes: [{...plan.probes[0], site: '0x10'}, plan.probes[1]]};
const wrapperOptions = {runner_wrapper_symbol: 'call_target', max_calls: 1, max_events: 30};
function viaWrapper(targetVisits, result = 1, entersAtWrite = true) {
  const runtime = capture(entryPlan, wrapperOptions);
  assert.equal(runtime.attached, '0x2040');
  for (let visit = 0; visit < targetVisits; visit++) {
    runtime.block([[0x44, 'bl', {lr: 0x2048}]], 'runner');
    const entryInstructions = [[0x10, 'mov', {x19: 0x70053}], [0x14, 'b']];
    runtime.block(entersAtWrite ? entryInstructions : entryInstructions.slice(1));
    runtime.block([[0x18, 'nop'], [0x1c, 'mov', {x23: 0x70053}], [0x20, 'cmp'], [0x24, 'b.eq']]);
    runtime.block([[0x30, 'ret']]);
    runtime.block([[0x48, 'nop']], 'runner');
  }
  runtime.block([[0x4c, 'ret']], 'runner');
  runtime.leave(result);
  return runtime.messages;
}

const oneVisit = viaWrapper(1);
assert.equal(oneVisit.filter(row => row.type === 'enter').length, 1);
assert.equal(oneVisit.filter(row => row.type === 'leave').length, 1);
assert.equal(oneVisit.find(row => row.type === 'leave').return_value, 1);
assert.equal(oneVisit.some(row => row.type === 'truncated'), false);
const firstWrite = oneVisit.find(row => row.role === 'state_write');
assert.deepEqual([firstWrite.site, firstWrite.phase, firstWrite.source_ordinal, firstWrite.values.w19.hex],
                 ['0x10', 'after', 1, '0x00070053']);
assert.ok(oneVisit.filter(row => row.type === 'block').every(row => row.start.module === 'fixture'));
for (const invalid of [viaWrapper(0), viaWrapper(2), viaWrapper(1, 2), viaWrapper(1, 1, false)]) {
  assert.equal(invalid.some(row => row.type === 'leave'), false);
  assert.equal(invalid.find(row => row.type === 'truncated')?.reason, 'runner_wrapper_contract');
}
