'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const helper = fs.readFileSync(__dirname + '/capture_device.js', 'utf8');

function pointer(raw) {
  const value = Number(raw);
  return {
    add: n => pointer(value + Number(n)),
    sub: n => pointer(value - Number(n)),
    compare: n => Math.sign(value - Number(n)),
    toString: () => '0x' + value.toString(16),
    valueOf: () => value,
    toInt32: () => value | 0,
  };
}

function harness(file) {
  const messages = [];
  const module = {name: 'demo', base: pointer('0x100'), size: 0x100,
                  getExportByName: () => pointer('0x110')};
  let callback, follower, unfollows = 0;
  const runtime = {
    rpc: {},
    Process: {
      arch: 'arm64',
      getModuleByName: () => module,
      findModuleByAddress: p => Number(p) >= 0x100 && Number(p) < 0x200 ? module : null,
      findRangeByAddress: p => Number(p) >= 0x110 && Number(p) < 0x160
        ? {base: pointer('0x110'), size: 0x50, protection: 'r-x'} : null,
    },
    Interceptor: {attach: (entry, hook) => { callback = hook; runtime.attached = entry; }},
    Stalker: {
      queueCapacity: 32,
      follow: (_tid, options) => { follower = options; },
      unfollow: () => { ++unfollows; },
      flush: () => {},
      parse: events => events,
    },
    send: event => { messages.push(JSON.parse(JSON.stringify(event))); },
    ptr: pointer,
  };
  vm.runInNewContext(helper + '\n' + fs.readFileSync(__dirname + '/' + file, 'utf8'), runtime);
  return {
    messages,
    attached: () => Number(runtime.attached),
    configure: (...args) => runtime.rpc.exports.configure('demo', 'score', 'run', ...args),
    invoke(input) {
      const call = {threadId: 5};
      callback.onEnter.call(call, [pointer(input)]);
      return () => callback.onLeave.call(call, pointer(0));
    },
    blocks(events) { follower.onReceive(events.map(e => ['block', e, Number(e) + 4])); },
    code(entries) {
      const pending = [];
      let step = 0;
      follower.transform({
        next: () => step < entries.length ? {address: pointer(entries[step++]), mnemonic: 'mov'} : null,
        putCallout: hook => { pending.push(hook); },
        keep: () => {},
      });
      pending.forEach(hook => hook({x1: pointer(23)}));
    },
    unfollows: () => unfollows,
  };
}

const d1 = harness('collect.js');
d1.configure({inputs: [1], max_calls: 1, max_events: 3, range: ['0x10', '0x20']});
d1.invoke(7)();
assert.deepEqual(d1.messages, []);
const done = d1.invoke(1);
d1.blocks(['0x110', '0x201', '0x202', '0x114', '0x118']);
done();
assert.deepEqual(d1.messages.map(e => e.type),
                 ['enter', 'block', 'boundary', 'block', 'truncated', 'capture_status']);
assert.equal(d1.messages[4].last_reliable_event_index, 3);
assert.equal(d1.messages[5].generated_events, 5);
assert.equal(d1.unfollows(), 1);

const rva = harness('collect.js');
assert.throws(() => rva.configure({target_offset: '0x50', function_size: '0x20'}), /executable mapping/);
assert.throws(() => rva.configure({target_offset: '0x110', function_size: '0x8'}), /outside the loaded module/);
rva.configure({target_offset: '0x30', function_size: '0x18'});
assert.equal(rva.attached(), 0x130);

const d3 = harness('collect_probes.js');
d3.configure({plan_id: 'plan', sources: [{source_block: '0x10', entry: true, end_exclusive: '0x18'}],
              probes: [{site: '0x10', role: 'state_write', source_block: '0x10', phase: 'before',
                        registers: ['w1']}]},
             {max_calls: 1, max_events: 30, window: {sources: ['0x10'], router: ['0x20']}});
const probeDone = d3.invoke(1);
for (const pc of ['0x104', '0x110', '0x120', '0x130', '0x140', '0x110', '0x120', '0x134']) d3.code([pc]);
probeDone();
assert.deepEqual(d3.messages.map(e => e.type),
                 ['enter', 'block', 'probe', 'block', 'block', 'block', 'probe',
                  'block', 'block', 'leave', 'capture_status']);
assert.deepEqual(d3.messages.filter(e => e.type === 'probe').map(e => e.source_ordinal), [1, 2]);
assert.deepEqual(d3.messages.filter(e => e.type === 'block').map(e => e.start.module_offset),
                 ['0x10', '0x20', '0x30', '0x10', '0x20', '0x34']);
