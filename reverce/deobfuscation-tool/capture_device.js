// Loaded by the live host before either Frida collector.
function captureEntry(mod, symbol, options) {
  if (!options || !options.target_offset) return mod.getExportByName(symbol);
  if (Process.arch !== 'arm64') throw new Error('module offsets require an ARM64 target');
  const entry = mod.base.add(ptr(options.target_offset));
  const end = entry.add(ptr(options.function_size));
  if (entry.compare(mod.base) < 0 || end.compare(entry) <= 0 || end.compare(mod.base.add(mod.size)) > 0)
    throw new Error('target span falls outside the loaded module');
  const range = Process.findRangeByAddress(entry);
  if (!range || !range.protection.includes('x') || end.compare(range.base.add(range.size)) > 0)
    throw new Error('target span is outside a single executable mapping');
  return entry;
}

function captureBudget(runId, options, planId) {
  options = options || {};
  const active = new Map();
  const inputs = new Set(options.inputs || []);
  let admitted = 0, generated = 0, sent = 0, reported = false;
  const key = call => {
    const identity = {run_id:runId, thread_id:call.tid, invocation_id:call.id};
    if (planId !== undefined) identity.plan_id = planId;
    return identity;
  };
  function emit(call, event, indexed) {
    if (indexed) event.event_index = ++call.index;
    send(Object.assign(event, key(call)));
  }
  function truncate(call, reason) {
    if (call.truncated) return;
    call.truncated = true;
    emit(call, {type:'truncated', reason:reason, last_reliable_event_index:call.index}, true);
    if (call.following) {
      call.following = false;
      Stalker.unfollow(call.tid);
    }
  }
  return {
    enter(call, input, moduleName, attributes) {
      call.tid = call.threadId;
      const previous = active.get(call.tid);
      if (previous) {
        truncate(previous, 'nested_invocation');
        return false;
      }
      if ((options.max_calls && admitted >= options.max_calls) ||
          (inputs.size && !inputs.has(input))) return false;
      call.id = ++admitted;
      call.index = 0;
      call.details = 0;
      active.set(call.tid, call);
      emit(call, Object.assign({type:'enter', module:moduleName, input:input}, attributes), planId !== undefined);
      return true;
    },
    count(amount) { generated += amount; },
    detail(call, event) {
      if (call.truncated) return;
      if (options.max_events && call.details >= options.max_events) {
        truncate(call, 'device_event_limit');
        return;
      }
      ++call.details;
      ++sent;
      emit(call, event, true);
    },
    truncate: truncate,
    leave(call, retval) {
      if (call.skipped) return;
      if (call.following) {
        call.following = false;
        Stalker.unfollow(call.tid);
        Stalker.flush();
      }
      active.delete(call.tid);
      if (!call.truncated) emit(call, {type:'leave', return_value:retval.toInt32()}, planId !== undefined);
      if (!reported && options.max_calls && admitted >= options.max_calls && !active.size) {
        reported = true;
        send({type:'capture_status', reason:'call_limit', run_id:runId,
              admitted:admitted, generated_events:generated, sent_detail_events:sent});
      }
    }
  };
}
