// In range mode retain Stalker call/ret and explicit gaps between retained blocks.
rpc.exports = { configure(moduleName, symbol, runId, options) {
  const mod = Process.getModuleByName(moduleName), entry = captureEntry(mod, symbol, options);
  const budget = captureBudget(runId, options);
  const range = options && options.range;
  const start = range && mod.base.add(ptr(range[0])), end = range && mod.base.add(ptr(range[1]));
  if (range && (start.compare(mod.base) < 0 || end.compare(start) <= 0 || end.compare(mod.base.add(mod.size)) > 0))
    throw new Error('capture range falls outside the loaded module');
  function address(p) {
    const owner = Process.findModuleByAddress(ptr(p));
    return owner ? {module: owner.name, module_offset: ptr(p).sub(owner.base).toString()} : {absolute: ptr(p).toString()};
  }
  Interceptor.attach(entry, {
    onEnter(args) {
      this.skipped = !budget.enter(this, args[0].toInt32(), moduleName);
      if (this.skipped) return;
      const call = this;
      call.following = true;
      Stalker.follow(this.tid, {events:{block:true, call:true, ret:true}, onReceive(raw) {
        const events = Stalker.parse(raw, {annotate:true, stringify:true});
        budget.count(events.length);
        // A full queue can conceal dropped events. Preserve only earlier batches.
        if (events.length >= Stalker.queueCapacity && Stalker.queueCapacity > 0) {
          budget.truncate(call, 'stalker_queue_saturated');
          return;
        }
        for (const event of events) {
          if (call.truncated) break;
          const kind = event[0];
          const item = {type:kind, raw:event};
          if (kind === 'block') {
            const p = ptr(event[1]);
            const inside = !range || (p.compare(start) >= 0 && p.compare(end) < 0);
            if (!inside) {
              if (!call.outside) budget.detail(call, {type:'boundary', reason:'outside_function_range', start:address(p), raw:event});
              call.outside = true;
              continue;
            }
            call.outside = false;
            item.start = address(p);
            item.end = address(event[2]);
          } else if (kind === 'call' || kind === 'ret') {
            item.location = address(event[1]);
            item.target = address(event[2]);
            item.depth = event[3];
          }
          budget.detail(call, item);
        }
      }});
    },
    onLeave(retval) { budget.leave(this, retval); }
  });
}};
