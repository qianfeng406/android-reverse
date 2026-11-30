rpc.exports = { configure(moduleName, symbol, runId, plan, options) {
  const mod = Process.getModuleByName(moduleName), entry = captureEntry(mod, symbol, options);
  if ((plan.strategy && plan.strategy !== 'stack_slot_v1') ||
      plan.probes.some(p => p.phase !== 'before')) throw new Error('unsupported probe strategy or phase');
  const window = options && options.window;
  const router = new Set(window && window.router);
  const sources = new Map(plan.sources.map(s => [s.source_block, s]));
  const selected = new Set(window ? window.sources : sources.keys());
  const sites = new Map();
  for (const p of plan.probes) {
    if (window && p.role !== 'dispatcher_read' && !selected.has(p.source_block)) continue;
    if (!sites.has(p.site)) sites.set(p.site, []);
    sites.get(p.site).push(p);
  }
  const entrySource = plan.sources.find(s => s.entry);
  const budget = captureBudget(runId, options, plan.plan_id);

  Interceptor.attach(entry, {
    onEnter(args) {
      this.skipped = !budget.enter(this, args[0].toInt32(), moduleName,
                                   window ? {window_sources:window.sources} : undefined);
      if (this.skipped) return;
      const call = this;
      call.counts = new Map();
      call.firstTargetBlock = true;
      call.inWindow = !window;
      call.following = true;
      function block(address, offset) {
        if (call.truncated) return;
        budget.count(1);
        let source = offset;
        if (call.firstTargetBlock && offset && !sources.has(offset) && entrySource &&
            ptr(offset).compare(ptr(entrySource.source_block)) >= 0 &&
            ptr(offset).compare(ptr(entrySource.end_exclusive)) < 0) source = entrySource.source_block;
        if (offset) call.firstTargetBlock = false;
        const startsWindow = selected.has(source);
        if (startsWindow) call.counts.set(source, (call.counts.get(source) || 0) + 1);
        if (!call.inWindow && !startsWindow) return;
        const owner = Process.findModuleByAddress(address);
        const start = owner ? {module:owner.name, module_offset:address.sub(owner.base).toString()}
                            : {absolute:address.toString()};
        budget.detail(call, {type:'block',start:start});
        // Include the route outcome or foreign block before closing the window.
        call.inWindow = !window || startsWindow || router.has(offset);
      }
      function probe(p, ctx) {
        if (call.truncated) return;
        budget.count(1);
        if (!call.inWindow) return;
        const values = {};
        for (const r of p.registers) {
          const x = ctx[r[0] === 'w' ? 'x' + r.slice(1) : r];
          const width = r[0] === 'w' ? 32 : 64;
          let h = x.toString().replace(/^0x/,'');
          if (width === 32) h = h.slice(-8);
          values[r] = {width:width, hex:'0x' + h.padStart(width/4,'0')};
        }
        const item = {type:'probe', site:p.site, role:p.role, source_block:p.source_block,
                      source_ordinal:call.counts.get(p.source_block), values:values};
        if (p.role === 'dispatcher_read') {
          const [base, displacement] = p.location.split('+');
          const address = ctx[base].add(parseInt(displacement,16));
          item.memory_address = address.toString();
          try {
            const value = p.width === 64 ? address.readU64() : address.readU32();
            item.values[p.location] = {width:p.width, hex:'0x' + value.toString(16).padStart(p.width/4,'0')};
          } catch (e) { item.read_error = String(e); }
        }
        budget.detail(call, item);
      }
      Stalker.follow(this.tid, {transform(iterator) {
        let ins, first = true;
        while ((ins = iterator.next()) !== null) {
          const address = ins.address, owner = Process.findModuleByAddress(address);
          const offset = owner && owner.name === moduleName ? address.sub(mod.base).toString() : null;
          if (first) {
            first = false;
            iterator.putCallout(() => block(address, offset));
          }
          for (const p of sites.get(offset) || []) iterator.putCallout(ctx => probe(p, ctx));
          if (ins.mnemonic === 'bl' || ins.mnemonic === 'blr') iterator.putCallout(() => {
            if (call.truncated) return;
            budget.count(1);
            if (call.inWindow) budget.detail(call, {type:'call',site:offset,reason:'unsupported call boundary'});
            if (window) call.inWindow = false;
          });
          iterator.keep();
        }
      }});
    },
    onLeave(retval) { budget.leave(this, retval); }
  });
}};
