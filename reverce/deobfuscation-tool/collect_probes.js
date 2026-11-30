rpc.exports = { configure(moduleName, symbol, runId, plan, options) {
  const mod = Process.getModuleByName(moduleName), entry = captureEntry(mod, symbol, options);
  if (plan.strategy === 'register_v1') {
    collectRegisterProbes(mod, entry, moduleName, runId, plan, options);
    return;
  }
  if ((options && options.runner_wrapper_symbol) || (plan.strategy && plan.strategy !== 'stack_slot_v1') ||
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

function registerSample(ctx, register) {
  const width = register[0] === 'w' ? 32 : 64;
  const name = width === 32 ? 'x' + register.slice(1) : register;
  let value;
  switch (name) {
    case 'x29': value = ctx.fp ?? ctx.x29; break;
    case 'x30': value = ctx.lr ?? ctx.x30; break;
    case 'xsp': value = ctx.sp; break;
    case 'xzr': value = ptr(0); break;
    default: value = ctx[name];
  }
  if (value == null) return null;
  const raw = value.toString();
  if (!/^0x[0-9a-f]+$/i.test(raw)) return null;
  const hex = raw.slice(2).toLowerCase().slice(-width / 4);
  return {width, hex:'0x' + hex.padStart(width / 4, '0')};
}

function collectRegisterProbes(mod, entry, moduleName, runId, plan, options) {
  if (Process.arch !== 'arm64' || plan.probes.some(p =>
    !((p.role === 'state_write' && p.phase === 'after') ||
      (p.role === 'dispatcher_read' && p.phase === 'before'))))
    throw new Error('invalid ARM64 register probe plan');

  const window = options && options.window;
  const router = new Set(window ? window.router : []);
  const callMnemonics = new Set(['bl', 'blr', 'blraa', 'blrab', 'blraaz', 'blrabz', 'svc', 'hvc', 'smc']);
  const sources = new Map(plan.sources.map(s => [s.source_block, {...s, path:new Set(s.path)}]));
  const selected = new Set(window ? window.sources : sources.keys());
  const spans = Object.entries(plan.blocks).map(([offset, end]) =>
    ({offset, start:ptr(offset), end:ptr(end)})).sort((a,b) => a.start.compare(b.start));
  const leaders = new Set(Object.keys(plan.blocks));
  const sites = new Map();
  for (const p of plan.probes) {
    if (p.role === 'state_write' && !selected.has(p.source_block)) continue;
    if (!sites.has(p.site)) sites.set(p.site, []);
    sites.get(p.site).push(p);
  }
  const budget = captureBudget(runId, options, plan.plan_id);
  const wrapperSymbol = options && options.runner_wrapper_symbol;
  const runner = wrapperSymbol ? Process.mainModule : null;
  let hook = entry, targetOffset = null;
  if (wrapperSymbol) {
    targetOffset = entry.sub(mod.base).toString();
    if (!spans.length || spans[0].offset !== targetOffset)
      throw new Error('runner capture target does not match the register plan entry');
    if (!runner) throw new Error('runner wrapper requires a main module');
    hook = runner.getExportByName(wrapperSymbol);
    const range = Process.findRangeByAddress(hook);
    if (runner.base.compare(mod.base) === 0 || hook.compare(runner.base) < 0 ||
        hook.compare(runner.base.add(runner.size)) >= 0 || !range || !range.protection.includes('x'))
      throw new Error('runner wrapper must be an executable export in the separate main module');
  }
  const entryMetadata = window ? {window_sources:window.sources} : {};
  if (runner) entryMetadata.runner_wrapper = {module:runner.name, symbol:wrapperSymbol};

  function staticOwner(offset) {
    if (offset === null || leaders.has(offset)) return offset;
    const address = ptr(offset);
    let lo = 0, hi = spans.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (spans[mid].start.compare(address) <= 0) lo = mid + 1;
      else hi = mid;
    }
    const span = spans[lo - 1];
    return span && address.compare(span.end) < 0 ? span.offset : null;
  }

  function location(address, owner) {
    return owner ? {module:owner.name, module_offset:address.sub(owner.base).toString()}
                 : {absolute:address.toString()};
  }

  Interceptor.attach(hook, {
    onEnter(args) {
      const input = args[0].toInt32();
      this.skipped = !budget.enter(this, input, moduleName, entryMetadata);
      if (this.skipped) return;
      const call = this, counts = new Map(), active = new Map();
      let firstTargetBlock = true, gap = false;
      call.runnerEntered = call.runnerReturned = call.runnerRet = call.runnerCall = false;
      call.following = true;

      function inRunner(owner) {
        return runner && owner && owner.base.compare(runner.base) === 0;
      }

      function block(segment, ctx) {
        if (call.truncated) return;
        budget.count(1);
        const {address, end, offset, owner, rawStart, leader} = segment;
        if (runner) {
          if (call.runnerRet && !call.runnerReturned) {
            if (!inRunner(owner) || address.compare(call.runnerResume) !== 0)
              return budget.truncate(call, 'runner_wrapper_contract');
            call.runnerReturned = true;
          }
          if (offset === targetOffset) {
            if (call.runnerEntered || !call.runnerCall || ctx.x0.toInt32() !== input)
              return budget.truncate(call, 'runner_wrapper_contract');
            call.runnerEntered = true;
          } else if (call.runnerCall || ((!call.runnerEntered || call.runnerReturned) && leader !== null)) {
            return budget.truncate(call, 'runner_wrapper_contract');
          }
          call.runnerCall = false;
          if (!call.runnerEntered || call.runnerReturned) return;
        }
        const source = sources.get(leader);
        const starts = source && selected.has(leader) &&
                       (offset === leader || (firstTargetBlock && source.entry));
        if (leader !== null) firstTargetBlock = false;
        if (!window || active.size || starts) {
          if (window && gap) budget.detail(call, {type:'boundary', reason:'window_gap'});
          gap = false;
          const item = {type:'block', start:location(address, owner), end_exclusive:location(end, owner)};
          if (rawStart !== address) item.raw_start = location(rawStart, owner);
          budget.detail(call, item);
        } else gap = true;

        // A target or foreign segment is included at the end of the source window.
        for (const [origin, path] of active) {
          if (!path.has(leader) && !router.has(leader)) active.delete(origin);
        }
        if (starts) {
          active.set(leader, source.path);
          counts.set(leader, (counts.get(leader) || 0) + 1);
        }
      }

      function probe(p, ctx) {
        if (call.truncated) return;
        budget.count(1);
        if (runner && (!call.runnerEntered || call.runnerReturned)) return;
        if ((window && !active.size) || (p.role === 'state_write' && !active.has(p.source_block))) return;
        const values = {};
        for (const r of p.registers) {
          const value = registerSample(ctx, r);
          if (value !== null) values[r] = value;
        }
        const item = {type:'probe', site:p.site, block:p.block, phase:p.phase, role:p.role,
                      source_block:p.source_block, values};
        if (p.role === 'state_write') item.source_ordinal = counts.get(p.source_block);
        budget.detail(call, item);
      }

      Stalker.follow(this.tid, {transform(iterator) {
        let ins, segment = null, rawStart = null;
        while ((ins = iterator.next()) !== null) {
          const address = ins.address, owner = Process.findModuleByAddress(address);
          const mnemonic = ins.mnemonic;
          const nextAddress = address.add(ins.size);
          const offset = owner && owner.name === moduleName ? address.sub(mod.base).toString() : null;
          const canSample = iterator.memoryAccess !== 'closed';
          if (rawStart === null) rawStart = address;
          if (!segment || leaders.has(offset)) {
            const current = {address, offset, owner, rawStart, leader:staticOwner(offset)};
            segment = current;
            if (canSample) iterator.putCallout(ctx => block(current, ctx));
          }
          segment.end = nextAddress;
          const probes = canSample ? sites.get(offset) || [] : [];
          for (const p of probes) if (p.phase === 'before') iterator.putCallout(ctx => probe(p, ctx));
          if (canSample && callMnemonics.has(mnemonic)) iterator.putCallout(() => {
            if (call.truncated) return;
            budget.count(1);
            if (inRunner(owner) && (!call.runnerEntered || call.runnerReturned)) {
              if (call.runnerReturned || (mnemonic !== 'bl' && mnemonic !== 'blr'))
                return budget.truncate(call, 'runner_wrapper_contract');
              call.runnerCall = true;
              call.runnerResume = nextAddress;
              return;
            }
            if (runner && (!call.runnerEntered || call.runnerReturned)) return;
            if (!window || active.size) budget.detail(call, {type:'call', site:offset, reason:'unsupported call boundary'});
            active.clear();
          });
          if (runner && canSample && offset !== null && ['ret', 'retaa', 'retab'].includes(mnemonic))
            iterator.putCallout(ctx => {
              if (call.truncated || !call.runnerEntered || call.runnerReturned || staticOwner(offset) === null) return;
              call.runnerRet = true;
              call.runnerResult = ctx.x0.toInt32();
            });
          iterator.keep();
          for (const p of probes) if (p.phase === 'after') iterator.putCallout(ctx => probe(p, ctx));
        }
      }});
    },
    onLeave(retval) {
      if (runner && !this.skipped && !this.truncated &&
          (!this.runnerEntered || !this.runnerReturned || this.runnerResult !== retval.toInt32()))
        budget.truncate(this, 'runner_wrapper_contract');
      budget.leave(this, retval);
    }
  });
}
