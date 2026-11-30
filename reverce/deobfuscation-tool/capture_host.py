"""Bounded host storage for live Frida captures."""
import argparse
import json
import threading
import time
import typing
from pathlib import Path

IDENTITY = ('run_id', 'thread_id', 'invocation_id')
DEFAULT_BYTES = 64 * 1024 * 1024
STOP_REASONS = ('byte_limit', 'wall_clock_limit', 'device_detached', 'interrupted',
                'script_error', 'host_error', 'host_event_limit', 'protocol_error')


def ensure_typing_compat():
    missing = [name for name in ('NotRequired', 'ParamSpec') if not hasattr(typing, name)]
    if missing:
        import typing_extensions
        for name in missing:
            setattr(typing, name, getattr(typing_extensions, name))


def encode(event):
    return (json.dumps(event, separators=(',', ':'), ensure_ascii=True) + '\n').encode('utf-8')


def terminal(identity, index, reason):
    return dict(identity, type='truncated', reason=reason, event_index=index + 1,
                last_reliable_event_index=index)


class CaptureWriter:
    """Reserve space for a bounded incomplete marker for each active call."""

    def __init__(self, stream, max_bytes, max_calls, max_events, run_id, plan_id=None):
        self.stream = stream
        self.max_bytes, self.max_calls, self.max_events = max_bytes, max_calls, max_events
        self.run_id, self.plan_id = run_id, plan_id
        self.active = {}
        self.input_counts = {}
        self.truncation_reasons = {}
        self.reserved = self.bytes_written = self.received = self.admitted = 0
        self.complete = self.truncated = self.details_written = 0
        self.device = None
        self.reason = None
        self.script_error = None
        self.done = threading.Event()
        self.lock = threading.Lock()

    def _write(self, line):
        self.stream.write(line)
        self.bytes_written += len(line)

    def _fits(self, line, reserve_change=0):
        return self.bytes_written + len(line) + self.reserved + reserve_change <= self.max_bytes

    def stop(self, reason):
        with self.lock:
            self._stop(reason)

    def _stop(self, reason):
        if self.reason is not None:
            return
        self.reason = reason
        for key in list(self.active):
            self._truncate(key, reason)
        self.stream.flush()
        self.done.set()

    def _truncate(self, key, reason):
        identity, index, _, reserve = self.active.pop(key)
        self.reserved -= reserve
        self._write(encode(terminal(identity, index, reason)))
        self.truncated += 1
        self.truncation_reasons[reason] = self.truncation_reasons.get(reason, 0) + 1

    def message(self, message, _data=None):
        with self.lock:
            if self.reason is not None:
                return
            if message.get('type') != 'send' or not isinstance(message.get('payload'), dict):
                self.script_error = str(message.get('description', message.get('type')))[:4096]
                self._stop('script_error')
                return
            event = message['payload']
            self.received += 1
            kind = event.get('type')
            if event.get('run_id') != self.run_id:
                self._stop('protocol_error')
                return
            if kind == 'capture_status':
                self.device = event
                self._stop('protocol_error' if self.active else 'call_limit')
                return
            if kind == 'error':
                self.script_error = str(event.get('reason', 'collector error'))[:4096]
                self._stop('script_error')
                return
            key = tuple(event.get(k) for k in IDENTITY)
            if (type(key[1]) is not int or type(key[2]) is not int
                    or event.get('plan_id') != self.plan_id):
                self._stop('protocol_error')
                return
            if kind == 'enter':
                self._enter(key, event)
            elif key in self.active:
                self._record(key, event)
            elif kind in ('boundary', 'block', 'call', 'ret', 'probe', 'leave', 'truncated'):
                # A host-truncated call may still send messages until it leaves.
                if key[2] < 1 or key[2] > self.admitted:
                    self._stop('protocol_error')
            else:
                self._stop('protocol_error')
            self.stream.flush()

    def _enter(self, key, event):
        if key in self.active or key[2] != self.admitted + 1:
            self._stop('protocol_error')
            return
        if self.admitted >= self.max_calls:
            self._stop('call_limit' if not self.active else 'protocol_error')
            return
        identity = dict(zip(IDENTITY, key))
        if self.plan_id is not None:
            identity['plan_id'] = self.plan_id
        index = 1 if self.plan_id is not None else 0
        if event.get('event_index', 0) != index:
            self._stop('protocol_error')
            return
        reserve = max(len(encode(terminal(identity, self.max_events + index, reason)))
                      for reason in STOP_REASONS)
        line = encode(event)
        if not self._fits(line, reserve):
            self._stop('byte_limit')
            return
        self.active[key] = (identity, index, 0, reserve)
        self.admitted += 1
        value = event.get('input')
        if type(value) is int:
            self.input_counts[value] = self.input_counts.get(value, 0) + 1
        self.reserved += reserve
        self._write(line)

    def _record(self, key, event):
        identity, index, details, reserve = self.active[key]
        kind = event['type']
        final = kind in ('leave', 'truncated')
        if kind == 'leave' and self.plan_id is None:
            next_index = index
        else:
            next_index = index + 1
            if event.get('event_index') != next_index:
                self._truncate(key, 'protocol_error')
                return
        if kind == 'truncated' and (event.get('last_reliable_event_index') != index
                                    or not isinstance(event.get('reason'), str)):
            self._truncate(key, 'protocol_error')
            return
        if kind not in ('boundary', 'block', 'call', 'ret', 'probe', 'leave', 'truncated'):
            self._truncate(key, 'protocol_error')
            return
        if not final and details >= self.max_events:
            self._truncate(key, 'host_event_limit')
            return
        line = encode(event)
        if not self._fits(line, -reserve if final else 0):
            self._stop('byte_limit')
            return
        self._write(line)
        if final:
            self.active.pop(key)
            self.reserved -= reserve
            self.complete += kind == 'leave'
            self.truncated += kind == 'truncated'
            if kind == 'truncated':
                reason = event['reason']
                self.truncation_reasons[reason] = self.truncation_reasons.get(reason, 0) + 1
        else:
            self.details_written += 1
            self.active[key] = (identity, next_index, details + 1, reserve)

    def summary(self, elapsed):
        return {'run_id': self.run_id, 'plan_id': self.plan_id, 'stop_reason': self.reason,
                'wall_seconds': elapsed, 'admitted_calls': self.admitted,
                'complete_calls': self.complete, 'truncated_calls': self.truncated,
                'input_counts': self.input_counts, 'truncation_reasons': self.truncation_reasons,
                'script_error': self.script_error,
                'messages_received': self.received, 'detail_events_written': self.details_written,
                'jsonl_bytes': self.bytes_written, 'device': self.device,
                'limits': {'calls': self.max_calls, 'events_per_call': self.max_events,
                           'jsonl_bytes': self.max_bytes}}


def integer(text):
    return int(text, 16) if text.lower().startswith(('0x', '-0x')) else int(text)


def positive_int(text):
    value = integer(text)
    if not 0 < value <= 2**53 - 1:
        raise argparse.ArgumentTypeError('expected a positive integer up to 2^53-1')
    return value


def positive_seconds(text):
    value = float(text)
    if not 0 < value <= threading.TIMEOUT_MAX:
        raise argparse.ArgumentTypeError('expected positive and finite seconds')
    return value


def module_offset(text):
    value = integer(text)
    if not 0 <= value < 2**64:
        raise argparse.ArgumentTypeError('expected an unsigned module offset')
    return hex(value)


def read_artifact(path):
    doc = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    return doc.get('data', doc)


def live_main(probe=False):
    parser = argparse.ArgumentParser()
    for name in ('device', 'script', 'output', 'module', 'run-id'):
        parser.add_argument('--' + name, required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--symbol')
    target.add_argument('--offset', type=module_offset, help='known ARM64 entry, relative to module base')
    parser.add_argument('--function-size', type=positive_int, help='known ARM64 function size in bytes for --offset')
    parser.add_argument('--pid', type=int, required=True)
    parser.add_argument('--max-calls', type=positive_int, default=10)
    parser.add_argument('--max-events', type=positive_int, default=100_000)
    parser.add_argument('--max-bytes', type=positive_int, default=DEFAULT_BYTES)
    parser.add_argument('--timeout', type=positive_seconds, default=30)
    parser.add_argument('--input', type=integer, action='append', default=[])
    parser.add_argument('--summary')
    if probe:
        parser.add_argument('--plan', required=True)
        parser.add_argument('--structure')
        parser.add_argument('--window-source', type=module_offset, action='append', default=[])
        parser.add_argument('--runner-wrapper-symbol',
                            help='exported main-module wrapper that calls the register-plan target once')
    else:
        parser.add_argument('--range-start', type=module_offset)
        parser.add_argument('--range-end', type=module_offset)
    args = parser.parse_args()
    plan = read_artifact(args.plan) if probe else None
    options = {'max_calls': args.max_calls, 'max_events': args.max_events, 'inputs': args.input}
    if (args.offset is None) != (args.function_size is None):
        parser.error('--offset and --function-size are required together')
    if args.offset is not None:
        start = int(args.offset, 16)
        end = start + args.function_size
        if start % 4 or args.function_size % 4 or end >= 2**64:
            parser.error('target offset and size must describe a 4-byte-aligned ARM64 span')
        options.update(target_offset=args.offset, function_size=hex(args.function_size))
        if probe:
            entries = {int(s['source_block'], 16) for s in plan['sources'] if s.get('entry')}
            if entries and entries != {start}:
                parser.error('target offset differs from the compiled probe plan entry')
            if any(not start <= int(p['site'], 16) < end for p in plan['probes']):
                parser.error('target span excludes a compiled probe site')
    if any(not -(2**31) <= value < 2**31 for value in args.input):
        parser.error('--input requires signed 32-bit integers')
    if probe:
        if args.runner_wrapper_symbol is not None:
            if not args.runner_wrapper_symbol or plan.get('strategy') != 'register_v1':
                parser.error('--runner-wrapper-symbol requires a nonempty export name and a register_v1 plan')
            options['runner_wrapper_symbol'] = args.runner_wrapper_symbol
        if bool(args.window_source) != bool(args.structure):
            parser.error('--window-source and --structure are required together')
        if args.window_source:
            from probe import selected_structure_id
            structure = read_artifact(args.structure)
            if plan['structure_id'] != selected_structure_id(structure, plan['binary_id']):
                parser.error('D2 structure does not match compiled probe plan')
            if not set(args.window_source) <= {s['source_block'] for s in plan['sources']}:
                parser.error('--window-source is absent from compiled probe plan')
            candidate = next(c for c in structure['candidates'] if c['hub'] == structure['selected_candidate'])
            options['window'] = {'sources': args.window_source, 'router': candidate['dispatcher_blocks']}
    elif args.range_start is not None or args.range_end is not None:
        if (args.range_start is None or args.range_end is None
                or int(args.range_start, 16) >= int(args.range_end, 16)):
            parser.error('a nonempty half-open range requires --range-start and --range-end')
        options['range'] = [args.range_start, args.range_end]
        if args.offset is not None and not start <= int(args.range_start, 16) < int(args.range_end, 16) <= end:
            parser.error('capture range must be within the known target span')

    helper = Path(__file__).with_name('capture_device.js').read_text(encoding='utf-8-sig')
    source = helper + '\n' + Path(args.script).read_text(encoding='utf-8-sig')
    ensure_typing_compat()
    import frida
    output = Path(args.output)
    if args.summary and (Path(args.summary).exists() or Path(args.summary).resolve() == output.resolve()):
        parser.error('--summary must name a new file distinct from --output')
    with output.open('xb') as stream:
        writer = CaptureWriter(stream, args.max_bytes, args.max_calls, args.max_events,
                               args.run_id, plan['plan_id'] if probe else None)
        started = time.monotonic()
        session = None
        try:
            device = frida.get_device_manager().add_remote_device(args.device)
            session = device.attach(args.pid)
            session.on('detached', lambda *_args: writer.stop('device_detached'))
            script = session.create_script(source)
            script.on('message', writer.message)
            script.load()
            params = [args.module, args.symbol, args.run_id]
            if probe:
                params.append(plan)
            script.exports_sync.configure(*params, options)
            started = time.monotonic()
            print('READY', flush=True)
            if not writer.done.wait(args.timeout):
                writer.stop('wall_clock_limit')
        except KeyboardInterrupt:
            writer.stop('interrupted')
        finally:
            writer.stop('host_error')
            if session is not None and not session.is_detached:
                try:
                    session.detach()
                except frida.InvalidOperationError:
                    if not session.is_detached:
                        raise
            summary = writer.summary(round(time.monotonic() - started, 6))
            summary['limits']['wall_seconds'] = args.timeout
            if args.summary:
                with Path(args.summary).open('x', encoding='utf-8') as report:
                    json.dump(summary, report, indent=2)
                    report.write('\n')
            print(json.dumps(summary), flush=True)
    if writer.reason in ('script_error', 'protocol_error', 'host_error'):
        raise SystemExit('capture stopped: ' + writer.reason)
