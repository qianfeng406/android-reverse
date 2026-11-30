"""Collect live traces from the repository's two Android teaching fixtures."""
import argparse
import hashlib
import json
import math
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from capture_host import read_artifact
from probe import digest as plan_digest

HERE = Path(__file__).resolve().parent
FIXTURES = {
    'route_score': ('libroute_fla.so', {0, 1, 2, 5, 10, 30, -5, -33, 127},
                    re.compile(r'RESULT:(-?\d+):(-?\d+)')),
    'lesson_score': ('libflatten_fla_android.so', {0, 1, 2, 5, 10, 30, -5},
                     re.compile(r'lesson_score\((-?\d+)\) = (-?\d+)')),
}
REMOTE_DIR = re.compile(r'/tmp/deobf-fixture\.[A-Za-z0-9]{8}')
PID = re.compile(r'PID=([1-9]\d*)(?:; attach Frida, then press Enter\.)?')


class FixtureCaptureError(RuntimeError):
    pass


def _match(pattern, value, label):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise FixtureCaptureError('invalid ' + label)
    return value


def _seconds(value, label):
    if (type(value) not in (int, float) or not math.isfinite(value)
            or not 1 <= value <= 600):
        raise FixtureCaptureError(label + ' must be between 1 and 600 seconds')
    return float(value)


def _remaining(deadline):
    timeout = deadline - time.monotonic()
    if timeout <= 0:
        raise FixtureCaptureError('fixture capture timed out')
    return timeout


def _run(args, deadline):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, encoding='utf-8', errors='replace',
                            timeout=_remaining(deadline), check=False)
    if result.returncode:
        raise FixtureCaptureError(f'{args[0]} exited {result.returncode}: {result.stdout[-1500:].strip()}')
    return result.stdout


class _Process:
    """Drain child output while another process is waiting for its readiness record."""

    def __init__(self, args, interactive=False):
        self.child = subprocess.Popen(args, stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      encoding='utf-8', errors='replace')
        self.changed = threading.Condition()
        self.lines = []
        self.output_size = 0
        self.ended = False
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self):
        with self.child.stdout as stream:
            for line in stream:
                with self.changed:
                    if self.output_size < 256 * 1024:
                        self.lines.append(line)
                        self.output_size += len(line)
                    self.changed.notify_all()
        with self.changed:
            self.ended = True
            self.changed.notify_all()

    def expect(self, pattern, deadline, label):
        checked = 0
        with self.changed:
            while True:
                for line in self.lines[checked:]:
                    match = pattern.fullmatch(line.strip())
                    if match:
                        return match
                if self.ended or time.monotonic() >= deadline:
                    raise FixtureCaptureError(f'{label} missing: {self.output()[-1500:].strip()}')
                checked = len(self.lines)
                self.changed.wait(max(0, deadline - time.monotonic()))

    def output(self):
        return ''.join(self.lines)

    def release(self):
        with self.child.stdin as stdin:
            stdin.write('\n')
            stdin.flush()

    def wait(self, deadline):
        self.child.wait(timeout=_remaining(deadline))
        self.thread.join(_remaining(deadline))
        if self.child.returncode:
            raise FixtureCaptureError(f'capture process exited {self.child.returncode}: {self.output()[-1500:].strip()}')
        if self.thread.is_alive():
            raise FixtureCaptureError('capture subprocess output did not close')

    def close(self):
        if self.child.poll() is None:
            self.child.kill()
            self.child.wait(timeout=3)
        if self.child.stdin is not None:
            self.child.stdin.close()
        self.thread.join(3)


def _results(output, pattern, expected):
    rows = []
    for line in output.splitlines():
        result = pattern.fullmatch(line.strip())
        if result:
            value, score = map(int, result.groups())
            if not -(2**31) <= score < 2**31:
                raise FixtureCaptureError('runner emitted a result outside int32')
            rows.append({'input': value, 'result': score})
    if len(rows) != len(expected) or {row['input'] for row in rows} != expected:
        raise FixtureCaptureError('runner did not emit one result for each fixture input')
    return rows


def _offset_target(binary, fixture):
    from elftools.elf.elffile import ELFFile
    with binary.open('rb') as handle:
        elf = ELFFile(handle)
        if elf['e_machine'] != 'EM_AARCH64':
            raise FixtureCaptureError('fixture library is not ARM64')
        symbols = {(s['st_value'], s['st_size'])
                   for section in elf.iter_sections()
                   if section['sh_type'] in ('SHT_SYMTAB', 'SHT_DYNSYM')
                   for s in section.iter_symbols()
                   if s.name == fixture and s['st_info']['type'] == 'STT_FUNC' and s['st_size'] > 0}
        if len(symbols) != 1:
            raise FixtureCaptureError('fixture has no unambiguous sized function symbol')
        entry, size = next(iter(symbols))
        loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        if not loads or min(s['p_vaddr'] for s in loads) != 0:
            raise FixtureCaptureError('fixture ELF requires a zero-based load image')
        if not any(s['p_flags'] & 1 and s['p_vaddr'] <= entry
                   and entry + size <= s['p_vaddr'] + s['p_memsz'] for s in loads):
            raise FixtureCaptureError('fixture function span is outside executable ELF segments')
    return ['--offset', hex(entry), '--function-size', str(size)]


def _publish(sources, destinations):
    created = []
    try:
        for source, destination in zip(sources, destinations):
            with destination.open('xb') as writer:
                created.append(destination)
                with source.open('rb') as reader:
                    shutil.copyfileobj(reader, writer)
    except BaseException:
        for path in created:
            path.unlink()
        raise


def collect_fixture(spec, phase, output_jsonl, run_id, plan_path=None):
    """Capture a verified fixture through an existing ADB and Frida tunnel."""
    base = Path.cwd()
    if not isinstance(spec, dict):
        descriptor = Path(spec).resolve()
        base = descriptor.parent
        try:
            spec = json.loads(descriptor.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError) as exc:
            raise FixtureCaptureError('cannot read fixture descriptor: ' + str(exc)) from exc
    if not isinstance(spec, dict):
        raise FixtureCaptureError('fixture descriptor must be a JSON object')
    fixture = spec.get('fixture')
    if fixture not in FIXTURES or phase not in ('d1', 'd3'):
        raise FixtureCaptureError('expected a known fixture and phase d1 or d3')
    module, expected_inputs, result_pattern = FIXTURES[fixture]
    _match(r'[A-Za-z0-9_.-]{1,128}', run_id, 'run ID')
    host = _match(r'(?:[A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*',
                  spec.get('ssh_host'), 'SSH destination')
    endpoint = _match(r'(?:127\.0\.0\.1|localhost):[1-9]\d{0,4}',
                      spec.get('frida_device'), 'Kali Frida tunnel address')
    if int(endpoint.rsplit(':', 1)[1]) > 65535:
        raise FixtureCaptureError('invalid Kali Frida port')
    runner_path = _match(r'/data/local/tmp/[A-Za-z0-9_.-]+', spec.get('adb_runner'), 'fixture runner path')
    runner_names = {'route_score': {'route_trace_runner'}, 'lesson_score': {'trace_runner_android'}}
    if runner_path.rsplit('/', 1)[1] not in runner_names[fixture]:
        raise FixtureCaptureError('runner basename does not match the selected fixture')
    device_library = '/data/local/tmp/' + module
    if not isinstance(spec.get('binary'), (str, Path)):
        raise FixtureCaptureError('fixture descriptor requires a local binary path')
    binary = (base / spec['binary']).resolve()
    if binary.name != module:
        raise FixtureCaptureError('local library basename does not match the selected fixture')
    try:
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    except OSError as exc:
        raise FixtureCaptureError('cannot read fixture binary: ' + str(exc)) from exc
    plan = None
    if phase == 'd3':
        if plan_path is None:
            raise FixtureCaptureError('D3 requires a compiled probe plan')
        try:
            plan = read_artifact(plan_path)
        except (OSError, ValueError, AttributeError) as exc:
            raise FixtureCaptureError('cannot read compiled probe plan: ' + str(exc)) from exc
        if not isinstance(plan, dict) or plan.get('plan_id') != plan_digest(
                {key: value for key, value in plan.items() if key != 'plan_id'}):
            raise FixtureCaptureError('compiled probe plan identity is invalid')
        if plan.get('binary_id') != digest or plan.get('function') != fixture:
            raise FixtureCaptureError('compiled probe plan does not match fixture binary and function')
    elif plan_path is not None:
        raise FixtureCaptureError('D1 does not take a compiled probe plan')
    if type(spec.get('offset', False)) is not bool:
        raise FixtureCaptureError('offset must be a boolean')
    target = _offset_target(binary, fixture) if spec.get('offset') else ['--symbol', fixture]
    adb = ['adb']
    if spec.get('adb_serial') is not None:
        adb += ['-s', _match(r'[A-Za-z0-9_.:-]+', spec['adb_serial'], 'ADB serial')]
    transport = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8']
    ssh = ['ssh', '-T', *transport, host]
    scp = ['scp', '-q', *transport]
    duration = _seconds(spec.get('timeout', 90), 'timeout')
    ready_timeout = _seconds(spec.get('ready_timeout', 25), 'ready_timeout')
    deadline = time.monotonic() + duration
    output = Path(output_jsonl).resolve()
    summary_file = output.with_suffix('.summary.json')
    log_file = output.with_suffix('.runner.log')
    destinations = [output, summary_file, log_file]
    if len(set(destinations)) != 3 or any(p.exists() for p in destinations):
        raise FixtureCaptureError('capture and sidecars require three new output paths')
    if not output.parent.is_dir():
        raise FixtureCaptureError('capture output parent does not exist')

    def verify_device():
        line = _run([*adb, 'shell', 'sha256sum', device_library], deadline).strip()
        if not line or line.split()[0] != digest:
            raise FixtureCaptureError('fixture device library SHA-256 does not match local binary')

    remote = None
    runner = collector = None
    pid = None
    try:
        verify_device()
        remote = _match(REMOTE_DIR, _run([*ssh, 'mktemp -d /tmp/deobf-fixture.XXXXXXXX'], deadline).strip(),
                        'remote capture directory')
        script, agent = ('host_collect.py', 'collect.js') if phase == 'd1' else ('host_probe.py', 'collect_probes.js')
        files = [str(HERE / name) for name in (script, agent, 'capture_host.py', 'capture_device.js')]
        _run([*scp, *files, host + ':' + remote + '/'], deadline)
        if plan is not None:
            _run([*scp, str(Path(plan_path).resolve()), host + ':' + remote + '/plan.json'], deadline)
        runner = _Process([*adb, 'shell', runner_path], interactive=True)
        pid = runner.expect(PID, min(deadline, time.monotonic() + ready_timeout), 'runner PID')[1]
        argv = ['python3', '-u', script, '--device', endpoint, '--pid', pid, '--script', agent,
                '--module', module, *target, '--run-id', run_id, '--output', 'capture.jsonl',
                '--summary', 'summary.json', '--max-calls', str(len(expected_inputs)),
                '--timeout', str(_remaining(deadline))]
        if plan is not None:
            argv += ['--plan', 'plan.json']
        if spec.get('pythonpath') is not None:
            pythonpath = _match(r'/[A-Za-z0-9_./-]+', spec['pythonpath'], 'Kali Python path')
            argv = ['env', 'PYTHONPATH=' + pythonpath, *argv]
        command = (f'cd {shlex.quote(remote)} && echo $$ > collector.pid && exec timeout --kill-after=3s '
                   + str(_remaining(deadline)) + 's ' + shlex.join(argv))
        collector = _Process([*ssh, command])
        collector.expect(re.compile('READY'), min(deadline, time.monotonic() + ready_timeout), 'collector READY')
        runner.release()
        runner.wait(deadline)
        collector.wait(deadline)
        results = _results(runner.output(), result_pattern, expected_inputs)
        verify_device()
        with tempfile.TemporaryDirectory(prefix='.fixture-capture-', dir=output.parent) as stage:
            staged_capture = Path(stage) / 'capture.jsonl'
            staged_summary = Path(stage) / 'summary.json'
            staged_log = Path(stage) / 'runner.log'
            _run([*scp, host + ':' + remote + '/capture.jsonl', str(staged_capture)], deadline)
            _run([*scp, host + ':' + remote + '/summary.json', str(staged_summary)], deadline)
            summary = json.loads(staged_summary.read_text(encoding='utf-8'))
            if (summary.get('run_id') != run_id or summary.get('jsonl_bytes') != staged_capture.stat().st_size
                    or summary.get('plan_id') != (plan['plan_id'] if plan is not None else None)):
                raise FixtureCaptureError('copied capture does not match its summary')
            if not summary.get('complete_calls'):
                raise FixtureCaptureError('fixture produced no complete captured calls')
            staged_log.write_text(runner.output(), encoding='utf-8')
            _publish([staged_capture, staged_summary, staged_log], destinations)
        return {'capture': str(output), 'summary_path': str(summary_file), 'runner_log': str(log_file),
                'summary': summary, 'results': results}
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise FixtureCaptureError(str(exc)) from exc
    finally:
        if runner is not None and runner.child.poll() is None and pid is not None:
            kill_runner = f'if [ "$(readlink /proc/{pid}/exe)" = {runner_path} ]; then kill {pid}; fi'
            _cleanup([*adb, 'shell', kill_runner])
        for child in (runner, collector):
            if child is not None:
                try:
                    child.close()
                except (OSError, subprocess.TimeoutExpired):
                    pass
        if remote is not None:
            cleanup = (f'if [ -f {remote}/collector.pid ]; then '
                       f'p=$(cat {remote}/collector.pid); case "$p" in *[!0-9]*|"") ;; '
                       f'*) if [ "$(readlink /proc/$p/cwd)" = {remote} ]; then kill "$p"; fi ;; esac; fi; '
                       f'rm -rf -- {remote}')
            _cleanup([*ssh, cleanup])


def _cleanup(argv):
    try:
        _run(argv, time.monotonic() + 8)
    except (FixtureCaptureError, OSError, subprocess.TimeoutExpired):
        # The remote collector also has its own hard timeout.
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec', required=True)
    parser.add_argument('--phase', required=True, choices=('d1', 'd3'))
    parser.add_argument('--output', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--plan')
    args = parser.parse_args()
    try:
        result = collect_fixture(args.spec, args.phase, args.output, args.run_id, args.plan)
    except FixtureCaptureError as exc:
        parser.exit(1, str(exc) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
