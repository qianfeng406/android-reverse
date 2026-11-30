import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fixture_capture import FixtureCaptureError, collect_fixture

REMOTE = '/tmp/deobf-fixture.AbCd5678'
RUNNER_OUTPUT = 'PID=123\n' + ''.join(f'RESULT:{i}:{i + 1}\n' for i in (0, 1, 2, 5, 10, 30, -5, -33, 127))


class FakeProcess:
    def __init__(self, runner, ready):
        self.runner = runner
        self.ready = ready
        self.released = self.closed = False
        self.child = self

    def expect(self, pattern, _deadline, _label):
        if self.runner:
            return pattern.fullmatch('PID=123')
        if not self.ready:
            raise FixtureCaptureError('collector READY missing')
        return pattern.fullmatch('READY')

    def release(self):
        self.released = True

    def wait(self, _deadline):
        self.closed = True

    def poll(self):
        return 0 if self.closed else None

    def close(self):
        self.closed = True

    def output(self):
        return RUNNER_OUTPUT if self.runner else 'READY'


class FixtureCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binary = self.root / 'libroute_fla.so'
        self.binary.write_bytes(b'teaching fixture')
        self.output = self.root / 'capture.jsonl'
        self.spec = {'fixture': 'route_score', 'binary': str(self.binary), 'adb_runner':
                     '/data/local/tmp/route_trace_runner', 'ssh_host': 'kali@fixture-host',
                     'frida_device': '127.0.0.1:28413', 'timeout': 30, 'ready_timeout': 5}
        self.calls = []
        self.ready = True
        self.correct_hash = True
        self.children = []

    def run_command(self, command, _deadline):
        from hashlib import sha256
        self.calls.append(command)
        if 'sha256sum' in command:
            digest = sha256(self.binary.read_bytes()).hexdigest() if self.correct_hash else '0' * 64
            return digest + '  /data/local/tmp/libroute_fla.so\n'
        if 'mktemp' in command[-1]:
            return REMOTE + '\n'
        if command[-2].endswith(':/tmp/deobf-fixture.AbCd5678/capture.jsonl'):
            Path(command[-1]).write_bytes(b'{}\n')
        if command[-2].endswith(':/tmp/deobf-fixture.AbCd5678/summary.json'):
            Path(command[-1]).write_text(json.dumps({'run_id': 'test-run', 'plan_id': None,
                                                    'jsonl_bytes': 3, 'complete_calls': 9}))
        return ''

    def new_process(self, _command, interactive=False):
        child = FakeProcess(interactive, self.ready)
        self.children.append(child)
        return child

    def capture(self):
        with patch('fixture_capture._run', side_effect=self.run_command), patch(
                'fixture_capture._Process', side_effect=self.new_process):
            return collect_fixture(self.spec, 'd1', self.output, 'test-run')

    def test_waits_for_ready_and_publishes_verified_outputs(self):
        result = self.capture()
        self.assertTrue(self.children[0].released)
        self.assertTrue(all(child.closed for child in self.children))
        self.assertEqual(len(result['results']), 9)
        self.assertEqual(self.output.read_bytes(), b'{}\n')
        self.assertTrue(Path(result['summary_path']).is_file())
        self.assertTrue(Path(result['runner_log']).is_file())
        self.assertTrue(any('rm -rf -- ' + REMOTE in command[-1] for command in self.calls))

    def test_readiness_failure_never_releases_and_cleans_up(self):
        self.ready = False
        with self.assertRaisesRegex(FixtureCaptureError, 'READY missing'):
            self.capture()
        self.assertFalse(self.children[0].released)
        self.assertTrue(all(child.closed for child in self.children))
        self.assertFalse(self.output.exists())
        self.assertTrue(any('kill 123' in command[-1] for command in self.calls))
        self.assertTrue(any('rm -rf -- ' + REMOTE in command[-1] for command in self.calls))

    def test_mismatched_device_hash_stops_before_runner_and_copy(self):
        self.correct_hash = False
        with self.assertRaisesRegex(FixtureCaptureError, 'SHA-256'):
            self.capture()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.children, [])

    def test_existing_output_is_never_replaced(self):
        self.output.write_bytes(b'previous')
        with self.assertRaisesRegex(FixtureCaptureError, 'new output paths'):
            self.capture()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.output.read_bytes(), b'previous')


if __name__ == '__main__':
    unittest.main()
