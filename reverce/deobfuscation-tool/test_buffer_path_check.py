"""Check bounded AArch64 output effects independently of deobfuscation."""
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from buffer_path_check import buffer_size, compare, execute
from v2_quality import read_json


START = 0x2000
STORE = '200000b9'  # str w0, [x1]
LOAD = '220040b9'   # ldr w2, [x1]
RET = 'c0035fd6'


@unittest.skipUnless(find_spec('unicorn'), 'Unicorn buffer runner unavailable')
class BufferPathCheckTests(unittest.TestCase):
    def test_records_order_address_width_and_value(self):
        output, trace = execute(START, bytes.fromhex(STORE + LOAD + RET), 0x12345678, 4)
        self.assertEqual(output, '78563412')
        self.assertEqual(trace, [('write', 0, 4, '78563412'), ('read', 0, 4, '78563412')])

    def test_execution_rejects_access_and_abi_violations(self):
        scenarios = [
            ('200400b9' + RET, 'outside the stack and declared output buffer'),  # str w0,[x1,#4]
            ('22805f38' + STORE + RET, 'outside the stack and declared output buffer'),  # ldurb w2,[x1,#-8]
            ('130080d2' + STORE + RET, 'did not restore SP or a preserved register'),  # mov x19,#0
            ('ff4300d1' + STORE + RET, 'did not restore SP or a preserved register'),  # sub sp,sp,#16
            ('00000014', 'instruction budget'),  # b .
            ('01000014', 'left the D0 extent'),  # b next, outside the extent
            (RET, 'did not write'),
        ]
        for code, error in scenarios:
            with self.subTest(code=code):
                with self.assertRaisesRegex(ValueError, error):
                    execute(START, bytes.fromhex(code), 7, 4)

    def test_same_output_with_extra_read_fails_access_comparison(self):
        verification = {'original_sha256': 'a' * 64, 'patched_sha256': 'b' * 64, 'plan_hash': 'c' * 64}
        with TemporaryDirectory() as directory:
            path = Path(directory)/'report.json'
            with patch('buffer_path_check.load_extent', side_effect=[
                (START, bytes.fromhex(STORE + RET)), (START, bytes.fromhex(STORE + LOAD + RET)),
            ]):
                compare('original', 'patched', 'fixture', {}, 4, [1], verification, path)
            report = read_json(path)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['plan_hash'], verification['plan_hash'])
        case = report['cases'][0]
        self.assertEqual(case['original_output'], case['patched_output'])
        self.assertEqual(case['first_difference']['ordinal'], 1)
        self.assertEqual(case['first_difference']['patched'], [['read', 0, 4, '01000000']])


class BufferConfigurationTests(unittest.TestCase):
    def test_size_must_be_bounded_integer(self):
        self.assertEqual(buffer_size({'size': 4}), 4)
        for settings in ({}, {'size': 0}, {'size': True}, {'size': 65536}, {'size': 4, 'skip': True}):
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError):
                    buffer_size(settings)
