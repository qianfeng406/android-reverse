"""Exercise D0 static export using a stripped ARM64 fixture and explicit ranges."""
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile


ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / 'tests/fixtures/lesson_score'
BINARY = FIXTURE / 'libflatten_fla_android.so'
LISTING = FIXTURE / 'lesson_score_trace_disasm.txt'
RVA, SIZE = 0x15fc, 0x300


def stripped_fixture():
    """Hide the fixture's static symbols and its dynamic lesson_score entry.

    Preserve code and unwind data without requiring a platform cross-strip tool.
    The resulting file is used only as input to offline ELF inspection.
    """
    data = bytearray(BINARY.read_bytes())
    elf = ELFFile(io.BytesIO(data))
    index = elf.get_section_index('.symtab')
    section_header = elf['e_shoff'] + index * elf['e_shentsize']
    struct.pack_into('<I', data, section_header + 4, 1)  # SHT_PROGBITS
    dynsym = elf.get_section_by_name('.dynsym')
    for index, symbol in enumerate(dynsym.iter_symbols()):
        if symbol.name == 'lesson_score':
            size = dynsym['sh_entsize']
            offset = dynsym['sh_offset'] + index * size
            data[offset:offset + size] = bytes(size)
    return data


class StaticRvaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.binary = self.work / 'stripped.so'
        self.output = self.work / 'out'
        self.data = stripped_fixture()
        self.binary.write_bytes(self.data)
        self.lines = [line for line in LISTING.read_text(encoding='utf-8').splitlines()
                      if re.match(r'^\s*[0-9a-f]+:', line)]
        self.listing = self.work / 'listing.txt'
        self.write_listing(self.lines)
        self.run_cli('init', '--binary', self.binary, '--output', self.output)

    def write_listing(self, lines):
        self.listing.write_text('\n'.join(lines) + '\n', encoding='utf-8')

    def run_cli(self, *args, success=True):
        result = subprocess.run([sys.executable, str(ROOT / 'cli.py'), *map(str, args)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result.stderr

    def run_static(self, *args, function='anonymous', success=True):
        return self.run_cli('static', '--binary', self.binary, '--disasm', self.listing,
                            '--function', function, '--output', self.output, *args,
                            success=success)

    def export_range(self, start=RVA, size=SIZE, success=True):
        return self.run_static('--function-rva', hex(start), '--function-size', hex(size),
                               success=success)

    def assert_no_static_artifacts(self):
        self.assertFalse((self.output / 'instruction_table.json').exists())
        self.assertFalse((self.output / 'static_cfg.json').exists())

    def artifact(self, name):
        return json.loads((self.output / (name + '.json')).read_text(encoding='utf-8'))

    def update_binary(self):
        self.binary.write_bytes(self.data)
        self.run_cli('init', '--binary', self.binary, '--output', self.output)

    def test_stripped_function_requires_range_and_exports_from_fde(self):
        self.run_static(success=False)
        self.assert_no_static_artifacts()
        self.export_range()
        table = self.artifact('instruction_table')
        cfg = self.artifact('static_cfg')
        instructions = table['data']['instructions']
        self.assertEqual(table['data']['function'], 'anonymous')
        self.assertEqual([int(item['module_offset'], 16) for item in instructions],
                         list(range(RVA, RVA + SIZE, 4)))
        elf = ELFFile(io.BytesIO(self.data))
        text = elf.get_section_by_name('.text')
        offset = RVA - text['sh_addr']
        code = text.data()[offset:offset + SIZE]
        self.assertEqual(b''.join(bytes.fromhex(item['bytes']) for item in instructions), code)
        function_range = table['data']['function_range']
        self.assertEqual(function_range, cfg['data']['function_range'])
        self.assertEqual(function_range['start'], hex(RVA))
        self.assertEqual(function_range['end_exclusive'], hex(RVA + SIZE))
        self.assertEqual(function_range['size'], SIZE)
        self.assertEqual(function_range['address_basis'], 'module_rva')
        self.assertEqual(function_range['boundary_source'], 'eh_frame_fde')
        self.assertEqual(function_range['bytes_sha256'], hashlib.sha256(code).hexdigest())
        self.assertEqual(table['binary_id'], hashlib.sha256(self.data).hexdigest())

    def test_existing_named_function_still_exports_without_range_flags(self):
        self.binary = BINARY
        self.listing = LISTING
        self.run_cli('init', '--binary', self.binary, '--output', self.output)
        self.run_static(function='lesson_score')
        table = self.artifact('instruction_table')['data']
        self.assertEqual(table['function'], 'lesson_score')
        self.assertEqual(len(table['instructions']), SIZE // 4)
        self.assertEqual(table['instructions'][0]['module_offset'], hex(RVA))

        self.run_static('--function-rva', hex(RVA), '--function-size', SIZE,
                        function='lesson_score')
        explicit = self.artifact('instruction_table')['data']
        self.assertEqual(explicit['instructions'], table['instructions'])
        self.assertEqual(explicit['function_range']['boundary_source'], 'elf_symbol')

    def test_explicit_range_requires_both_flags(self):
        for flag, value in [('--function-rva', RVA), ('--function-size', SIZE)]:
            with self.subTest(flag=flag):
                error = self.run_static(flag, hex(value), success=False)
                self.assertIn('supplied together', error)
                self.assert_no_static_artifacts()

    def test_explicit_range_rejects_unaligned_or_empty_values(self):
        for start, size in [(RVA + 1, SIZE), (RVA, SIZE - 1), (RVA, 0)]:
            with self.subTest(start=start, size=size):
                error = self.export_range(start, size, success=False)
                self.assertIn('aligned ARM64 address range', error)
                self.assert_no_static_artifacts()

    def test_exact_fde_start_and_size_required(self):
        cases = [(RVA, SIZE - 4, self.lines[:-1]),
                 (RVA - 4, SIZE, ['15f8: ret'] + self.lines[:-1])]
        for start, size, lines in cases:
            with self.subTest(start=start, size=size):
                self.write_listing(lines)
                error = self.export_range(start, size, success=False)
                self.assertIn('exact unambiguous .eh_frame FDE', error)
                self.assert_no_static_artifacts()

    def test_exact_fde_rejected_inside_differently_named_function_symbol(self):
        original = BINARY.read_bytes()
        symbols = ELFFile(io.BytesIO(original)).get_section_by_name('.dynsym')
        index = next(index for index, symbol in enumerate(symbols.iter_symbols())
                     if symbol.name == 'lesson_score')
        entry_size = symbols['sh_entsize']
        offset = symbols['sh_offset'] + index * entry_size
        self.data[offset:offset + entry_size] = original[offset:offset + entry_size]
        # Keep the FDE exact while the restored symbol starts one instruction earlier.
        struct.pack_into('<QQ', self.data, offset + 8, RVA - 4, SIZE + 4)
        self.update_binary()

        error = self.export_range(success=False)
        self.assertIn('disagrees with an ELF function symbol', error)
        self.assert_no_static_artifacts()

    def test_range_without_eh_frame_rejected(self):
        elf = ELFFile(io.BytesIO(self.data))
        section = elf.get_section_by_name('.eh_frame')
        string_table = elf.get_section(elf['e_shstrndx'])
        self.data[string_table['sh_offset'] + section['sh_name']] = ord('_')
        self.update_binary()
        error = self.export_range(success=False)
        self.assertIn('exact .eh_frame FDE', error)
        self.assert_no_static_artifacts()

    def test_nonexecutable_load_rejected_even_with_exact_fde(self):
        elf = ELFFile(io.BytesIO(self.data))
        for index, segment in enumerate(elf.iter_segments()):
            if segment['p_type'] == 'PT_LOAD' and segment['p_vaddr'] <= RVA < (
                segment['p_vaddr'] + segment['p_filesz']
            ):
                program_header = elf['e_phoff'] + index * elf['e_phentsize']
                struct.pack_into('<I', self.data, program_header + 4,
                                 segment['p_flags'] & ~1)  # PF_X
        self.update_binary()
        error = self.export_range(success=False)
        self.assertIn('file-backed executable ELF bytes', error)
        self.assert_no_static_artifacts()

    def test_unmapped_range_rejected(self):
        self.write_listing(['5000: ret'])
        error = self.export_range(0x5000, 4, success=False)
        self.assertIn('executable ELF load segment', error)
        self.assert_no_static_artifacts()

    def test_stale_or_incomplete_listing_rejected(self):
        cases = [
            ('complete function RVA extent', self.lines[:-1]),
            ('disassembly mismatch', ['15fc: nop'] + self.lines[1:]),
            ('listing bytes differ', ['15fc: 00 00 00 00 sub sp, sp, #32'] + self.lines[1:]),
        ]
        for expected_error, lines in cases:
            with self.subTest(expected_error=expected_error):
                self.write_listing(lines)
                error = self.export_range(success=False)
                self.assertIn(expected_error, error)
                self.assert_no_static_artifacts()


if __name__ == '__main__':
    unittest.main()
