"""Re-execute the two standalone int32 fixtures and compare business-block visits."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30


def execute(binary, symbol, value, anchors=()):
    if symbol not in ('lesson_score', 'route_score'):
        raise ValueError('fixture runner expects lesson_score or route_score')
    with Path(binary).open('rb') as stream:
        elf = ELFFile(stream)
        sym = elf.get_section_by_name('.dynsym').get_symbol_by_name(symbol)[0]
        entry, size = sym['st_value'], sym['st_size']
        sec = elf.get_section(sym['st_shndx'])
        stream.seek(sec['sh_offset'] + entry - sec['sh_addr'])
        code = stream.read(size)
    machine = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    page = entry & ~4095
    machine.mem_map(page, ((entry + size - page + 4095) // 4096) * 4096)
    machine.mem_write(entry, code)
    stack, end = 0x30000000, 0x50000000
    machine.mem_map(stack, 65536)
    machine.reg_write(UC_ARM64_REG_SP, stack + 65536)
    machine.reg_write(UC_ARM64_REG_X0, value & 0xffffffff)
    machine.reg_write(UC_ARM64_REG_X30, end)
    sequence = []
    def visit(uc, pc, length, _):
        if not entry <= pc < entry + size:
            raise ValueError('fixture left its defined code range')
        if pc in anchors:
            sequence.append(pc)
    machine.hook_add(UC_HOOK_CODE, visit)
    machine.emu_start(entry, end, count=200000)
    if machine.reg_read(UC_ARM64_REG_PC) != end:
        raise ValueError('fixture did not return within instruction budget')
    word = machine.reg_read(UC_ARM64_REG_X0) & 0xffffffff
    return word - (1 << 32) if word >> 31 else word, sequence


def compare(original, patched, name, inputs, origins, report_path):
    anchors = {int(address, 16) for address in origins}
    cases = []
    def digest(path):
        return hashlib.sha256(b''.join(struct.pack('<Q', x) for x in path)).hexdigest()
    for value in inputs:
        a, left = execute(original, name, value, anchors)
        b, right = execute(patched, name, value, anchors)
        prefix = next((n for n,(x,y) in enumerate(zip(left,right)) if x != y), min(len(left),len(right)))
        cases.append({'input':value, 'original_result':a, 'patched_result':b,
                      'original_path_sha256':digest(left), 'patched_path_sha256':digest(right),
                      'original_visits':len(left), 'patched_visits':len(right),
                      'first_difference':None if left == right else
                          {'ordinal':prefix,'original':left[prefix:prefix+1],'patched':right[prefix:prefix+1]},
                      'match':bool(left and a == b and left == right)})
    result = {'status':'passed' if cases and all(c['match'] for c in cases) else 'failed',
              'method':'unicorn_fixture_origin_sequence','function':name,
              'original_sha256':hashlib.sha256(Path(original).read_bytes()).hexdigest(),
              'patched_sha256':hashlib.sha256(Path(patched).read_bytes()).hexdigest(),'cases':cases}
    Path(report_path).write_text(json.dumps(result,indent=2),encoding='utf-8')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('function')
    parser.add_argument('binary')
    parser.add_argument('value',type=int)
    args = parser.parse_args()
    print('RESULT:%d' % execute(args.binary,args.function,args.value)[0])
