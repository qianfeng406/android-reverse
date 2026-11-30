"""Compare the memory effects of a bounded standalone AArch64 buffer writer."""
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from static_export import extent_boundary, function_extent
from v2_quality import write_report


PAGE = 4096
MAX_BUFFER = 1024
MAX_EXTENT = 16384
MAX_CASES = 1024
MAX_INSTRUCTIONS = 10000
MAX_ACCESSES = 4096
GUARD = bytes.fromhex('a53c9d6107e2f445')
STACK = 0x1000000000
STACK_SIZE = 65536
OUTPUT = 0x2000000000
STOP = 0x3000000000


def buffer_size(settings):
    if (not isinstance(settings, dict) or set(settings) != {'size'}
            or type(settings['size']) is not int or not 0 < settings['size'] <= MAX_BUFFER):
        raise ValueError('buffer_path_check requires a size from 1 to %d bytes' % MAX_BUFFER)
    return settings['size']


def load_extent(binary, function, extent, expected_sha, *, original):
    start, end = function_extent(extent['start'], extent['size'])
    if (not 0 <= start < end <= STACK or end - start > MAX_EXTENT
            or extent['end_exclusive'] != hex(end) or extent['address_basis'] != 'module_rva'):
        raise ValueError('buffer path check requires a bounded D0 module RVA extent')
    with Path(binary).open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_DYN' or elf.elfclass != 64 or not elf.little_endian:
            raise ValueError('buffer path check requires an AArch64 ELF64 shared object')
        loads = [segment for segment in elf.iter_segments() if segment['p_type'] == 'PT_LOAD']
        overlaps = [segment for segment in loads if segment['p_vaddr'] < end
                    and segment['p_vaddr'] + segment['p_memsz'] > start]
        if len(overlaps) != 1 or min(segment['p_vaddr'] for segment in loads) != 0:
            raise ValueError('buffer routine requires one unambiguous executable load segment')
        segment = overlaps[0]
        offset = segment['p_offset'] + start - segment['p_vaddr']
        if (not segment['p_flags'] & 1 or start < segment['p_vaddr']
                or end > segment['p_vaddr'] + min(segment['p_filesz'], segment['p_memsz'])
                or extent['code_file_offset'] != hex(offset)):
            raise ValueError('buffer routine does not match the file-backed D0 extent')
        boundary = extent_boundary(elf, function, start, end)
        if any(extent.get(key) != value for key, value in boundary.items()):
            raise ValueError('buffer routine boundary disagrees with D0')
        stream.seek(offset)
        code = stream.read(end - start)
        stream.seek(0)
        hasher = sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            hasher.update(chunk)
    if len(code) != end - start or hasher.hexdigest() != expected_sha:
        raise ValueError('buffer path check binary changed or has incomplete code')
    if original and (extent['elf_sha256'] != expected_sha or sha256(code).hexdigest() != extent['bytes_sha256']):
        raise ValueError('buffer routine bytes disagree with D0')
    return start, code


def execute(start, code, value, size):
    from unicorn import (Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_EXEC)
    from unicorn import arm64_const as arm

    machine = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    end = start + len(code)
    page = start & -PAGE
    region_size = ((end - page + PAGE - 1) // PAGE) * PAGE
    machine.mem_map(page, region_size)
    machine.mem_write(start, code)
    machine.mem_protect(page, region_size, UC_PROT_READ | UC_PROT_EXEC)
    machine.mem_map(STACK, STACK_SIZE)
    machine.mem_map(OUTPUT, PAGE)
    initial_sp = STACK + STACK_SIZE
    out = OUTPUT + len(GUARD)
    machine.mem_write(OUTPUT, GUARD + b'\xcc' * size + GUARD[::-1])
    machine.reg_write(arm.UC_ARM64_REG_X0, value & 0xffffffff)
    machine.reg_write(arm.UC_ARM64_REG_X1, out)
    machine.reg_write(arm.UC_ARM64_REG_SP, initial_sp)
    machine.reg_write(arm.UC_ARM64_REG_X30, STOP)
    # AAPCS64 preserves x19–x29, SP and the low halves of v8–v15. Preserve x18
    # as well because Android reserves it as the platform register.
    saved = [getattr(arm, 'UC_ARM64_REG_X%d' % x) for x in range(18, 30)]
    saved += [getattr(arm, 'UC_ARM64_REG_D%d' % x) for x in range(8, 16)]
    saved_values = {reg: 0x5a26000e41241000 + i for i, reg in enumerate(saved)}
    for reg, initial in saved_values.items():
        machine.reg_write(reg, initial)

    accesses = []
    errors = []
    last_word = None
    data_accesses = 0

    def stop(reason):
        errors.append(reason)
        machine.emu_stop()

    def visit(uc, pc, length, _):
        nonlocal last_word
        if length != 4 or not start <= pc <= end - 4 or pc % 4:
            stop('instruction execution left the D0 extent')
            return
        last_word = int.from_bytes(code[pc - start:pc - start + 4], 'little')
        if (last_word & 0xfc000000 == 0x94000000                 # bl
                or last_word & 0xffe00000 == 0xd4000000        # exception-generating instruction
                or last_word & 0xfe000000 == 0xd6000000 and last_word != 0xd65f03c0):
            stop('expected a standalone leaf routine with a normal RET')

    def access(uc, kind, address, width, written, _):
        nonlocal data_accesses
        data_accesses += 1
        if data_accesses > MAX_ACCESSES:
            stop('data access budget exhausted')
        elif STACK <= address < address + width <= initial_sp:
            return
        elif not out <= address < address + width <= out + size:
            stop('memory access outside the stack and declared output buffer')
        elif kind == UC_MEM_WRITE and width > 8:
            stop('cannot capture the full output access value')
        else:
            write = kind == UC_MEM_WRITE
            bits = ((written & ((1 << (width * 8)) - 1)).to_bytes(width, 'little') if write
                    else bytes(uc.mem_read(address, width)))
            accesses.append(('write' if write else 'read', address - out, width, bits.hex()))

    machine.hook_add(UC_HOOK_CODE, visit)
    machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    try:
        machine.emu_start(start, STOP, count=MAX_INSTRUCTIONS)
    except UcError as exc:
        raise ValueError(errors[0] if errors else 'Unicorn execution fault: ' + str(exc)) from exc
    if errors:
        raise ValueError(errors[0])
    if machine.reg_read(arm.UC_ARM64_REG_PC) != STOP or last_word != 0xd65f03c0:
        raise ValueError('routine did not return normally within the instruction budget')
    if (machine.reg_read(arm.UC_ARM64_REG_SP) != initial_sp
            or any(machine.reg_read(reg) != initial for reg, initial in saved_values.items())):
        raise ValueError('routine did not restore SP or a preserved register')
    if bytes(machine.mem_read(OUTPUT, len(GUARD))) != GUARD or bytes(machine.mem_read(out + size, len(GUARD))) != GUARD[::-1]:
        raise ValueError('output guard changed')
    if not any(event[0] == 'write' for event in accesses):
        raise ValueError('routine did not write to the declared output buffer')
    return bytes(machine.mem_read(out, size)).hex(), accesses


def compare(original, patched, function, extent, size, inputs, verification, report_path):
    size = buffer_size({'size': size})
    if (not inputs or len(inputs) > MAX_CASES
            or any(type(value) is not int or not -(1 << 31) <= value < (1 << 32) for value in inputs)
            or len({value & 0xffffffff for value in inputs}) != len(inputs)):
        raise ValueError('buffer path check requires up to %d distinct AArch64 32-bit input words' % MAX_CASES)
    if find_spec('unicorn') is None:
        raise ValueError('buffer path check requires the Unicorn Python package')
    original_sha, patched_sha = (verification[key] for key in ('original_sha256', 'patched_sha256'))
    start, original_code = load_extent(original, function, extent, original_sha, original=True)
    _, patched_code = load_extent(patched, function, extent, patched_sha, original=False)

    def trace_hash(sequence):
        return sha256(json.dumps(sequence, separators=(',', ':')).encode('ascii')).hexdigest()

    cases = []
    for value in inputs:
        case = {'input': value, 'match': False}
        for side, code in [('original', original_code), ('patched', patched_code)]:
            try:
                output, sequence = execute(start, code, value, size)
            except ValueError as exc:
                case[side + '_error'] = str(exc)
            else:
                case.update({side + '_output': output, side + '_accesses': len(sequence),
                             side + '_memory_sha256': trace_hash(sequence)})
                if side == 'original':
                    original_sequence = sequence
                elif 'original_error' not in case:
                    if original_sequence != sequence:
                        index = next((i for i, pair in enumerate(zip(original_sequence, sequence))
                                      if pair[0] != pair[1]), min(len(original_sequence), len(sequence)))
                        case['first_difference'] = {'ordinal': index, 'original': original_sequence[index:index + 1],
                                                    'patched': sequence[index:index + 1]}
                    else:
                        case['first_difference'] = None
                        case['match'] = case['original_output'] == case['patched_output']
        cases.append(case)
    report = {'status': 'passed' if all(case['match'] for case in cases) else 'failed',
              'method': 'unicorn_memory_access_sequence', 'profile': 'emulator', 'function': function,
              'original_sha256': original_sha, 'patched_sha256': patched_sha,
              'plan_hash': verification['plan_hash'], 'cases': cases}
    write_report(report_path, report)
    return report
