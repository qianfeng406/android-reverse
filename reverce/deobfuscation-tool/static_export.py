"""Static ARM64 export from a saved llvm-objdump listing."""
from hashlib import sha256
from io import BytesIO
import re
import struct
from pathlib import Path


def parse_extent_number(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)', value):
        return int(value, 16 if value[:2].lower() == '0x' else 10)
    raise ValueError('expected a decimal or hexadecimal integer')


def function_extent(rva, size):
    if rva is None and size is None:
        return None
    if rva is None or size is None:
        raise ValueError('function_rva and function_size must be supplied together')
    start, size = parse_extent_number(rva), parse_extent_number(size)
    end = start + size
    if start < 0 or size <= 0 or start % 4 or size % 4 or end >= 2**64:
        raise ValueError('function extent must be a nonempty aligned ARM64 address range')
    return start, end


def classify(x):
    op = x['mnemonic']; target = None
    if op == 'b' or op == 'bl' or op.startswith('b.') or op in ('cbz','cbnz','tbz','tbnz'):
        operand = x['operands'].split(',')[-1].strip()
        match = re.match(r'^#?(?:0x)?([0-9a-fA-F]+)(?:\s|$|<)', operand)
        if match: target = int(match.group(1), 16)
    return op, target

def export(path, binary_id, function, binary, function_rva=None, function_size=None):
    extent = function_extent(function_rva, function_size)
    if extent is not None:
        return export_extent(path, binary_id, function, binary, *extent)
    lines = Path(path).read_text(encoding='utf-8').splitlines()
    label = re.compile(r'^\s*([0-9a-fA-F]+) <([^>]+)>:')
    insn = re.compile(r'^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+){0,4}([a-zA-Z][\w.]*)\s*(.*)$')
    active = False; items = []
    for n, line in enumerate(lines, 1):
        m = label.match(line)
        if m:
            if active: break
            active = m.group(2) == function
            continue
        m = insn.match(line) if active else None
        if m:
            address = int(m.group(1), 16)
            items.append({'module_offset': hex(address), 'mnemonic': m.group(2).lower(), 'operands': m.group(3).strip(), 'evidence': ['disasm:line:%d' % n]})
    if not items: raise ValueError('function not found in disassembly: ' + function)
    addresses = [int(x['module_offset'], 16) for x in items]
    if any(b != a + 4 for a, b in zip(addresses, addresses[1:])): raise ValueError('non-contiguous ARM64 instruction listing')
    # Verify instruction text against the exact ELF bytes; no trust in a stale listing.
    from elftools.elf.elffile import ELFFile
    with open(binary, 'rb') as f:
        elf = ELFFile(f)
        if elf['e_machine'] != 'EM_AARCH64': raise ValueError('binary is not ARM64')
        symbols = []
        for sec in elf.iter_sections():
            if sec['sh_type'] in ('SHT_SYMTAB', 'SHT_DYNSYM'):
                symbols.extend((sym['st_value'], sym['st_size']) for sym in sec.iter_symbols() if sym.name == function and sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] > 0)
        symbols = set(symbols)
        if len(symbols) != 1: raise ValueError('missing or ambiguous sized ELF function symbol: ' + function)
        symbol_start, symbol_size = next(iter(symbols))
        if addresses[0] != symbol_start or addresses[-1] + 4 != symbol_start + symbol_size: raise ValueError('listing does not cover complete ELF function symbol')
        section = next((sec for sec in elf.iter_sections() if sec['sh_addr'] <= addresses[0] and addresses[-1] + 4 <= sec['sh_addr'] + sec['sh_size']), None)
        if section is None: raise ValueError('instructions outside ELF sections')
        code = section.data()[addresses[0]-section['sh_addr']:addresses[-1]+4-section['sh_addr']]
    verify_listing(items, code, addresses[0])
    blocks = build_cfg(items)
    return {'function': function, 'instructions': items}, {'function': function, 'blocks': blocks}


def verify_listing(items, code, start):
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    decoded = list(Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN).disasm(code, start))
    if len(decoded) != len(items): raise ValueError('ELF disassembly length mismatch')
    for item, instruction in zip(items, decoded):
        if item['mnemonic'] != instruction.mnemonic: raise ValueError('disassembly mismatch at ' + item['module_offset'])
        supplied = item.pop('listing_bytes', None)
        if supplied is not None and supplied != instruction.bytes:
            raise ValueError('listing bytes differ from ELF at ' + item['module_offset'])
        item['bytes'] = instruction.bytes.hex()
        item['operands'] = instruction.op_str


def extent_listing(source, start, end):
    row = re.compile(r'^\s*([0-9a-fA-F]+):\s+(.*)$')
    opcode = re.compile(r'^(?:(?P<bytes>(?:[0-9a-fA-F]{2}\s+){4})|(?P<word>[0-9a-fA-F]{8})\s+)?'
                        r'(?P<mnemonic>[a-zA-Z][\w.]*)\s*(?P<operands>.*)$')
    items = []
    for number, line in enumerate(source.decode('utf-8-sig').splitlines(), 1):
        match = row.match(line)
        if match is None:
            continue
        address = int(match[1], 16)
        if not start <= address < end:
            continue
        instruction = opcode.fullmatch(match[2])
        if address != start + 4 * len(items) or instruction is None:
            raise ValueError('listing does not cover the complete function RVA extent in order')
        item = {'module_offset': hex(address), 'mnemonic': instruction['mnemonic'].lower(),
                'operands': instruction['operands'].strip(), 'evidence': ['disasm:line:%d' % number]}
        if instruction['bytes']:
            item['listing_bytes'] = bytes.fromhex(instruction['bytes'])
        elif instruction['word']:
            item['listing_bytes'] = int(instruction['word'], 16).to_bytes(4, 'little')
        items.append(item)
    if start + 4 * len(items) != end:
        raise ValueError('listing does not cover the complete function RVA extent')
    return items


def extent_boundary(elf, function, start, end):
    size = end - start
    confirmed = False
    for section in elf.iter_sections():
        if section['sh_type'] not in ('SHT_SYMTAB', 'SHT_DYNSYM'):
            continue
        for symbol in section.iter_symbols():
            if symbol['st_info']['type'] != 'STT_FUNC' or symbol['st_shndx'] == 'SHN_UNDEF':
                continue
            symbol_start, symbol_size = symbol['st_value'], symbol['st_size']
            overlaps = symbol_size > 0 and symbol_start < end and symbol_start + symbol_size > start
            if symbol.name != function and symbol_start != start and not overlaps:
                continue
            if symbol_start != start or symbol_size not in (0, size):
                raise ValueError('function RVA extent disagrees with an ELF function symbol')
            confirmed |= symbol_size == size
    if confirmed:
        return {'boundary_source': 'elf_symbol'}

    from elftools.common.exceptions import DWARFError, ELFError
    from elftools.dwarf.callframe import FDE

    section = elf.get_section_by_name('.eh_frame')
    if section is None:
        raise ValueError('symbol-less function RVA requires an exact .eh_frame FDE')
    try:
        dwarf = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
        entries = dwarf.EH_CFI_entries()
        overlaps = [entry for entry in entries if isinstance(entry, FDE)
                    and (entry['initial_location'] == start or
                         (entry['initial_location'] < end
                          and entry['initial_location'] + entry['address_range'] > start))]
    except (DWARFError, ELFError, AssertionError, KeyError, ValueError, NotImplementedError, struct.error) as exc:
        raise ValueError('cannot read .eh_frame function boundaries: ' + str(exc)) from exc
    if len(overlaps) != 1 or (overlaps[0]['initial_location'], overlaps[0]['address_range']) != (start, size):
        raise ValueError('symbol-less function RVA requires an exact unambiguous .eh_frame FDE')
    return {'boundary_source': 'eh_frame_fde',
            'boundary_file_offset': hex(section['sh_offset'] + overlaps[0].offset)}


def export_extent(path, binary_id, function, binary, start, end):
    from elftools.elf.elffile import ELFFile

    source = Path(path).read_bytes()
    items = extent_listing(source, start, end)
    image = Path(binary).read_bytes()
    if sha256(image).hexdigest() != binary_id:
        raise ValueError('binary SHA-256 changed before static RVA export')
    elf = ELFFile(BytesIO(image))
    if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_DYN' or elf.elfclass != 64 or not elf.little_endian:
        raise ValueError('function RVA requires a little-endian AArch64 ELF64 ET_DYN binary')
    loads = [segment for segment in elf.iter_segments() if segment['p_type'] == 'PT_LOAD']
    if not loads or min(segment['p_vaddr'] for segment in loads) != 0:
        raise ValueError('function RVA requires a zero-based ELF load image')
    covering = [segment for segment in loads if segment['p_vaddr'] < end
                and segment['p_vaddr'] + segment['p_memsz'] > start]
    if len(covering) != 1:
        raise ValueError('function RVA extent requires one unambiguous executable ELF load segment')
    segment = covering[0]
    if (not segment['p_flags'] & 1 or start < segment['p_vaddr']
            or end > segment['p_vaddr'] + min(segment['p_filesz'], segment['p_memsz'])):
        raise ValueError('function RVA extent is not wholly inside file-backed executable ELF bytes')
    offset = segment['p_offset'] + start - segment['p_vaddr']
    size = end - start
    if offset + size > len(image):
        raise ValueError('function RVA extent extends beyond the ELF file')
    code = image[offset:offset + size]
    boundary = extent_boundary(elf, function, start, end)
    verify_listing(items, code, start)
    common = {
        'function': function,
        'source_sha256': sha256(source).hexdigest(),
        'function_range': {
            'start': hex(start), 'end_exclusive': hex(end), 'size': size,
            'address_basis': 'module_rva', 'elf_base': '0x0', 'elf_sha256': binary_id,
            'code_file_offset': hex(offset), 'bytes_sha256': sha256(code).hexdigest(),
            **boundary,
        },
    }
    return {**common, 'instructions': items}, {**common, 'blocks': build_cfg(items)}



def build_cfg(items):
    addresses = [int(x['module_offset'], 16) for x in items]
    leaders = {addresses[0]}; end = addresses[-1] + 4
    for i, x in enumerate(items):
        op, target = classify(x)
        if target in addresses: leaders.add(target)
        if (op == 'b' or op.startswith('b.') or op in ('cbz','cbnz','tbz','tbnz','ret','br','bl','blr')) and i+1 < len(items): leaders.add(addresses[i+1])
    starts = sorted(leaders); blocks = []
    for i, start in enumerate(starts):
        stop = starts[i+1] if i+1 < len(starts) else end
        last = items[(stop-addresses[0])//4-1]; op, target = classify(last); successors = []
        if target is not None: successors.append({'target': hex(target), 'kind': 'call' if op == 'bl' else 'branch', 'in_function': target in leaders})
        if op == 'blr' or (op == 'bl' and target is None): successors.append({'target': None, 'kind': 'call_unresolved', 'in_function': None})
        if op not in ('b','ret','br') and stop < end: successors.append({'target': hex(stop), 'kind': 'call_return' if op in ('bl','blr') else 'fallthrough', 'in_function': True})
        if op == 'br': successors.append({'target': None, 'kind': 'indirect_unresolved', 'in_function': None})
        blocks.append({'start': hex(start), 'end_exclusive': hex(stop), 'successors': successors, 'evidence': ['insn:' + last['module_offset']]})
    return blocks
