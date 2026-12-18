#!/usr/bin/env python3
"""Disassemble one symbol and annotate call targets and RIP-relative data refs."""
from __future__ import annotations

import argparse
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile


def cstring_at(ranges, address, limit=160):
    for start, end, data in ranges:
        if start <= address < end:
            offset = address - start
            if offset < 0 or offset >= len(data):
                return None
            stop = data.find(b"\0", offset, min(len(data), offset + limit))
            if stop < 0:
                return None
            raw = data[offset:stop]
            if len(raw) < 2:
                return None
            if not all(32 <= byte < 127 or byte in (9, 10, 13) for byte in raw):
                return None
            return raw.decode("ascii").replace("\n", "\\n").replace("\r", "\\r")
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("function")
    parser.add_argument("--start", type=lambda x: int(x, 0), default=None,
                        help="absolute address inside the function")
    parser.add_argument("--count", type=int, default=None)
    args = parser.parse_args()

    with args.binary.open("rb") as stream:
        elf = ELFFile(stream)
        symtab = elf.get_section_by_name(".symtab")
        symbols = {}
        target_symbol = None
        for sym in symtab.iter_symbols():
            value = int(sym["st_value"])
            if value and sym.name:
                symbols.setdefault(value, sym.name)
            if sym.name == args.function and sym["st_size"]:
                target_symbol = sym
        if target_symbol is None:
            raise SystemExit(f"function symbol not found: {args.function}")

        ranges = []
        for section in elf.iter_sections():
            start = int(section["sh_addr"])
            size = int(section["sh_size"])
            if start and size and start - 0x400000 < 0x400000:
                ranges.append((start, start + size, section.data()))

        base = int(target_symbol["st_value"])
        address = base if args.start is None else args.start
        if not (base <= address < base + int(target_symbol["st_size"])):
            raise SystemExit("start address outside function")
        size = base + int(target_symbol["st_size"]) - address
        section_data = None
        for start, end, data in ranges:
            if start <= address < end:
                section_data = data[address - start:address - start + size]
                break
        if section_data is None:
            raise SystemExit("function address is not in a mapped section")

        decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        decoder.detail = True
        count = 0
        for insn in decoder.disasm(section_data, address):
            text = f"{insn.address:08x}  {insn.mnemonic:<8} {insn.op_str}"
            annotation = ""
            if insn.mnemonic in ("call", "jmp", "jae", "jb", "jbe", "je", "jne",
                                 "jg", "jge", "jl", "jle", "ja", "js", "jns") \
                    and insn.operands and insn.operands[0].type == X86_OP_IMM:
                target = insn.operands[0].imm
                name = symbols.get(target)
                if name:
                    annotation = f"  ; {name}"
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.base != 0:
                    if insn.reg_name(op.mem.base) == "rip":
                        target = insn.address + insn.size + op.mem.disp
                        name = symbols.get(target)
                        text_ref = cstring_at(ranges, target)
                        parts = [f"ref=0x{target:x}"]
                        if name:
                            parts.append(name)
                        if text_ref:
                            parts.append(repr(text_ref))
                        annotation += "  ; " + " ".join(parts)
            print(text + annotation)
            count += 1
            if args.count is not None and count >= args.count:
                break


if __name__ == "__main__":
    main()
