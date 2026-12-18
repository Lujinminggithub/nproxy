#!/usr/bin/env python3
"""Disassemble named functions from the reconstructed n-proxy ELF."""

from __future__ import annotations

import argparse
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile


def function_symbol(elf: ELFFile, name: str):
    symtab = elf.get_section_by_name(".symtab")
    if symtab is None:
        raise SystemExit("ELF has no .symtab")
    for symbol in symtab.iter_symbols():
        if symbol.name == name and symbol["st_size"]:
            return symbol
    raise SystemExit(f"function symbol not found: {name}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("function")
    args = parser.parse_args()

    with args.binary.open("rb") as stream:
        elf = ELFFile(stream)
        symbol = function_symbol(elf, args.function)
        address = int(symbol["st_value"])
        size = int(symbol["st_size"])
        section = None
        for candidate in elf.iter_sections():
            start = int(candidate["sh_addr"])
            end = start + int(candidate["sh_size"])
            if start <= address < end:
                section = candidate
                break
        if section is None:
            raise SystemExit("function address is not in a mapped section")

        offset = address - int(section["sh_addr"])
        code = section.data()[offset : offset + size]

        decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        decoder.detail = True
        for insn in decoder.disasm(code, address):
            print(f"{insn.address:016x}  {insn.mnemonic:<9} {insn.op_str}")


if __name__ == "__main__":
    main()
