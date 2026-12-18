#!/usr/bin/env python3
"""List defined source functions grouped by compilation unit."""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from elftools.elf.elffile import ELFFile

from dwarf_inspect import attr, die_name, iter_dies, source_file


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--prefix", default="src/")
    args = parser.parse_args()

    with args.binary.open("rb") as stream:
        elf = ELFFile(stream)
        dwarf = elf.get_dwarf_info()
        grouped: dict[str, set[str]] = defaultdict(set)

        for cu in dwarf.iter_CUs():
            cu._x_line_program = dwarf.line_program_for_CU(cu)
            cu_path = die_name(cu.get_top_DIE())
            if not cu_path.startswith(args.prefix):
                continue
            for die in iter_dies(cu.get_top_DIE()):
                if die.tag != "DW_TAG_subprogram":
                    continue
                if attr(die, "DW_AT_low_pc") is None:
                    continue
                name = die_name(die)
                if name:
                    grouped[cu_path].add(name)

    for source in sorted(grouped):
        names = sorted(grouped[source])
        print(f"{source}\t{len(names)}\t{','.join(names)}")


if __name__ == "__main__":
    main()
