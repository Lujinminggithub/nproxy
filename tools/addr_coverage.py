#!/usr/bin/env python3
"""Inventory defined ELF text symbols by their compiled source location."""

import argparse
import re
import subprocess
from collections import defaultdict
from pathlib import Path


NM_RE = re.compile(r"^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([tT])\s+(\S+)$")
LINE_RE = re.compile(r"^(0x[0-9a-fA-F]+):\s+(.+?)\s+at\s+(.+?):\d+")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--prefix", default="src/")
    args = parser.parse_args()

    nm = subprocess.run(
        ["nm", "-n", "-S", "--defined-only", str(args.binary)],
        check=True,
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    symbols = []
    for line in nm.stdout.splitlines():
        match = NM_RE.match(line)
        if match:
            symbols.append(("0x" + match.group(1), match.group(4)))

    grouped = defaultdict(set)
    symbol_by_address = dict(symbols)
    addresses = list(symbol_by_address)
    for start in range(0, len(addresses), 500):
        result = subprocess.run(
            ["addr2line", "-e", str(args.binary), "-f", "-a", "-p",
             *addresses[start : start + 500]],
            check=True,
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for line in result.stdout.splitlines():
            match = LINE_RE.match(line)
            if not match:
                continue
            address, function, source = match.groups()
            source = source.replace("\\", "/")
            marker = "/" + args.prefix
            if marker in source:
                source = source[source.index(marker) + 1 :]
            if source.startswith(args.prefix) and function not in ("??",):
                grouped[source].add(function or symbol_by_address[address])

    for source in sorted(grouped):
        names = sorted(grouped[source])
        print(f"{source}\t{len(names)}\t{','.join(names)}")


if __name__ == "__main__":
    main()
