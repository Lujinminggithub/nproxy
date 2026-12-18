#!/usr/bin/env python3
"""Compare reference DWARF functions with the reconstructed C function set.

The reference binary keeps its original x_* symbols.  Reconstructed C code uses
nb_* for those functions (x_ is removed).  This tool prints both names and
marks definitions (OK), declarations/ABI boundaries (DECL), or missing work
(TODO).
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dwarf_inspect as d
from elftools.elf.elffile import ELFFile

TYPE_WORDS = {
    "bool", "void", "int", "char", "long", "short", "unsigned", "signed",
    "float", "double", "size_t", "ssize_t", "uint8_t", "uint16_t",
    "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t",
    "in_addr_t", "in_port_t", "ngx_str_t", "dict", "x_client_t",
    "x_server_t", "work_thread_t", "x_target_t", "x_auth_local_t",
    "x_auth_user_info_t", "x_auth_request_msg_t", "x_acl_request_msg_t",
    "x_auth_result_msg_t", "x_acl_result_msg_t", "x_config_auth_t",
    "x_config_server_t", "x_config_global_t", "x_config_auth_log_t",
    "x_config_auth_log_report_t", "token_bucket_t", "buf_t", "http_ctx_t",
    "event_data_t", "x_target_ruleset_t", "x_nat_ruleset_t", "x_forward_t",
    "x_dns_query_t", "x_dns_t", "x_target_ip_rule_t",
    "x_target_domain_node_t", "regex_t",
}


def defined_c_names() -> set[str]:
    names: set[str] = set()
    def_re = re.compile(
        r"(?m)^[A-Za-z_][A-Za-z0-9_\s\*]*?\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{")
    for path in list(Path("src").glob("*.c")) + list(Path("tests").glob("*.c")):
        text = path.read_text(encoding="utf-8")
        names.update(m.group(1) for m in def_re.finditer(text))
    return {n for n in names if n not in TYPE_WORDS and n != "main"}


def declared_c_names() -> set[str]:
    names: set[str] = set()
    decl_re = re.compile(
        r"(?m)^[A-Za-z_][A-Za-z0-9_\s\*]*?\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*;")
    text = Path("include/n_proxy.h").read_text(encoding="utf-8")
    names.update(m.group(1) for m in decl_re.finditer(text))
    return {n for n in names if n not in TYPE_WORDS and n != "main"}


def c_name(reference: str) -> str:
    if reference.startswith("x_"):
        return "nb_" + reference[2:]
    return reference


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--module", action="append", default=[])
    args = parser.parse_args()

    _, index = d.load_index(args.binary)
    defined = defined_c_names()
    declared = declared_c_names()
    seen = set()
    grouped = defaultdict(list)

    for key, records in index.items():
        for cu, die in records:
            if die.tag != "DW_TAG_subprogram":
                continue
            source = d.source_file(die)
            if not source or "src/" not in source.replace("\\", "/"):
                continue
            if args.module and not any(m in source for m in args.module):
                continue
            identity = (source, d.attr(die, "DW_AT_low_pc"), key)
            if identity in seen:
                continue
            seen.add(identity)
            low = d.attr(die, "DW_AT_low_pc")
            high = d.attr(die, "DW_AT_high_pc")
            size = (high - low) if isinstance(low, int) and isinstance(high, int) and high > low else high
            grouped[source].append((low or 0, key, size, c_name(key)))

    total = done = decl_only = 0
    for source in sorted(grouped):
        rows = sorted(grouped[source])
        module_done = sum(1 for row in rows if row[3] in defined)
        module_decl = sum(1 for row in rows if row[3] in declared and row[3] not in defined)
        total += len(rows)
        done += module_done
        decl_only += module_decl
        print(f"\n{source}  {module_done} defined / {module_decl} declared / {len(rows)} total")
        for low, ref, size, mapped in rows:
            if mapped in defined:
                status = "OK  "
            elif mapped in declared:
                status = "DECL"
            else:
                status = "TODO"
            print(f"  {status} {ref:48s} -> {mapped:52s} {hex(low):>12} {str(size):>6}")
    print(f"\nTOTAL {done} defined, {decl_only} declared-only, {total - done - decl_only} TODO, {total} reference functions")
    print(f"defined coverage: {done * 100.0 / total:.1f}%")


if __name__ == "__main__":
    main()
