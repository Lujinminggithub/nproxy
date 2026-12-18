#!/usr/bin/env python3
"""Inspect DWARF type and function metadata from n-proxy-reference.

The binary was built with GCC -O2 and DWARF 2, with symbols and variable
locations retained.  This helper extracts the facts needed to audit reconstructed
C: structure layouts, function signatures, parameters, locals, source lines,
and direct call targets.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable

from elftools.elf.elffile import ELFFile


DWARF_AT = "DW_AT"
DWARF_TAG = "DW_TAG"


def attr(die: Any, name: str, default: Any = None) -> Any:
    value = die.attributes.get(name)
    return default if value is None else value.value


def die_name(die: Any) -> str:
    name = attr(die, "DW_AT_name", "")
    if isinstance(name, bytes):
        return name.decode("utf-8", "replace")
    return str(name)


def resolve_ref(cu: Any, value: Any) -> Any:
    if not isinstance(value, int):
        return None
    # DWARF 2 reference offsets are relative to their CU.  pyelftools exposes
    # the unadjusted value, so retry with the CU base before giving up.
    try:
        return cu.get_DIE_from_refaddr(value)
    except Exception:
        return cu.get_DIE_from_refaddr(cu.cu_offset + value)


def type_name(cu: Any, die: Any | None, depth: int = 0) -> str:
    if die is None or depth > 20:
        return "void"
    tag = die.tag
    if tag == "DW_TAG_base_type":
        return die_name(die)
    if tag == "DW_TAG_typedef":
        return die_name(die)
    if tag == "DW_TAG_structure_type":
        name = die_name(die)
        return f"struct {name}" if name else "struct <anonymous>"
    if tag == "DW_TAG_union_type":
        name = die_name(die)
        return f"union {name}" if name else "union <anonymous>"
    if tag == "DW_TAG_enumeration_type":
        name = die_name(die)
        return f"enum {name}" if name else "enum <anonymous>"
    if tag == "DW_TAG_pointer_type":
        target = resolve_ref(cu, attr(die, "DW_AT_type"))
        return f"{type_name(cu, target, depth + 1)} *"
    if tag == "DW_TAG_const_type":
        target = resolve_ref(cu, attr(die, "DW_AT_type"))
        return f"const {type_name(cu, target, depth + 1)}"
    if tag == "DW_TAG_volatile_type":
        target = resolve_ref(cu, attr(die, "DW_AT_type"))
        return f"volatile {type_name(cu, target, depth + 1)}"
    if tag == "DW_TAG_array_type":
        target = resolve_ref(cu, attr(die, "DW_AT_type"))
        dims = []
        for child in die.iter_children():
            if child.tag == "DW_TAG_subrange_type":
                count = attr(child, "DW_AT_count")
                upper = attr(child, "DW_AT_upper_bound")
                if count is not None:
                    dims.append(int(count))
                elif upper is not None:
                    dims.append(int(upper) + 1)
                else:
                    dims.append(0)
        suffix = "".join(f"[{size}]" for size in dims)
        return f"{type_name(cu, target, depth + 1)}{suffix}"
    if tag == "DW_TAG_subroutine_type":
        return "function"
    return die_name(die) or tag.removeprefix("DW_TAG_").lower()


def source_file(die: Any) -> str:
    decl = attr(die, "DW_AT_decl_file")
    if decl is None:
        return ""
    cu = die.cu
    lineprog = getattr(cu, "_x_line_program", None)
    file_index = int(decl) - 1
    if lineprog is None or not (0 <= file_index < len(lineprog["file_entry"])):
        return ""
    entry = lineprog["file_entry"][file_index]
    directories = lineprog["include_directory"]
    dir_index = entry["dir_index"] if "dir_index" in entry.__dict__ else 0
    directory = directories[dir_index] if 0 <= dir_index < len(directories) else b""
    path = entry.name.decode("utf-8", "replace") if isinstance(entry.name, bytes) else str(entry.name)
    cu_path = die_name(cu.get_top_DIE()).replace("\\", "/")
    if Path(path).name == Path(cu_path).name:
        return cu_path
    if directory:
        directory = directory.decode("utf-8", "replace") if isinstance(directory, bytes) else str(directory)
        if not path.startswith(directory):
            path = f"{directory}/{path}"
    return path


def location_text(die: Any) -> str:
    loc = attr(die, "DW_AT_location")
    if loc is None:
        return ""
    if isinstance(loc, list):
        return " ".join(f"{int(byte):02x}" for byte in loc)
    return str(loc)


def member_offset(value: Any) -> Any:
    """Decode the constant member offset used by GCC DWARF2."""
    if not isinstance(value, list):
        return value
    raw = [int(byte) for byte in value]
    if len(raw) >= 2 and raw[0] == 0x23:  # DW_OP_plus_uconst
        result = 0
        shift = 0
        for byte in raw[1:]:
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return result
            shift += 7
    return "expr:" + "".join(f"{byte:02x}" for byte in raw)


def iter_dies(root: Any) -> Iterable[Any]:
    for child in root.iter_children():
        yield child
        yield from iter_dies(child)


def load_index(binary: Path) -> tuple[ELFFile, dict[str, list[tuple[Any, Any]]]]:
    stream = binary.open("rb")
    elf = ELFFile(stream)
    dwarf = elf.get_dwarf_info()
    index: dict[str, list[tuple[Any, Any]]] = {}
    for cu in dwarf.iter_CUs():
        cu._x_line_program = dwarf.line_program_for_CU(cu)
        for die in iter_dies(cu.get_top_DIE()):
            name = die_name(die)
            if name:
                index.setdefault(name, []).append((cu, die))
    return elf, index


def structure_info(cu: Any, die: Any, depth: int = 0) -> dict[str, Any]:
    members = []
    for child in die.iter_children():
        if child.tag != "DW_TAG_member":
            continue
        child_type = resolve_ref(cu, attr(child, "DW_AT_type"))
        offset = member_offset(attr(child, "DW_AT_data_member_location"))
        record = {
            "name": die_name(child),
            "offset": offset,
            "type": type_name(cu, child_type),
            "type_die": attr(child, "DW_AT_type"),
        }
        if (
            depth < 3
            and child_type is not None
            and child_type.tag in ("DW_TAG_structure_type", "DW_TAG_union_type")
            and not die_name(child_type)
        ):
            record["inline_type"] = structure_info(cu, child_type, depth + 1)
        members.append(record)
    return {
        "name": die_name(die),
        "kind": die.tag.removeprefix("DW_TAG_"),
        "byte_size": attr(die, "DW_AT_byte_size"),
        "decl_file": source_file(die),
        "decl_line": attr(die, "DW_AT_decl_line"),
        "members": members,
    }


def subprogram_info(cu: Any, die: Any) -> dict[str, Any]:
    return_type = resolve_ref(cu, attr(die, "DW_AT_type"))
    params = []
    variables = []
    calls = []
    for child in die.iter_children():
        if child.tag in ("DW_TAG_formal_parameter", "DW_TAG_variable"):
            child_type = resolve_ref(cu, attr(child, "DW_AT_type"))
            record = {
                "name": die_name(child),
                "type": type_name(cu, child_type),
                "location": location_text(child),
                "decl_file": source_file(child),
                "decl_line": attr(child, "DW_AT_decl_line"),
            }
            if child.tag == "DW_TAG_formal_parameter":
                params.append(record)
            else:
                variables.append(record)
        elif child.tag == "DW_TAG_GNU_call_site":
            target = resolve_ref(cu, attr(child, "DW_AT_abstract_origin"))
            if target is None:
                target = resolve_ref(cu, attr(child, "DW_AT_target"))
            calls.append(die_name(target) if target is not None else "")
    return {
        "name": die_name(die),
        "low_pc": attr(die, "DW_AT_low_pc"),
        "high_pc": attr(die, "DW_AT_high_pc"),
        "decl_file": source_file(die),
        "decl_line": attr(die, "DW_AT_decl_line"),
        "return_type": type_name(cu, return_type),
        "parameters": params,
        "variables": variables,
        "call_sites": [call for call in calls if call],
    }


def select(index: dict[str, list[tuple[Any, Any]]], names: list[str], contains: bool) -> Iterable[tuple[Any, Any]]:
    seen = set()
    for key, records in index.items():
        matched = any((term in key) if contains else (term == key) for term in names)
        if not matched:
            continue
        for cu, die in records:
            identity = (cu.cu_offset, die.offset)
            if identity not in seen:
                seen.add(identity)
                yield cu, die


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("names", nargs="+")
    parser.add_argument("--contains", action="store_true")
    parser.add_argument("--types", action="store_true")
    parser.add_argument("--functions", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if not args.types and not args.functions:
        args.types = args.functions = True

    elf, index = load_index(args.binary)
    output = {"structs": [], "functions": []}
    for cu, die in select(index, args.names, args.contains):
        if args.types and die.tag in (
            "DW_TAG_structure_type",
            "DW_TAG_union_type",
            "DW_TAG_enumeration_type",
            "DW_TAG_typedef",
        ):
            output["structs"].append(structure_info(cu, die))
        if args.functions and die.tag == "DW_TAG_subprogram":
            output["functions"].append(subprogram_info(cu, die))

    if args.json:
        print(json.dumps(output, indent=2, default=str))
        return

    unique_types: dict[str, dict[str, Any]] = {}
    for item in output["structs"]:
        key = f'{item["kind"]}:{item["name"]}'
        previous = unique_types.get(key)
        if previous is None or len(item["members"]) > len(previous["members"]):
            unique_types[key] = item

    for item in unique_types.values():
        print(
            f'{item["kind"]} {item["name"]} size={item["byte_size"]} '
            f'at {item["decl_file"]}:{item["decl_line"]}'
        )
        for member in item["members"]:
            raw_offset = member["offset"]
            offset = f"0x{int(raw_offset):x}" if isinstance(raw_offset, int) else str(raw_offset)
            print(
                f'  +{offset:<12} {member["type"]:<44} '
                f'{member["name"]}'
            )
            inline = member.get("inline_type")
            if inline:
                for child in inline["members"]:
                    child_raw = child["offset"]
                    child_offset = (
                        f"0x{int(child_raw):x}" if isinstance(child_raw, int) else str(child_raw)
                    )
                    print(
                        f'    +{child_offset:<10} {child["type"]:<42} '
                        f'{child["name"]}'
                    )
        print()
    for fn in output["functions"]:
        params = ", ".join(f'{p["type"]} {p["name"]}' for p in fn["parameters"]) or "void"
        print(
            f'{fn["return_type"]} {fn["name"]}({params}) '
            f'@ {fn["low_pc"]} {fn["decl_file"]}:{fn["decl_line"]}'
        )
        for var in fn["variables"]:
            if var["name"] not in ("", "__PRETTY_FUNCTION__", "__func__"):
                print(
                    f'  var {var["type"]:<42} {var["name"]:<28} '
                    f'loc={var["location"]}'
                )
        if fn["call_sites"]:
            print(f'  calls: {", ".join(fn["call_sites"])}')
        print()


if __name__ == "__main__":
    main()
