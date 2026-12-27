#!/usr/bin/env python3
"""Inventory DT_NEEDED dependencies not found in the same-ABI vendor payload.

A dependency absent from this vendor tree may still be supplied by /system,
an APEX, or the target GSI. This report is diagnostic, not a linker failure
verdict. It deliberately separates opposite-ABI-only dependencies from names
not present in either vendor ABI.
"""
import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCAN_ROOTS = ("app", "bin", "framework", "lib", "lib64", "odm")


def run_readelf(path: pathlib.Path, *args: str) -> str:
    result = subprocess.run(
        ["readelf", *args, str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        return ""
    return result.stdout


def elf_arch(path: pathlib.Path):
    header = run_readelf(path, "-h")
    elf_class = re.search(r"^\s*Class:\s+(ELF\d+)", header, re.M)
    machine = re.search(r"^\s*Machine:\s+(.+)$", header, re.M)
    if not elf_class or not machine:
        return None
    cls = elf_class.group(1)
    machine_name = machine.group(1).strip()
    if cls == "ELF32" and "ARM" in machine_name and "AArch64" not in machine_name:
        return "arm32"
    if cls == "ELF64" and "AArch64" in machine_name:
        return "arm64"
    return f"{cls.lower()}:{machine_name}"


def dynamic_info(path: pathlib.Path):
    dynamic = run_readelf(path, "-d")
    needed = sorted(set(re.findall(r"Shared library: \[([^\]]+)\]", dynamic)))
    soname = re.search(r"Library soname: \[([^\]]+)\]", dynamic)
    return needed, soname.group(1) if soname else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", help="optional JSON report path")
    args = parser.parse_args()

    if not shutil.which("readelf"):
        print("ERROR: readelf (binutils) is required", file=sys.stderr)
        return 2

    objects = []
    names_by_arch = {"arm32": set(), "arm64": set()}
    files_by_arch = {"arm32": [], "arm64": []}

    for root_name in SCAN_ROOTS:
        root = ROOT / root_name
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            arch = elf_arch(path)
            if arch not in ("arm32", "arm64"):
                continue
            needed, soname = dynamic_info(path)
            relative = str(path.relative_to(ROOT))
            names = {path.name}
            if soname:
                names.add(soname)
            names_by_arch[arch].update(names)
            files_by_arch[arch].append(relative)
            objects.append({
                "path": relative,
                "arch": arch,
                "soname": soname,
                "needed": needed,
            })

    unresolved = []
    for obj in objects:
        other_arch = "arm32" if obj["arch"] == "arm64" else "arm64"
        for name in obj["needed"]:
            if name in names_by_arch[obj["arch"]]:
                status = "present_same_abi"
            elif name in names_by_arch[other_arch]:
                status = "opposite_abi_only"
            else:
                status = "not_in_vendor_tree"
            if status != "present_same_abi":
                unresolved.append({
                    "object": obj["path"],
                    "arch": obj["arch"],
                    "needed": name,
                    "status": status,
                })

    counts = {
        "arm32_elf_objects": len(files_by_arch["arm32"]),
        "arm64_elf_objects": len(files_by_arch["arm64"]),
        "dependencies_not_found_same_abi": len(unresolved),
        "opposite_abi_only": sum(x["status"] == "opposite_abi_only" for x in unresolved),
        "not_in_vendor_tree": sum(x["status"] == "not_in_vendor_tree" for x in unresolved),
    }
    report = {
        "scope": "DT_NEEDED names in vendor ELF objects versus same/opposite ABI vendor payload",
        "boot_tested": False,
        "external_resolution_checked": False,
        "counts": counts,
        "objects": objects,
        "dependencies_not_found_same_abi": unresolved,
    }

    if args.output:
        output = pathlib.Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(counts, indent=2))
    print("NOTE: not_in_vendor_tree may be provided by /system, an APEX, or the GSI.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
