#!/usr/bin/env python3
"""Audit Android userland ELF ABIs in a vendor payload.

The normal mode is diagnostic and records remaining 32-bit files. Pass
--require-64-bit-only when auditing a final image to fail if any ELF32 or
non-AArch64 ELF remains in userland, including native libraries embedded in
APK/JAR/APEX/ZIP archives.
"""
import argparse
import json
import os
import pathlib
import shlex
import struct
import subprocess
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCAN_ROOTS = ("app", "bin", "framework", "lib", "lib64", "odm", "overlay")
ARCHIVE_SUFFIXES = {".apk", ".jar", ".apex", ".capex", ".zip"}


def elf_info_header(header):
    if len(header) < 20 or header[:4] != b"\x7fELF":
        return None
    elf_class = header[4]
    data = header[5]
    if data not in (1, 2) or elf_class not in (1, 2):
        return {"class": elf_class, "machine": None, "arch": "invalid-header"}
    order = "<" if data == 1 else ">"
    machine = struct.unpack(order + "H", header[18:20])[0]
    arch = {40: "ARM", 183: "AArch64"}.get(machine, f"EM_{machine}")
    return {
        "class": 32 if elf_class == 1 else 64,
        "machine": machine,
        "arch": arch,
    }


def elf_info(path):
    try:
        with path.open("rb") as stream:
            return elf_info_header(stream.read(20))
    except (OSError, RuntimeError):
        return None


def archive_elfs(path):
    """Return native ELF members embedded in an APK, JAR, APEX, CAPEX or ZIP."""
    found = []
    try:
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                if member.is_dir():
                    continue
                try:
                    with archive.open(member) as stream:
                        info = elf_info_header(stream.read(20))
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    continue
                if info:
                    found.append({
                        "path": f"{path.relative_to(ROOT)}!{member.filename}",
                        "archive": str(path.relative_to(ROOT)),
                        "member": member.filename,
                        **info,
                    })
    except (OSError, RuntimeError, zipfile.BadZipFile):
        pass
    return found


def readelf_details(path):
    """Return the ELF interpreter and DT_NEEDED names when binutils is available."""
    try:
        program = subprocess.run(
            ["readelf", "-l", str(path)], capture_output=True, text=True, check=False
        ).stdout
        dynamic = subprocess.run(
            ["readelf", "-d", str(path)], capture_output=True, text=True, check=False
        ).stdout
    except OSError:
        return {"interpreter": None, "needed": [], "readelf_available": False}
    import re
    match = re.search(r"Requesting program interpreter:\s*([^\]]+)", program)
    needed = re.findall(r"Shared library: \[([^\]]+)\]", dynamic)
    return {
        "interpreter": match.group(1).strip() if match else None,
        "needed": sorted(set(needed)),
        "readelf_available": True,
    }


def vendor_library_names(root=ROOT):
    """Index vendor/ODM shared-library basenames separately for each ELF ABI."""
    result = {}
    for elf_class, relative_dirs in (
        (32, ("lib", "odm/lib")),
        (64, ("lib64", "odm/lib64")),
    ):
        names = set()
        for relative in relative_dirs:
            directory = root / relative
            if directory.exists():
                names.update(
                    path.name for path in directory.rglob("*")
                    if path.is_file() or path.is_symlink()
                )
        result[elf_class] = names
    return result


def classify_service_dependencies(service, needed, names_by_abi):
    """Compare DT_NEEDED against the vendor library directories for that ELF class."""
    elf_class = service["class"]
    library_dir = "lib" if elf_class == 32 else "lib64"
    available = names_by_abi.get(elf_class, set())
    service["library_search_dir"] = library_dir
    service["needed_present_in_vendor"] = [
        name for name in needed if name in available
    ]
    service["needed_not_in_vendor"] = [
        name for name in needed if name not in available
    ]
    service["dependency_note"] = (
        "A dependency absent from this vendor ABI directory may still be supplied "
        "by the matching system or VNDK namespace; this is not a global unresolved-symbol verdict."
    )


def vendor_path(path):
    if path.startswith("/system/vendor/"):
        path = path[len("/system"):]
    if path.startswith("/vendor/"):
        return ROOT / path[len("/vendor/"):]
    if path.startswith("/odm/"):
        return ROOT / "odm" / path[len("/odm/"):]
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", help="optional JSON report path")
    parser.add_argument(
        "--require-64-bit-only",
        action="store_true",
        help="fail if any non-AArch64 ELF exists in Android userland",
    )
    args = parser.parse_args()

    elf32 = []
    elf64 = []
    other_elf = []
    embedded_elf32 = []
    embedded_elf64 = []
    embedded_other_elf = []

    for root_name in SCAN_ROOTS:
        root = ROOT / root_name
        if not root.exists():
            continue
        for current, dirs, files in os.walk(root, followlinks=False):
            dirs.sort()
            files.sort()
            for name in files:
                path = pathlib.Path(current) / name
                info = elf_info(path)
                if info:
                    record = {"path": str(path.relative_to(ROOT)), **info}
                    if info["class"] == 32:
                        elf32.append(record)
                    elif info["class"] == 64 and info["machine"] == 183:
                        elf64.append(record)
                    else:
                        other_elf.append(record)
                if path.suffix.lower() in ARCHIVE_SUFFIXES:
                    for record in archive_elfs(path):
                        if record["class"] == 32:
                            embedded_elf32.append(record)
                        elif record["class"] == 64 and record["machine"] == 183:
                            embedded_elf64.append(record)
                        else:
                            embedded_other_elf.append(record)

    service_elf32 = []
    service_elf64 = []
    missing_services = []
    rc_files = []
    for root_name in ("app", "bin", "etc", "framework", "lib", "lib64", "odm"):
        root = ROOT / root_name
        if root.exists():
            rc_files.extend(p for p in root.rglob("*.rc") if p.is_file())

    for rc in sorted(set(rc_files)):
        try:
            lines = rc.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line_number, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            try:
                tokens = shlex.split(stripped, comments=True)
            except ValueError:
                continue
            if len(tokens) < 3 or tokens[0] != "service":
                continue
            path = vendor_path(tokens[2])
            if path is None or "$" in tokens[2]:
                continue
            info = elf_info(path)
            if info is None:
                if not path.exists():
                    missing_services.append({
                        "rc": str(rc.relative_to(ROOT)),
                        "line": line_number,
                        "service": tokens[1],
                        "path": tokens[2],
                    })
                continue
            service = {
                "rc": str(rc.relative_to(ROOT)),
                "line": line_number,
                "service": tokens[1],
                "path": tokens[2],
                **info,
            }
            if info["class"] == 32 and info["machine"] == 40:
                service_elf32.append(service)
            elif info["class"] == 64 and info["machine"] == 183:
                service_elf64.append(service)

    library_names = vendor_library_names()
    for service in service_elf32 + service_elf64:
        details = readelf_details(vendor_path(service["path"]))
        service.update(details)
        classify_service_dependencies(service, details["needed"], library_names)
    lib64_names = library_names[64]

    elf32_libs_without_64bit_basename = [
        item for item in elf32
        if item["path"].startswith("lib/")
        and pathlib.Path(item["path"]).name not in lib64_names
    ]

    total_elf32 = len(elf32) + len(embedded_elf32)
    total_non_aarch64 = len(elf32) + len(other_elf) + len(embedded_elf32) + len(embedded_other_elf)
    report = {
        "scope": "static Android userland ELF bitness and init-service audit",
        "boot_tested": False,
        "strict_64bit_only_requested": args.require_64_bit_only,
        "counts": {
            "elf32_standalone": len(elf32),
            "elf64_aarch64_standalone": len(elf64),
            "other_elf_standalone": len(other_elf),
            "elf32_embedded_in_archives": len(embedded_elf32),
            "elf64_aarch64_embedded_in_archives": len(embedded_elf64),
            "other_elf_embedded_in_archives": len(embedded_other_elf),
            "elf32_total_including_archives": total_elf32,
            "non_aarch64_total_including_archives": total_non_aarch64,
            "init_rc_files": len(set(rc_files)),
            "init_services_with_elf32_executable": len(service_elf32),
            "init_services_with_elf64_executable": len(service_elf64),
            "elf32_libs_without_same_basename_in_lib64": len(elf32_libs_without_64bit_basename),
            "missing_absolute_vendor_service_executables": len(missing_services),
        },
        "elf32_files": elf32,
        "elf64_aarch64_files": elf64,
        "other_elf_files": other_elf,
        "embedded_elf32_files": embedded_elf32,
        "embedded_elf64_aarch64_files": embedded_elf64,
        "embedded_other_elf_files": embedded_other_elf,
        "elf32_libs_without_same_basename_in_lib64": elf32_libs_without_64bit_basename,
        "init_services_with_elf32_executable": service_elf32,
        "init_services_with_elf64_executable": service_elf64,
        "missing_absolute_vendor_service_executables": missing_services,
    }

    if args.output:
        output = pathlib.Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + "\n")

    print(json.dumps(report["counts"], indent=2))
    if service_elf32:
        print("32-bit init service executables:")
        for item in service_elf32:
            print(f"  {item['rc']}:{item['line']} {item['service']} -> {item['path']}")
    if service_elf64:
        print("64-bit init service executables:")
        for item in service_elf64:
            print(f"  {item['rc']}:{item['line']} {item['service']} -> {item['path']}")
    if missing_services:
        print("Missing absolute vendor service executables:")
        for item in missing_services:
            print(f"  {item['rc']}:{item['line']} {item['service']} -> {item['path']}")

    if args.require_64_bit_only:
        if total_non_aarch64 or not (len(elf64) + len(embedded_elf64)):
            print("FAIL: vendor userland is not strictly ELF64/AArch64-only")
            return 2
        if service_elf32:
            print("FAIL: 32-bit init service targets remain")
            return 2
        print("PASS: no non-AArch64 ELF remains in scanned vendor userland")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
