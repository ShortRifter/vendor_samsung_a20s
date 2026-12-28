#!/usr/bin/env python3
"""Compare target and donor vendor/lib64 trees without copying anything.

Only non-device-specific-looking donor ELF64/AArch64 objects are surfaced as
candidates. SONAME and dependency metadata are used for matching; basenames
alone are never considered proof of compatibility.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess

DEVICE = re.compile(
    r"(samsung|sec_|libse|a20|a207|a02|sm-[a-z0-9]+|msm[0-9]+|sdm[0-9]+|"
    r"camera|camx|qcamera|sensor|fingerprint|audio|mixer|acdb|display|"
    r"gralloc|mapper|vulkan|adreno|egl|gles|gpu|nfc|wlan|wifi|bluetooth|"
    r"modem|radio|qmi|ims|ril|gps|thermal|power|perf|perfd|keymaster|"
    r"gatekeeper|widevine|drm|tee|keystore|chromatix|actuator|eeprom|ois)",
    re.I,
)
PLATFORM = ("libc.so", "libm.so", "libdl.so", "liblog.so", "libbase.so",
            "libutils.so", "libcutils.so", "libbinder", "libhidl",
            "libvndksupport", "libc++", "libunwind", "libz.so",
            "libcrypto.so", "libssl.so", "libicu")
QCOM = re.compile(r"(libqti|libqc|libdiag|libmdm|libxml|libprotobuf|"
                  r"libjson|libtinyxml|libcne|libdpm|libion|libqdutils)", re.I)


def readelf(path, flag):
    tool = shutil.which("readelf")
    if not tool:
        return ""
    p = subprocess.run([tool, flag, str(path)], text=True,
                       capture_output=True, check=False)
    return p.stdout if p.returncode == 0 else ""


def inspect(path, root):
    try:
        data = path.read_bytes()[:64]
    except OSError:
        return None
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    endian = "little" if data[5] == 1 else "big" if data[5] == 2 else None
    if not endian:
        return None
    cls = {1: 32, 2: 64}.get(data[4], data[4])
    machine = int.from_bytes(data[18:20], endian)
    dyn = readelf(path, "-d")
    soname = re.search(r"\(SONAME\).*?\[(.*?)\]", dyn)
    needed = sorted(set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", dyn)))
    rel = path.relative_to(root).as_posix()
    name = path.name
    if cls != 64 or machine != 183:
        category = "wrong_abi"
    elif name.startswith(PLATFORM):
        category = "platform_owned"
    elif DEVICE.search(rel + " " + name):
        category = "hardware_or_device_specific"
    elif QCOM.search(name):
        category = "generic_vendor_candidate"
    else:
        category = "review_required"
    h = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"path": rel, "name": name, "soname": soname.group(1) if soname else name,
            "needed": needed, "elf_class": cls, "machine": machine,
            "sha256": h, "classification": category}


def inventory(root):
    result = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            item = inspect(path, root)
            if item:
                result.append(item)
    return result


def dependency_map(items):
    """Index loadable objects by SONAME, preserving duplicates for ambiguity."""
    result = {}
    for item in items:
        if item["elf_class"] == 64 and item["machine"] == 183:
            result.setdefault(item["soname"], []).append(item)
    return result


def resolve_dependencies(item, target_by_soname, donor_by_soname, system_by_soname):
    """Resolve direct DT_NEEDED entries without pretending donor-only is safe."""
    resolved, donor_only, unresolved = [], [], []
    for needed in item["needed"]:
        if needed in target_by_soname or needed in system_by_soname:
            resolved.append(needed)
        elif needed in donor_by_soname:
            donor_only.append(needed)
        else:
            unresolved.append(needed)
    return {
        "target_satisfied": resolved,
        "donor_only": donor_only,
        "unresolved": unresolved,
        "complete_on_target": not donor_only and not unresolved,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", type=pathlib.Path, required=True,
                   help="A20s vendor/lib64 directory")
    p.add_argument("--donor", type=pathlib.Path, required=True,
                   help="donor vendor/lib64 directory")
    p.add_argument("--system-lib64", type=pathlib.Path, action="append", default=[],
                   help="optional Android system/lib64 or VNDK directory; may be repeated")
    p.add_argument("--output", type=pathlib.Path)
    args = p.parse_args()
    target, donor = args.target.resolve(), args.donor.resolve()
    system_roots = [x.resolve() for x in args.system_lib64]
    if not target.is_dir() or not donor.is_dir():
        p.error("both --target and --donor must be existing directories")
    if any(not x.is_dir() for x in system_roots):
        p.error("every --system-lib64 path must be an existing directory")

    target_items, donor_items = inventory(target), inventory(donor)
    system_items = [item for root in system_roots for item in inventory(root)]
    target_by_soname = dependency_map(target_items)
    donor_by_soname = dependency_map(donor_items)
    system_by_soname = dependency_map(system_items)

    comparisons = []
    for item in donor_items:
        if item["classification"] not in ("generic_vendor_candidate", "review_required"):
            continue
        matches = target_by_soname.get(item["soname"], [])
        if not matches:
            status = "missing_from_target"
        elif any(x["sha256"] == item["sha256"] for x in matches):
            status = "exact_match_already_present"
        else:
            status = "same_soname_different_blob"
        deps = resolve_dependencies(item, target_by_soname, donor_by_soname,
                                     system_by_soname)
        comparisons.append({
            "donor": item,
            "target_matches": matches,
            "status": status,
            "dependency_resolution": deps,
            "import_decision": "not_approved",
            "note": ("Exact content already exists; no import needed." if status == "exact_match_already_present"
                     else "Review dependency closure, exported symbols, consumer and hardware assumptions before any import.")
        })

    report = {
        "schema": 1,
        "scope": "read-only target/donor vendor lib64 comparison",
        "target_elf_count": len(target_items),
        "donor_elf_count": len(donor_items),
        "donor_review_count": len(comparisons),
        "system_lib64_roots": [str(x) for x in system_roots],
        "dependency_counts": {
            "complete_on_target": sum(1 for x in comparisons if x["dependency_resolution"]["complete_on_target"]),
            "donor_only_dependencies": sum(1 for x in comparisons if x["dependency_resolution"]["donor_only"]),
            "unresolved_dependencies": sum(1 for x in comparisons if x["dependency_resolution"]["unresolved"]),
        },
        "counts": {s: sum(1 for x in comparisons if x["status"] == s)
                   for s in ("missing_from_target", "exact_match_already_present",
                             "same_soname_different_blob")},
        "comparisons": comparisons,
        "warning": ("Direct dependency resolution is not full transitive ABI validation. "
                    "A SONAME match is not ABI compatibility. No files were copied or modified.")
    }
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    else:
        print(rendered)


if __name__ == "__main__":
    main()
