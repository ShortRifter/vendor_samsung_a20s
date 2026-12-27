#!/usr/bin/env python3
"""Classify vendor/lib64 ELF objects for cross-device reuse.

This is a conservative triage tool, not a binary compatibility proof. It never
copies files. It records ELF ABI, SONAME, DT_NEEDED, symbol/version metadata,
and device/hardware-specific naming signals. Only generic-looking vendor
libraries become candidates; ambiguous objects remain review_required.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIB64 = ROOT / "lib64"

# These are platform/runtime libraries, not donor payload candidates. The
# matching Android system image/VNDK should provide them where applicable.
PLATFORM_PREFIXES = (
    "libc.so", "libm.so", "libdl.so", "liblog.so", "libbase.so",
    "libutils.so", "libcutils.so", "libbinder", "libhidl", "libvndksupport",
    "libclang_rt", "libc++", "libunwind", "libz.so", "libcrypto.so",
    "libssl.so", "libicu", "libandroid", "libnativewindow",
    "libhardware.so", "libsync.so",
)
# Strong hardware/device ownership indicators. A match is excluded from
# cross-device candidate imports unless manually proven otherwise.
DEVICE_MARKERS = re.compile(
    r"(samsung|sec_|libse|a20|a207|a02|a025|a035|sm-[a-z0-9]+|"
    r"msm[0-9]+|sdm[0-9]+|kona|lahaina|taro|exynos|universal[0-9]+|"
    r"camera|camx|qcamera|sensor|fingerprint|biometric|"
    r"audio|sound|mixer|acdb|display|qdutils_disp|gralloc|mapper|"
    r"vulkan|adreno|egl|gles|gpu|nfc|wlan|wifi|bluetooth|"
    r"modem|radio|qmi|ims|ril|gps|location|thermal|power|perf|perfd|"
    r"keymaster|gatekeeper|widevine|drm|tee|keystore|"
    r"chromatix|actuator|eeprom|ois|ois|irsc|firmware)",
    re.IGNORECASE,
)
# Common Qualcomm support families: candidates only, never auto-imported.
QUALCOMM_COMMON = re.compile(
    r"(libqti|libqc|libqmi|libdiag|libmdm|libxml|libprotobuf|"
    r"libjson|libtinyxml|libcne|libdpm|libadsprpc|libcdsprpc|"
    r"libfastcv|libion|libdmabufheap|libqdutils|libgrallocutils)",
    re.IGNORECASE,
)


def run_readelf(path: pathlib.Path, option: str) -> str:
    tool = shutil.which("readelf")
    if not tool:
        return ""
    proc = subprocess.run([tool, option, str(path)], capture_output=True,
                          text=True, check=False)
    return proc.stdout if proc.returncode == 0 else ""


def elf_header(path: pathlib.Path):
    try:
        data = path.read_bytes()[:64]
    except OSError:
        return None
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    endian = "little" if data[5] == 1 else "big" if data[5] == 2 else None
    if not endian:
        return {"valid": False, "reason": "invalid ELF endianness"}
    machine = int.from_bytes(data[18:20], endian)
    return {
        "class": {1: 32, 2: 64}.get(data[4], data[4]),
        "machine": machine,
        "arch": {183: "AArch64", 40: "ARM"}.get(machine, f"EM_{machine}"),
    }


def metadata(path: pathlib.Path):
    dynamic = run_readelf(path, "-d")
    symbols = run_readelf(path, "-V")
    soname = re.search(r"\(SONAME\).*?\[(.*?)\]", dynamic)
    needed = sorted(set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", dynamic)))
    versions = sorted(set(re.findall(r"Name: ([^\s]+)", symbols)))
    return {
        "soname": soname.group(1) if soname else path.name,
        "needed": needed,
        "symbol_versions": versions,
        "readelf_available": bool(dynamic),
    }


def sha256(path: pathlib.Path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def classify(relative: str, name: str, info, meta):
    combined = relative + " " + name + " " + meta["soname"]
    if info["class"] != 64 or info["machine"] != 183:
        return "wrong_abi", "Not ELF64/AArch64; cannot satisfy a 64-bit process."
    if any(name.startswith(prefix) for prefix in PLATFORM_PREFIXES):
        return "platform_owned", "Android platform/runtime library; do not import from a donor vendor."
    if DEVICE_MARKERS.search(combined):
        return "hardware_or_device_specific", "Name/path indicates a device or hardware subsystem implementation."
    if QUALCOMM_COMMON.search(combined):
        return "generic_vendor_candidate", "Common-looking Qualcomm support library; verify chipset, symbols and dependency closure."
    if relative.startswith(("hw/", "egl/", "vulkan/")):
        return "hardware_or_device_specific", "Hardware module directory; implementation is hardware-dependent."
    return "review_required", "No safe generic classification; inspect strings, symbols and dependencies manually."


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=LIB64,
                        help="vendor/lib64 directory to scan")
    parser.add_argument("--output", type=pathlib.Path,
                        help="write JSON report (default: stdout)")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"lib64 directory not found: {root}")

    records = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        info = elf_header(path)
        if not info:
            continue
        relative = path.relative_to(root).as_posix()
        meta = metadata(path)
        category, reason = classify(relative, path.name, info, meta)
        records.append({
            "path": relative, **info, **meta,
            "sha256": sha256(path),
            "classification": category,
            "reason": reason,
        })

    counts = {}
    for item in records:
        counts[item["classification"]] = counts.get(item["classification"], 0) + 1
    report = {
        "schema": 1,
        "scope": "vendor/lib64 ELF compatibility triage",
        "root": str(root),
        "import_policy": "No files are copied. generic_vendor_candidate is a review queue, not approval.",
        "readelf_available": shutil.which("readelf") is not None,
        "counts": counts,
        "files": records,
    }
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    else:
        print(rendered, end="")
    print(f"Scanned {len(records)} ELF objects; candidate queue: {counts.get('generic_vendor_candidate', 0)}",
          file=sys.stderr)


if __name__ == "__main__":
    main()
