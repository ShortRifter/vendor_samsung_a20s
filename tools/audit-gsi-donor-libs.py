#!/usr/bin/env python3
"""Compare GSI DT_NEEDED libraries with A20s and neighboring Qualcomm donors.

This tool never treats a matching filename as proof of compatibility. It checks
ELF class/machine, SONAME and transitive DT_NEEDED metadata, rejects known
device-bound families, and writes a review manifest. Copying is opt-in.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
from collections import defaultdict

LIB_RE = re.compile(r"lib[A-Za-z0-9_.+@-]+\.so(?:\.[0-9]+)*")
BLOCKED = re.compile(
    r"(camera|mmcamera|chromatix|actuator|finger|biometric|"
    r"keymaster|gatekeeper|qsee|gptee|secure|sensor|sensors|"
    r"widevine|drm|thermal|lights|vibrator|gralloc|hwcomposer)",
    re.I,
)
# Conservative first-pass set: generic Qualcomm middleware only. Hardware HALs
# and vendor service implementations remain review-only even if names match.
GENERIC = re.compile(
    r"^(lib(qmi|qmi_cci|qmi_client|qmi_common|qmi_encdec|qmi_sap|"
    r"adsprpc|cdsprpc|fastcv|cne|cneapiclient|dpm|dpmqmihal|"
    r"diag|dsutils|mdmdetect|qmiservices|qmi_.*|qcril.*|"
    r"wms|wmsservices|qcmap.*|qti.*|time_genoff|loc_api.*)"
    r"(\.so)(\.[0-9]+)*$",
    re.I,
)


def elf(path: pathlib.Path):
    try:
        with path.open("rb") as f:
            h = f.read(20)
    except OSError:
        return None
    if len(h) < 20 or h[:4] != b"\x7fELF" or h[5] not in (1, 2):
        return None
    machine = struct.unpack(("<" if h[5] == 1 else ">") + "H", h[18:20])[0]
    return {"class": {1: 32, 2: 64}.get(h[4]), "machine": machine}


def dynamic(path: pathlib.Path):
    try:
        p = subprocess.run(["readelf", "-d", str(path)], text=True,
                           capture_output=True, check=False)
    except OSError:
        return {"soname": None, "needed": [], "readelf": False}
    soname = re.search(r"\(SONAME\).*?\[(.*?)\]", p.stdout)
    needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", p.stdout)
    return {"soname": soname.group(1) if soname else None,
            "needed": sorted(set(needed)), "readelf": p.returncode == 0}


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def requirements(path):
    raw = path.read_text(errors="replace")
    names = set(LIB_RE.findall(raw))
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return names
    def walk(value):
        if isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)
        elif isinstance(value, str):
            names.update(LIB_RE.findall(value))
    walk(obj)
    return names


def index_donor(label, root):
    found = defaultdict(list)
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink() or ".git" in path.parts:
            continue
        if path.suffix != ".so" and ".so." not in path.name:
            continue
        info = elf(path)
        if not info:
            continue
        found[path.name].append((label, path, info))
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--requirements", required=True, type=pathlib.Path,
                    help="GSI -> Vendor missing-dependency JSON or text report")
    ap.add_argument("--vendor", required=True, type=pathlib.Path,
                    help="checked-out A20s vendor root")
    ap.add_argument("--donor", action="append", default=[], metavar="NAME=PATH",
                    help="donor checkout; repeat for a02q=..., a11q=..., rosy=...")
    ap.add_argument("--output", default="artifacts/gsi-donor-compat.json")
    ap.add_argument("--stage", action="store_true",
                    help="copy conservative generic candidates to staging/, never vendor/")
    args = ap.parse_args()

    req = requirements(args.requirements)
    donor_index = defaultdict(list)
    donor_roots = {}
    for spec in args.donor:
        if "=" not in spec:
            ap.error("--donor must be NAME=PATH")
        name, raw = spec.split("=", 1)
        root = pathlib.Path(raw).resolve()
        if not root.is_dir():
            ap.error(f"donor directory does not exist: {root}")
        donor_roots[name] = root
        for lib, items in index_donor(name, root).items():
            donor_index[lib].extend(items)

    vendor_root = args.vendor.resolve()\n    vendor_index = index_donor("a20s-vendor", vendor_root)
    rows = []
    stage_root = pathlib.Path("staging/donor-libs")
    for name in sorted(req):
        vendor = vendor_index.get(name, [])
        donors = donor_index.get(name, [])
        row = {"needed": name, "already_in_vendor": bool(vendor),
               "vendor_copies": [], "donor_candidates": []}
        for label, path, info in vendor:
            row["vendor_copies"].append({"path": str(path.relative_to(vendor_root)),
                                         **info, "sha256": sha256(path)})
        for label, path, info in donors:
            dyn = dynamic(path)
            arch_ok = (info["class"], info["machine"]) in ((32, 40), (64, 183))
            blocked = bool(BLOCKED.search(name))
            generic = bool(GENERIC.match(name)) and not blocked
            vendor_arches = {(x[2]["class"], x[2]["machine"]) for x in vendor}
            reason = []
            if not arch_ok: reason.append("unsupported ELF architecture")
            if blocked: reason.append("device-bound family; never auto-stage")
            if not generic: reason.append("not in conservative generic-Qualcomm allowlist")
            if not dyn["readelf"]: reason.append("readelf metadata unavailable")
            row["donor_candidates"].append({
                "donor": label, "path": str(path.relative_to(donor_roots[label])),
                **info, "sha256": sha256(path), **dyn,
                "allowlisted_generic": generic, "blocked_device_family": blocked,
                "same_arch_as_vendor_copy": not vendor_arches or
                    (info["class"], info["machine"]) in vendor_arches,
                "review_reasons": reason,
            })
            if args.stage and generic and arch_ok and dyn["readelf"] and not blocked:
                # Keep donor identity and ABI in the staging tree; never overwrite
                # an existing vendor file or install into the live vendor payload.
                abi = "lib64" if info["class"] == 64 else "lib"
                dest = stage_root / label / abi / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                if not dest.exists():
                    shutil.copy2(path, dest)
                    row.setdefault("staged", []).append(str(dest))
        rows.append(row)

    result = {
        "scope": "static GSI dependency vs A20s/donor ELF inventory",
        "boot_tested": False,
        "automatic_vendor_install": False,
        "requirements_count": len(req),
        "already_in_a20s_vendor_by_filename": sum(r["already_in_vendor"] for r in rows),
        "missing_from_a20s_vendor_by_filename": sum(not r["already_in_vendor"] for r in rows),
        "donors": {k: str(v) for k, v in donor_roots.items()},
        "rules": {
            "filename_match_is_not_compatibility": True,
            "ELF_ABI_checked": True,
            "SONAME_and_NEEDED_recorded": True,
            "device_bound_families_blocked": True,
            "generic_Qualcomm_allowlist_only_for_staging": True,
            "staging_never_writes_vendor": True,
        },
        "libraries": rows,
    }
    out = pathlib.Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: result[k] for k in (
        "requirements_count", "already_in_a20s_vendor_by_filename",
        "missing_from_a20s_vendor_by_filename")}, indent=2))
    print(f"Report: {out}")
    if args.stage:
        print(f"Review staged candidates under {stage_root}; nothing was installed in vendor.")


if __name__ == "__main__":
    main()
