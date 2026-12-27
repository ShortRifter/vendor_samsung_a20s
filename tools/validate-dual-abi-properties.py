#!/usr/bin/env python3
"""Validate the A20s vendor's dual-ABI property contract."""

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]


def read_properties(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if key in values:
            raise ValueError(f"{path}:{number}: duplicate property {key}")
        values[key] = value
    return values


def main() -> int:
    errors: list[str] = []
    vendor = read_properties(ROOT / "build.prop")
    defaults = read_properties(ROOT / "default.prop")

    expected_vendor = {
        "ro.vendor.product.cpu.abilist": "arm64-v8a,armeabi-v7a,armeabi",
        "ro.vendor.product.cpu.abilist64": "arm64-v8a",
        "ro.vendor.product.cpu.abilist32": "armeabi-v7a,armeabi",
    }
    expected_defaults = {
        "ro.zygote": "zygote64_32",
        "ro.bionic.arch": "arm64",
        "ro.bionic.2nd_arch": "arm",
        "ro.bionic.2nd_cpu_variant": "cortex-a53",
        "dalvik.vm.isa.arm.variant": "cortex-a53",
        "dalvik.vm.isa.arm.features": "default",
    }

    for key, expected in expected_vendor.items():
        actual = vendor.get(key)
        if actual != expected:
            errors.append(f"build.prop: {key} expected {expected!r}, got {actual!r}")

    for key, expected in expected_defaults.items():
        actual = defaults.get(key)
        if actual != expected:
            errors.append(f"default.prop: {key} expected {expected!r}, got {actual!r}")

    if defaults.get("dalvik.vm.dex2oat64.enabled", "").lower() == "true":
        errors.append("default.prop must not force 64-bit-only dex2oat")

    rc = (ROOT / "etc/init/boringssl_self_test.rc").read_text(encoding="utf-8")
    if "property:ro.product.cpu.abilist64=*" not in rc:
        errors.append("BoringSSL self-test must remain conditional on a 64-bit ABI")
    if "reboot_on_failure reboot,boringssl-self-check-failed" not in rc:
        errors.append("BoringSSL reboot_on_failure safeguard is missing")

    if errors:
        print("DUAL-ABI VALIDATION FAILED")
        for error in errors:
            print(f" - {error}")
        return 1

    print("DUAL-ABI VALIDATION PASSED")
    print(" - ARM64 and ARM32 vendor ABI lists are advertised")
    print(" - dual-zygote and Cortex-A53 ARM32 runtime defaults are present")
    print(" - 64-bit BoringSSL self-test remains guarded and fail-safe")
    return 0


if __name__ == "__main__":
    sys.exit(main())
