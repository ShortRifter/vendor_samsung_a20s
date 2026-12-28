#!/usr/bin/env python3
"""Regression checks for A20s Qualcomm audio kernel-module startup."""
from pathlib import Path
import os
import re

ROOT = Path(__file__).resolve().parents[1]
INIT = (ROOT / "etc/init/hw/init.target.rc").read_text()
DEP = (ROOT / "lib/modules/modules.dep").read_text()
LOAD = (ROOT / "lib/modules/modules.load").read_text().splitlines()
FILE_CONTEXTS = (ROOT / "etc/selinux/vendor_file_contexts").read_text()
SEPOLICY = (ROOT / "etc/selinux/vendor_sepolicy.cil").read_text()
MODULE_DIR = ROOT / "lib/modules"
BUILD_PROP = (ROOT / "build.prop").read_text()
TOOLBOX = (ROOT / "bin/toolbox").read_bytes()

# GSI product properties can mask the board variant; force the real Qualcomm HAL.
assert "ro.hardware.audio.primary=msm8953" in BUILD_PROP.splitlines(), (
    "Audio HAL selection must target audio.primary.msm8953.so explicitly"
)
for abi in ("lib", "lib64"):
    assert (ROOT / abi / "hw/audio.primary.msm8953.so").is_file(), (
        f"missing {abi} MSM8953 primary audio HAL"
    )

COMMAND = "exec u:r:vendor_modprobe:s0 -- /vendor/bin/modprobe -a -d /vendor/lib/modules"
assert INIT.count(COMMAND) == 1, "expected exactly one Qualcomm audio modprobe command"
assert re.search(r"(?m)^on late-fs\n(?:(?!^on ).*\n)*?    wait /vendor/lib/modules/audio_apr\.ko 5\n"
                 r"(?:(?!^on ).*\n)*?    " + re.escape(COMMAND), INIT), (
    "audio modules must load at late-fs after the fs-stage vendor mount, after waiting for audio_apr.ko"
)
assert not re.search(r"(?m)^on (?:early-init|post-fs)\n(?:(?!^on ).*\n)*?" + re.escape(COMMAND), INIT), (
    "audio modules must load from late-fs, not early-init or post-fs"
)

# /vendor/bin/modprobe is a symlink to toolbox. The vendor_modprobe domain
# explicitly permits execution of vendor_toolbox_exec, so the symlink target
# must carry that label or SELinux can deny the module-loader before insmod.
modprobe = ROOT / "bin/modprobe"
assert modprobe.is_symlink(), "bin/modprobe must remain the toolbox applet symlink"
assert os.readlink(modprobe) == "toolbox", "modprobe symlink target changed unexpectedly"
assert b"modprobe [-alrqvsDb]" in TOOLBOX, "vendor toolbox does not include the modprobe applet"
assert re.search(
    r"(?m)^/\(vendor\|system/vendor\)/bin/toolbox\s+u:object_r:vendor_toolbox_exec:s0$",
    FILE_CONTEXTS,
), "vendor/bin/toolbox must be labeled vendor_toolbox_exec"
assert "(allow vendor_modprobe vendor_toolbox_exec_30_0 (file (read getattr map execute open entrypoint)))" in SEPOLICY, (
    "vendor_modprobe must retain its SELinux execute permission for vendor_toolbox_exec"
)

# adsprpcd runs as system in its own SELinux domain. Its ADSP domain-0
# initialization opens /dev/adsprpc-smd (qdsp_device); without this rule,
# apps_dev_init/open_dev fails with EPERM before audio DSP services can start.
assert "(allow adsprpcd qdsp_device (chr_file (ioctl read write getattr lock map open)))" in SEPOLICY, (
    "adsprpcd must be allowed to access the FastRPC ADSP device"
)

# Every audio module requested by init must be present in modules.load,
# modules.dep and the actual payload. A stale index must not pass this test.
block = INIT.split(COMMAND, 1)[1].splitlines()[0]
requested = block.split()
assert requested, "empty audio module list"
dep_names = set(re.findall(r"(?:^|/)(audio_[A-Za-z0-9_]+)\.ko:", DEP, re.M))
packaged = {Path(name).stem for name in LOAD if name.startswith("audio_") and name.endswith(".ko")}
for name in requested:
    assert name.startswith("audio_"), f"unexpected non-audio module in audio load list: {name}"
    assert name in packaged, f"{name}.ko is not listed in modules.load"
    assert name in dep_names, f"{name}.ko has no modules.dep entry"
    module_path = MODULE_DIR / f"{name}.ko"
    assert module_path.is_file(), f"{name}.ko is missing from lib/modules"

# All packaged audio modules must be AArch64 and built for the exact kernel
# release/configuration; otherwise modprobe can reject them with -ENOEXEC
# or symbol-version errors even though the module index looks complete.
expected_vermagic = (
    b"vermagic=4.9.227-perf-22853213 SMP preempt "
    b"mod_unload modversions aarch64\0"
)
assert set(requested) == packaged, "init module list does not exactly match packaged audio modules"
for filename in LOAD:
    if not (filename.startswith("audio_") and filename.endswith(".ko")):
        continue
    blob = (MODULE_DIR / filename).read_bytes()
    assert blob[:6] == b"\x7fELF\x02\x01", f"{filename} is not a 64-bit little-endian ELF"
    assert int.from_bytes(blob[18:20], "little") == 183, f"{filename} is not AArch64"
    assert expected_vermagic in blob, f"{filename} vermagic does not match the A20s kernel"

print(f"Verified SELinux-executable modprobe path, late-fs loading, {len(requested)} init modules and AArch64 kernel ABI.")
