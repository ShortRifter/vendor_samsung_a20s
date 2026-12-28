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

COMMAND = "exec u:r:vendor_modprobe:s0 -- /vendor/bin/modprobe -a -d /vendor/lib/modules"
assert INIT.count(COMMAND) == 1, "expected exactly one Qualcomm audio modprobe command"
assert re.search(r"(?m)^on late-fs\\n(?:(?!^on ).*\\n)*?    wait /vendor/lib/modules/audio_apr\\.ko 5\\n"
                 r"(?:(?!^on ).*\\n)*?    " + re.escape(COMMAND), INIT), (
    "audio modules must load at late-fs after the fs-stage vendor mount, after waiting for audio_apr.ko"
)
assert not re.search(r"(?m)^on (?:early-init|post-fs)\\n(?:(?!^on ).*\\n)*?" + re.escape(COMMAND), INIT), (
    "audio modules must load from late-fs, not early-init or post-fs"
)

# /vendor/bin/modprobe is a symlink to toolbox. The vendor_modprobe domain
# explicitly permits execution of vendor_toolbox_exec, so the symlink target
# must carry that label or SELinux can deny the module-loader before insmod.
modprobe = ROOT / "bin/modprobe"
assert modprobe.is_symlink(), "bin/modprobe must remain the toolbox applet symlink"
assert os.readlink(modprobe) == "toolbox", "modprobe symlink target changed unexpectedly"
assert re.search(
    r"(?m)^/\\(vendor\\|system/vendor\\)/bin/toolbox\\s+u:object_r:vendor_toolbox_exec:s0$",
    FILE_CONTEXTS,
), "vendor/bin/toolbox must be labeled vendor_toolbox_exec"
assert "(allow vendor_modprobe vendor_toolbox_exec_30_0 (file (read getattr map execute open entrypoint)))" in SEPOLICY, (
    "vendor_modprobe must retain its SELinux execute permission for vendor_toolbox_exec"
)

# Every audio module requested by init must be present in modules.load,
# modules.dep and the actual payload. A stale index must not pass this test.
block = INIT.split(COMMAND, 1)[1].splitlines()[0]
requested = block.split()
assert requested, "empty audio module list"
dep_names = set(re.findall(r"(?:^|/)((?:audio_[A-Za-z0-9_]+)\\.ko):", DEP, re.M))
packaged = {Path(name).stem for name in LOAD if name.startswith("audio_") and name.endswith(".ko")}
for name in requested:
    assert name.startswith("audio_"), f"unexpected non-audio module in audio load list: {name}"
    assert name in packaged, f"{name}.ko is not listed in modules.load"
    assert name in dep_names, f"{name}.ko has no modules.dep entry"
    assert (MODULE_DIR / f"{name}.ko").is_file(), f"{name}.ko is missing from lib/modules"

print(f"Verified SELinux-executable modprobe path, late-fs loading and {len(requested)} audio modules.")
