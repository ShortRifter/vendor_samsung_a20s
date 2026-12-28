#!/usr/bin/env python3
"""Regression checks for A20s Qualcomm audio kernel-module startup ordering."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
INIT = (ROOT / "etc/init/hw/init.target.rc").read_text()
DEP = (ROOT / "lib/modules/modules.dep").read_text()
LOAD = (ROOT / "lib/modules/modules.load").read_text().splitlines()

COMMAND = "exec u:r:vendor_modprobe:s0 -- /vendor/bin/modprobe -a -d /vendor/lib/modules"
assert INIT.count(COMMAND) == 1, "expected exactly one Qualcomm audio modprobe command"
assert re.search(r"(?m)^on late-fs\n(?:(?!^on ).*\n)*?    wait /vendor/lib/modules/audio_apr\.ko 5\n"
                 r"(?:(?!^on ).*\n)*?    " + re.escape(COMMAND), INIT), (
    "audio modules must load at late-fs after the fs-stage vendor mount, after waiting for audio_apr.ko"
)
assert not re.search(r"(?m)^on (?:early-init|post-fs)\n(?:(?!^on ).*\n)*?" + re.escape(COMMAND), INIT), (
    "audio modules must load from late-fs, not early-init or post-fs"
)

# Every audio module requested by init must be present in the packaged module set
# and represented in modules.dep so modprobe can resolve the module dependency graph.
block = INIT.split(COMMAND, 1)[1].splitlines()[0]
requested = block.split()
assert requested, "empty audio module list"
dep_names = set(re.findall(r"(?:^|/)((?:audio_[A-Za-z0-9_]+)\.ko):", DEP, re.M))
packaged = {Path(name).stem for name in LOAD if name.startswith("audio_") and name.endswith(".ko")}
for name in requested:
    assert name.startswith("audio_"), f"unexpected non-audio module in audio load list: {name}"
    assert name in packaged, f"{name}.ko is not listed in modules.load"
    assert name in dep_names, f"{name}.ko has no modules.dep entry"

print(f"Verified late-fs audio module loading and {len(requested)} packaged audio modules.")
