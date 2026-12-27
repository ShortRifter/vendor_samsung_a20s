# A20s CPU / power / thermal donor audit

Target: `ShortRifter/vendor_samsung_a20s`
Branch: `rewrite/a20s-android17-vendor`
Audited target commit: `61c90463caf0adfe29775da85cd5358f696f453d`

Donors:
- Samsung Galaxy A02s / M02s (`a02q`): `FliziNICH/android_vendor_samsung_a02q`, branch `main`.
- Xiaomi Redmi 5 (`rosy`): `bananadroid-devices/android_vendor_xiaomi_rosy`, branch `13`.

## Platform compatibility

The A20s device configuration identifies the platform as `msm8953`, uses Cortex-A53 in AArch64 plus a 32-bit secondary ABI, and the target Qualcomm performance config explicitly defines an `sdm450` target with eight cores across two four-core clusters. The A20s `etc/perf/targetconfig.xml` is byte-identical to the A02q donor's file (Git blob SHA `a831a3d00e275509560af2bf4aad33268c08cf73`). The A02s/M02s device tree identifies both models as the shared `a02q` platform and Qualcomm MSM8953 / Snapdragon 450. M02s is therefore not a separate SoC donor: its platform is already represented by A02s.

## Existing A20s CPU / power stack

The target already contains a complete 32-bit and 64-bit Qualcomm performance stack, including:
- `vendor.qti.hardware.perf@2.2-service` and its init service.
- `libqti-perfd.so`, `libqti-perfd-client.so`, `libqti-iopd-client.so`.
- `libperfconfig.so`, `libperfgluelayer.so`, `libperfioctl.so`.
- `vendor.qti.hardware.perf@1.0` through `@2.2` libraries.
- `vendor.qti.hardware.iop@1.0` and `@2.0` libraries.
- 32-bit and 64-bit Qualcomm power HAL modules and Samsung thermal / misc-power services.

The A02q vendor tree has no files under `proprietary/vendor/lib64/` (zero 64-bit vendor library blobs). Its performance service is `vendor.qti.hardware.perf@2.0-service`, while A20s already uses `@2.2`. Its perfd, power HAL, IOP and performance libraries are different blobs and generally older/smaller. Importing those over A20s would risk downgrading the existing stack; copying them into `lib64` would be invalid without an actual ELF64 build.

The A20s target-resource config differs from A02q's, so the donor's complete XML must not overwrite the target's version. Both configs include SDM450-specific schedutil nodes, but target kernel node availability still needs runtime validation.

## Redmi 5 exact matches

These six files are byte-identical between the Redmi 5 vendor tree and A20s target:
- `bin/thermal-engine`
- `etc/init/init_thermal-engine.rc`
- `lib/libthermalclient.so`
- `lib/vendor.qti.hardware.qdutils_disp@1.0.so`
- `lib64/libthermalclient.so`
- `lib64/vendor.qti.hardware.qdutils_disp@1.0.so`

They are already present in A20s, so there is nothing to import from rosy for these paths.

## Thermal policy lead — not yet safe to transplant

A02q's `thermal-engine.conf` contains CPU cooling sections for `cpu0` and `cpu4`, using the `MSM-thermal` sensor and explicit frequency caps. The A20s target's `thermal-engine.conf` currently contains battery-charge monitoring only; A20s also has a Samsung thermal HAL service. This makes the A02q CPU policy worth investigating, but not safe to copy as-is: the sensor names, thermal zone mapping, cluster order, CPU frequency tables, and ownership interaction with Samsung thermal HAL must be checked against the A20s kernel/device tree and runtime sysfs first. The donor's thermal-engine executable is also a different, larger binary, so it is not selected for replacement.

## Decision

No donor binaries are imported by this audit. A20s already has a newer, dual-ABI Qualcomm performance stack; the rosy thermal components are already identical; and A02q/M02s has no 64-bit vendor library payload. The only concrete follow-up candidate is a carefully adapted CPU thermal policy after verifying A20s thermal sensors and CPU frequency nodes. Preserve all current A20s binaries until that validation is complete.
