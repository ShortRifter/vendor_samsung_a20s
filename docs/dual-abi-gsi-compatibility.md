# Dual-ABI GSI compatibility status

## Goal

Keep the A20s Android 11 / VNDK 30 vendor usable by both ARM64 and ARM32 Android system images. The Snapdragon 450's Cortex-A53 cores support AArch32 userspace when the ARM64 kernel is built with compat execution enabled.

## Changes on this branch

- `ro.vendor.product.cpu.abilist` advertises `arm64-v8a,armeabi-v7a,armeabi`.
- `ro.vendor.product.cpu.abilist64` remains `arm64-v8a`.
- `ro.vendor.product.cpu.abilist32` advertises `armeabi-v7a,armeabi`.
- Vendor defaults restore `ro.zygote=zygote64_32`, `ro.bionic.2nd_arch=arm`, the Cortex-A53 secondary CPU variant, and the ARM32 Dalvik ISA defaults.
- The 64-bit BoringSSL self-test remains conditional on the presence of a 64-bit ABI. Its `reboot_on_failure` safeguard is unchanged.

This is a deliberate reversal of the 64-bit-only experiment documented in `64bit-only-migration.md`. It restores the vendor's dual-ABI declaration and default runtime selection; it does not manufacture missing libraries or guarantee that every GSI boots.

## Existing payload evidence

The vendor ELF inventory previously found 1,329 standalone ELF32 files plus 17 ELF32 libraries embedded in vendor APKs, alongside 979 standalone ELF64 files. It also found 749 libraries under `vendor/lib` without a same-basename `vendor/lib64` counterpart. That is a strong reason not to advertise this vendor as 64-bit-only when targeting 32-bit systems: many original 32-bit components are still part of the payload.

The counts describe the audited donor payload, not proof that every binary is loadable on every Android release. VNDK, linker namespaces, SELinux policy, VINTF declarations, HAL versions and dependency closure still matter.

## Kernel compatibility

The `ShortRifter/TestKernel` A20s ARM64 defconfig currently contains both:

- `CONFIG_COMPAT=y`
- `CONFIG_COMPAT_BINFMT_ELF=y`

Those options are required for 32-bit ELF userspace on an ARM64 kernel. Their presence is a static configuration check, not a device boot test. Keep them enabled in the actual kernel configuration used to build the boot image.

## What this does not fix

A device stuck at the Samsung/bootloader splash before the Android boot animation is not explained by vendor ABI properties alone. If the kernel has not reached Android init, missing userspace vendor libraries cannot be the immediate cause. Investigate the exact boot image, kernel handoff, DTB/DTBO selection, boot/vendor ramdisk, and early init. If the kernel does reach init, collect the earliest available pstore/ramoops or UART logs before changing libraries.

For MysticGSI/XGSI missing-library failures, collect the exact linker error including the missing SONAME, the process that requested it, ELF class (32/64-bit), and the namespace. Then check whether the library exists in `vendor/lib`, `vendor/lib64`, `system/lib*`, or an appropriate APEX and whether the caller is permitted to see it. Do not add arbitrary symlinks or copy blobs from unrelated devices: ABI, dependencies, firmware interface and SELinux labels must match.

## Validation

Run:

```sh
python3 tools/validate-dual-abi-properties.py
python3 tools/audit-elf-abis.py artifacts/vendor-abi-audit.json
python3 tools/audit-vendor-linker-deps.py artifacts/vendor-linker-deps.json
```

The first command validates the vendor's ABI properties and dual-runtime defaults. The ELF ABI audit inventories actual binary classes. The linker-dependency audit compares each ELF object's `DT_NEEDED` names against same-ABI and opposite-ABI libraries present in this vendor tree. Dependencies absent from vendor may still be supplied by `/system`, an APEX or the target GSI; the report is diagnostic, not a definitive missing-library list. The GitHub Actions workflow uploads `vendor-linker-dependency-audit` for inspection.

**Status: dual-ABI properties/defaults restored and statically validated; no rebuilt vendor image or device boot test has been performed.**
