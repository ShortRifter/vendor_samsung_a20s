# A20s lib64 compatibility filter

The first implementation is a conservative inventory/classifier. It does not
copy or delete libraries and does not declare any donor blob safe merely
because its basename matches.

Run from the vendor repository root:

```bash
python3 tools/audit-lib64-compat.py --output artifacts/lib64-compat.json
```

The report records each ELF object's architecture, SONAME, DT_NEEDED entries,
symbol-version names, SHA-256 and classification.

## Classifications

- `platform_owned`: Android runtime/framework libraries. Prefer the matching
  Android system image/VNDK; do not import these from a donor vendor.
- `hardware_or_device_specific`: implementation belongs to a hardware
  subsystem or device. Excluded from cross-device import candidates.
- `generic_vendor_candidate`: common-looking Qualcomm support library. This
  is only a review queue; chipset/API compatibility and dependency closure
  must still be checked.
- `review_required`: insufficient evidence to call it generic or specific.
- `wrong_abi`: not ELF64/AArch64 and cannot satisfy an AArch64 process.

## Donor comparison gate

Run the classifier independently on A20s and each donor's extracted
`vendor/lib64`, then compare candidates using all of:

1. ELF class and machine (ELF64/AArch64).
2. SONAME, not just filename.
3. DT_NEEDED dependency closure against the target's vendor/system linker
   namespaces.
4. Exported symbols and symbol versions.
5. Android platform/VNDK generation and Qualcomm interface generation.
6. Device/hardware references in strings, init services and configuration.
7. Hashes, to identify exact matches that need no replacement.

Never copy a library whose dependencies cannot be resolved on the target.
Never replace an existing A20s object without a demonstrated compatibility
gap. A donor library is only a candidate after its own hardware assumptions
and service consumer are identified.

The initial name-based rules intentionally over-classify ambiguous Qualcomm
and vendor libraries into review queues. Refine rules only with evidence from
the actual ELF metadata and consumers. The tool requires Python 3; GNU
`readelf` is strongly recommended for dependency and symbol-version details.

## Target/donor comparison

Extract each donor's `vendor/lib64` tree separately and run:

```bash
python3 tools/compare-lib64-donor.py \
    --target lib64 \
    --donor /path/to/donor/vendor/lib64 \
    --system-lib64 /path/to/target/system/lib64 \
    --system-lib64 /path/to/target/system_ext/lib64 \
    --output artifacts/a20s-vs-donor-lib64.json
```

The comparison matches donor objects by ELF SONAME and reports exact hashes,
missing SONAMEs and same-SONAME/different-content cases. Optional
`--system-lib64` roots let the checker account for libraries already supplied
by the target system image/VNDK. Each candidate also gets a direct
`DT_NEEDED` resolution result: dependencies satisfied by the target,
dependencies found only in the donor, and unresolved dependencies. A
donor-only dependency is not automatically safe to import; it must go through
the same classification and ABI review. This is direct-dependency triage, not
a complete transitive linker-namespace or symbol-compatibility proof.

The comparison deliberately does not approve imports. The generic Qualcomm
candidate queue is limited to common-looking library names; all other
non-platform, non-obviously hardware-specific objects remain in manual review.
