#!/usr/bin/env python3
"""Regression tests for architecture-correct vendor dependency inventory."""
import importlib.util
import pathlib
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("audit-elf-abis.py")
SPEC = importlib.util.spec_from_file_location("audit_elf_abis", SCRIPT)
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class VendorDependencyAbiTests(unittest.TestCase):
    def test_32_bit_service_uses_vendor_lib_and_odm_lib(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / "lib").mkdir()
            (root / "lib" / "libaudio32.so").touch()
            (root / "odm" / "lib").mkdir(parents=True)
            (root / "odm" / "lib" / "libodm32.so").touch()
            (root / "lib64").mkdir()
            (root / "lib64" / "libaudio64.so").touch()

            names = AUDIT.vendor_library_names(root)
            service = {"class": 32}
            AUDIT.classify_service_dependencies(
                service,
                ["libaudio32.so", "libodm32.so", "libaudio64.so", "libc.so"],
                names,
            )

            self.assertEqual(service["library_search_dir"], "lib")
            self.assertEqual(
                service["needed_present_in_vendor"],
                ["libaudio32.so", "libodm32.so"],
            )
            self.assertEqual(
                service["needed_not_in_vendor"],
                ["libaudio64.so", "libc.so"],
            )

    def test_64_bit_service_uses_vendor_lib64_and_odm_lib64(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / "lib").mkdir()
            (root / "lib" / "libaudio32.so").touch()
            (root / "lib64").mkdir()
            (root / "lib64" / "libaudio64.so").touch()
            (root / "odm" / "lib64").mkdir(parents=True)
            (root / "odm" / "lib64" / "libodm64.so").touch()

            names = AUDIT.vendor_library_names(root)
            service = {"class": 64}
            AUDIT.classify_service_dependencies(
                service,
                ["libaudio64.so", "libodm64.so", "libaudio32.so", "libc.so"],
                names,
            )

            self.assertEqual(service["library_search_dir"], "lib64")
            self.assertEqual(
                service["needed_present_in_vendor"],
                ["libaudio64.so", "libodm64.so"],
            )
            self.assertEqual(
                service["needed_not_in_vendor"],
                ["libaudio32.so", "libc.so"],
            )

    def test_vendor_absence_is_not_reported_as_global_resolution_failure(self):
        service = {"class": 64}
        AUDIT.classify_service_dependencies(service, ["libc.so"], {64: set()})
        self.assertIn("system or VNDK namespace", service["dependency_note"])


if __name__ == "__main__":
    unittest.main()
