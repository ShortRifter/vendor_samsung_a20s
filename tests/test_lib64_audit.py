import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "tools" / "compare-lib64-donor.py"
SPEC = importlib.util.spec_from_file_location("compare_lib64_donor", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class DependencyResolutionTests(unittest.TestCase):
    def setUp(self):
        self.target = MODULE.dependency_map([
            {"soname": "libtarget.so", "elf_class": 64, "machine": 183},
        ])
        self.donor = MODULE.dependency_map([
            {"soname": "libdonor.so", "elf_class": 64, "machine": 183},
        ])
        self.system = MODULE.dependency_map([
            {"soname": "libc.so", "elf_class": 64, "machine": 183},
        ])

    def test_target_and_system_dependencies_are_satisfied(self):
        item = {"needed": ["libtarget.so", "libc.so"]}
        result = MODULE.resolve_dependencies(item, self.target, self.donor, self.system)
        self.assertEqual(result["target_satisfied"], ["libtarget.so", "libc.so"])
        self.assertEqual(result["donor_only"], [])
        self.assertEqual(result["unresolved"], [])
        self.assertTrue(result["complete_on_target"])

    def test_donor_only_dependency_is_not_target_complete(self):
        item = {"needed": ["libdonor.so"]}
        result = MODULE.resolve_dependencies(item, self.target, self.donor, self.system)
        self.assertEqual(result["donor_only"], ["libdonor.so"])
        self.assertFalse(result["complete_on_target"])

    def test_unresolved_dependency_is_reported(self):
        item = {"needed": ["libmissing.so"]}
        result = MODULE.resolve_dependencies(item, self.target, self.donor, self.system)
        self.assertEqual(result["unresolved"], ["libmissing.so"])
        self.assertFalse(result["complete_on_target"])


if __name__ == "__main__":
    unittest.main()
