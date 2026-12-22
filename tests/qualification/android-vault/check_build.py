"""Check the release build's packaging. Signature verification is a separate step."""
from pathlib import Path
import unittest
from xml.etree import ElementTree as ET

import test_render_header
from check_package import ANDROID, check_built_apk, check_exclusions, check_manifest, extraction_path

ROOT = Path(__file__).resolve().parents[3]
VAULT = ROOT / "clients/android-vault"


class ReleaseBuildTests(unittest.TestCase):
    def test_unsigned_release(self):
        apk, = (VAULT / "build/outputs/apk/release").glob("*-unsigned.apk")
        check_built_apk(apk)


class IsolatedPackageTests(unittest.TestCase):
    PACKAGE = "one.opensoft.openpass.vault.qa123"
    HOST = "isolated.invalid"

    def setUp(self):
        self.qa = (self.PACKAGE, self.HOST)
        self.manifest = ET.parse(VAULT / "src/main/AndroidManifest.xml").getroot()
        self.manifest.set("package", self.PACKAGE)
        library = ROOT / "tests/qualification/android-keystore/library/AndroidManifest.xml"
        self.manifest.find("application").append(ET.parse(library).find("application/activity"))
        self.activity = self.manifest.find("application/activity")
        self.activity.set(ANDROID + "name", "one.opensoft.openpass.vault.VaultActivity")
        self.route = self.activity.find("intent-filter[data]")
        self.route.find("data").set(ANDROID + "host", self.HOST)

    def test_package_requires_exact_opt_in(self):
        with self.assertRaisesRegex(ValueError, "package"):
            check_manifest(self.manifest)
        self.assertEqual(check_manifest(self.manifest, self.qa), "@xml/no_transfer")
        with self.assertRaisesRegex(ValueError, "package"):
            check_manifest(self.manifest, (self.PACKAGE + "4", self.HOST))
        for package in ("one.opensoft.openpass.vault", "unrelated.qa123"):
            with self.subTest(package=package):
                self.manifest.set("package", package)
                with self.assertRaisesRegex(ValueError, "package"):
                    check_manifest(self.manifest, (package, self.HOST))

    def test_default_package_keeps_original_rules(self):
        self.manifest.set("package", "one.opensoft.openpass.vault")
        self.assertEqual(check_manifest(self.manifest), "@xml/no_transfer")

    def test_rejects_broad_or_malformed_link_even_if_requested(self):
        for host in ("*.example.invalid", "https://example.invalid", ".example.invalid", "a" * 64 + ".invalid"):
            with self.subTest(host=host):
                self.route.find("data").set(ANDROID + "host", host)
                with self.assertRaisesRegex(ValueError, "App Link"):
                    check_manifest(self.manifest, (self.PACKAGE, host))

    def test_only_vault_handles_the_return(self):
        alias = ET.SubElement(self.manifest.find("application"), "activity-alias")
        alias.append(self.route)
        with self.assertRaisesRegex(ValueError, "App Link"):
            check_manifest(self.manifest, self.qa)

    def test_return_link_requires_one_exact_destination(self):
        for attr, value in (("host", "other.invalid"), ("scheme", "http"), ("path", "/")):
            with self.subTest(attr=attr):
                data = self.route.find("data")
                original = data.get(ANDROID + attr)
                data.set(ANDROID + attr, value)
                with self.assertRaisesRegex(ValueError, "App Link"):
                    check_manifest(self.manifest, self.qa)
                data.set(ANDROID + attr, original)
        self.route.append(ET.Element("data", {ANDROID + "host": "other.invalid"}))
        with self.assertRaisesRegex(ValueError, "App Link"):
            check_manifest(self.manifest, self.qa)

    def test_auto_verification_and_vault_activity_required(self):
        self.route.set(ANDROID + "autoVerify", "false")
        with self.assertRaisesRegex(ValueError, "App Link"):
            check_manifest(self.manifest, self.qa)
        self.route.set(ANDROID + "autoVerify", "true")
        self.activity.set(ANDROID + "name", "unrelated.Activity")
        with self.assertRaisesRegex(ValueError, "App Link"):
            check_manifest(self.manifest, self.qa)

    def test_isolated_build_keeps_backup_and_key_check_policy(self):
        app = self.manifest.find("application")
        app.set(ANDROID + "allowBackup", "true")
        with self.assertRaisesRegex(ValueError, "allowBackup"):
            check_manifest(self.manifest, self.qa)
        app.set(ANDROID + "allowBackup", "false")
        app.findall("activity")[-1].set(ANDROID + "exported", "true")
        with self.assertRaisesRegex(ValueError, "Key Check"):
            check_manifest(self.manifest, self.qa)


class TransferPolicyTests(unittest.TestCase):
    def test_each_channel_needs_all_four_exclusions(self):
        source = VAULT / "src/main/res/xml/no_transfer.xml"
        check_exclusions(ET.parse(source).getroot())
        for channel in ("cloud-backup", "device-transfer"):
            for domain in ("file", "database", "root", "sharedpref"):
                with self.subTest(channel=channel, domain=domain):
                    rules = ET.parse(source).getroot()
                    rule = rules.find(f"{channel}/exclude[@domain='{domain}']")
                    rule.set("path", "subset")
                    with self.assertRaisesRegex(ValueError, f"Incomplete {channel}"):
                        check_exclusions(rules)

    def test_compiled_rules_follow_the_manifest(self):
        resources = (
            "resource 0x7f010000 xml/another_policy\n"
            "  () (file) res/a.xml type=XML\n"
            "resource 0x7f010001 xml/no_transfer\n"
            "  () (file) res/b.xml type=XML\n"
        )
        for reference in ("@xml/no_transfer", "@ref/0x7f010001", "@0x7f010001"):
            self.assertEqual(extraction_path(reference, resources), "res/b.xml")
        with self.assertRaises(ValueError):
            extraction_path("@0x7f010000", resources)
        with self.assertRaises(ValueError):
            extraction_path("@xml/no_transfer", resources + "  (v33) (file) res/c.xml type=XML\n")


def load_tests(loader, tests, _pattern):
    """Include the paired-site renderer in the Android build check."""
    tests.addTests(loader.loadTestsFromModule(test_render_header))
    return tests


if __name__ == "__main__":
    unittest.main()
