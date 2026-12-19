"""Check the release build's packaging. Signature verification is a separate step."""
from pathlib import Path
import unittest
from xml.etree import ElementTree as ET

from check_package import check_built_apk, check_exclusions, extraction_path

ROOT = Path(__file__).resolve().parents[3]
VAULT = ROOT / "clients/android-vault"


class ReleaseBuildTests(unittest.TestCase):
    def test_unsigned_release(self):
        apk, = (VAULT / "build/outputs/apk/release").glob("*-unsigned.apk")
        check_built_apk(apk)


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


if __name__ == "__main__":
    unittest.main()
