import unittest

from render_header import INDEX, render

PACKAGE = "one.opensoft.openpass.vault.test"
BADGING = (f"package: name='{PACKAGE}' versionCode='13' versionName='2.4.0-qa.13'\n"
           "application-label:'openPass Test & Preview'\n")


class HeaderTests(unittest.TestCase):
    def test_signed_out_header_identifies_the_paired_build(self):
        page = render(INDEX.read_text(encoding="utf-8"), BADGING, PACKAGE)
        header = page.split("<header", 1)[1].split("</header>", 1)[0]
        self.assertIn("<b>Test &amp; Preview</b><small>v2.4.0-qa.13</small>", header)
        self.assertIn('<div class="vault-brand">', header)
        self.assertLess(header.index("wordmark"), header.index("vault-build"))
        self.assertLess(header.index("vault-build"), header.index("session-actions"))
        self.assertEqual(page.count("vault-build"), 1)

    def test_directory_samples_require_explicit_isolated_qa(self):
        page = INDEX.read_text(encoding="utf-8")
        package = "one.opensoft.openpass.vault.qa39"
        badging = BADGING.replace(PACKAGE, package)
        self.assertNotIn("data-sample-vaults", render(page, badging, package))
        self.assertIn("data-sample-vaults", render(page, badging, package, sample_vaults=True))
        with self.assertRaises(ValueError):
            render(page, BADGING, PACKAGE, sample_vaults=True)

    def test_missing_or_mismatched_build_is_rejected(self):
        page = INDEX.read_text(encoding="utf-8")
        for data in ("", BADGING.replace("versionName", "missing"), BADGING.replace(PACKAGE, "unrelated")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                render(page, data, PACKAGE)
        with self.assertRaises(ValueError):
            render(render(page, BADGING, PACKAGE), BADGING, PACKAGE)
