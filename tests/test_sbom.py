"""Unit tests for FSI SBOM Supply Chain Guard."""

import json
from pathlib import Path
import unittest

from sbom_guard.auditor import audit_sbom

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class TestSbomAuditor(unittest.TestCase):
    def test_sample_sbom_flags_expected_risks(self) -> None:
        sbom = json.loads((EXAMPLES_DIR / "sample_sbom.json").read_text(encoding="utf-8"))
        findings = audit_sbom(sbom)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"SBOM-CVE-001", "SBOM-HASH-001", "SBOM-VER-001", "SBOM-LIC-001"})

    def test_clean_component_has_zero_findings(self) -> None:
        sbom = {
            "components": [
                {
                    "name": "urllib3",
                    "version": "2.2.3",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "hashes": [{"alg": "SHA-256", "content": "deadbeef"}],
                }
            ]
        }
        self.assertEqual(audit_sbom(sbom), [])


if __name__ == "__main__":
    unittest.main()
