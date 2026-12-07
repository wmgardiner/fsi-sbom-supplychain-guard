"""CycloneDX SBOM third-party ICT risk policy evaluator."""

from dataclasses import dataclass
from typing import Any, Dict, List, Set

RESTRICTED_LICENSES: Set[str] = {"AGPL-3.0", "AGPL-3.0-ONLY", "GPL-3.0", "GPL-3.0-ONLY"}
DENIED_ADVISORIES: Dict[str, Set[str]] = {
    "log4j-core": {"2.14.1", "2.15.0"},
    "openssl": {"1.0.2", "1.1.1k"},
}


@dataclass(frozen=True)
class SbomFinding:
    rule_id: str
    component: str
    version: str
    severity: str
    message: str
    framework: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "component": self.component,
            "version": self.version,
            "severity": self.severity,
            "message": self.message,
            "framework": self.framework,
        }


def audit_sbom(sbom: Dict[str, Any]) -> List[SbomFinding]:
    """Evaluate components in a CycloneDX-style JSON SBOM."""
    findings: List[SbomFinding] = []
    for comp in sbom.get("components", []):
        name = str(comp.get("name", "unknown"))
        version = str(comp.get("version", "")).strip()

        if not version or version.lower() in {"latest", "*"} or version.startswith("^") or version.startswith("~"):
            findings.append(
                SbomFinding(
                    "SBOM-VER-001",
                    name,
                    version or "unset",
                    "high",
                    f"Component '{name}' uses unpinned version '{version or 'unset'}'.",
                    "NIST SSDF PW.4 / DORA Art. 28",
                )
            )

        if name.lower() in DENIED_ADVISORIES and version in DENIED_ADVISORIES[name.lower()]:
            findings.append(
                SbomFinding(
                    "SBOM-CVE-001",
                    name,
                    version,
                    "critical",
                    f"Component '{name}@{version}' matches known critical vulnerability advisory.",
                    "DORA Art. 9 / APRA CPS 234",
                )
            )

        for lic_entry in comp.get("licenses", []):
            lic_id = str(lic_entry.get("license", {}).get("id", "")).upper()
            if lic_id in RESTRICTED_LICENSES:
                findings.append(
                    SbomFinding(
                        "SBOM-LIC-001",
                        name,
                        version,
                        "medium",
                        f"Component '{name}' carries restricted copyleft license '{lic_id}'.",
                        "APRA CPS 230 Third-Party Governance",
                    )
                )

        if not comp.get("hashes"):
            findings.append(
                SbomFinding(
                    "SBOM-HASH-001",
                    name,
                    version,
                    "low",
                    f"Component '{name}' is missing cryptographic integrity hashes.",
                    "NIST SSDF PS.2",
                )
            )
    return findings


def parse_spdx_to_cyclonedx(spdx: Dict[str, Any]) -> Dict[str, Any]:
    """Convert an SPDX JSON packages list into CycloneDX-compatible component dicts."""
    components = []
    for pkg in spdx.get("packages", []):
        lic = pkg.get("licenseConcluded") or pkg.get("licenseDeclared")
        licenses = [{"license": {"id": lic}}] if lic and lic != "NOASSERTION" else []
        hashes = [{"alg": c.get("algorithm", ""), "content": c.get("checksumValue", "")} for c in pkg.get("checksums", [])]
        components.append(
            {
                "name": pkg.get("name", "unknown"),
                "version": pkg.get("versionInfo", ""),
                "licenses": licenses,
                "hashes": hashes,
            }
        )
    return {"bomFormat": "CycloneDX", "components": components}


def summarize_sbom_findings(findings: List[SbomFinding]) -> Dict[str, int]:
    """Return finding counts grouped by severity."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts
