# FSI SBOM Supply Chain Policy Rules

| Rule ID | Severity | Check | Regulatory Mapping |
|---|---|---|---|
| `SBOM-CVE-001` | CRITICAL | Known vulnerable dependency version | DORA Art. 9 / APRA CPS 234 |
| `SBOM-VER-001` | HIGH | Unpinned / floating version specifier | NIST SSDF PW.4 / DORA Art. 28 |
| `SBOM-LIC-001` | MEDIUM | Restricted copyleft license (`GPL-3.0`, `AGPL-3.0`) | APRA CPS 230 |
| `SBOM-HASH-001` | LOW | Missing SHA-256 integrity hash | NIST SSDF PS.2 |
