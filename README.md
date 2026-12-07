# FSI SBOM Supply Chain Guard

Audits CycloneDX JSON SBOMs against Financial Services third-party ICT risk policies (**DORA**, **APRA CPS 230**, **NIST SSDF**).

## Checks
- Unpinned or floating package versions
- Restricted copyleft licenses (`GPL-3.0`, `AGPL-3.0`)
- Known vulnerable component advisories
- Missing package hashes / provenance metadata

## Quick Start
```bash
python3 -m sbom_guard.cli examples/sample_sbom.json
python3 -m unittest discover -s tests -v
```
