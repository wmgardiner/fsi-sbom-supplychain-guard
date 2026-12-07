"""CLI for FSI SBOM Supply Chain Guard."""

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

from sbom_guard.auditor import SbomFinding, audit_sbom


def format_markdown(findings: List[SbomFinding]) -> str:
    if not findings:
        return "# FSI SBOM Audit Report\n\nAll components passed supply chain policy checks.\n"
    lines = [
        "# FSI SBOM Audit Report",
        "",
        "| Severity | Rule ID | Component | Issue | Framework |",
        "|---|---|---|---|---|",
    ]
    for f in findings:
        lines.append(f"| {f.severity.upper()} | `{f.rule_id}` | `{f.component}@{f.version}` | {f.message} | {f.framework} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="fsi-sbom-guard", description="Audit CycloneDX JSON SBOMs for FSI compliance.")
    parser.add_argument("sbom_file", type=Path, help="Path to CycloneDX JSON SBOM.")
    parser.add_argument("--format", choices=["json", "markdown"], default="markdown")
    args = parser.parse_args(argv)

    sbom = json.loads(args.sbom_file.read_text(encoding="utf-8"))
    findings = audit_sbom(sbom)

    if args.format == "json":
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print(format_markdown(findings))

    has_blocker = any(f.severity in {"critical", "high"} for f in findings)
    return 1 if has_blocker else 0


if __name__ == "__main__":
    sys.exit(main())
