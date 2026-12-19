"""CI check: validates a CycloneDX 1.6 JSON document (mrSecScan VEX or SBOM) against the official schema, strictly.

Usage: python validate_cyclonedx.py <file.cdx.json>
Needs: pip install "cyclonedx-python-lib[json-validation]==11.14.0" (Apache-2.0).
"""

import sys
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


def main() -> int:
    path = Path(sys.argv[1])
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(path.read_text(encoding="utf-8"))
    if error is not None:
        print(f"{path}: INVALID\n{error}", file=sys.stderr)
        return 1
    print(f"{path}: valid CycloneDX 1.6")
    return 0


if __name__ == "__main__":
    sys.exit(main())
