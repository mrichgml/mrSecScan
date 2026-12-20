#!/usr/bin/env python3
"""Runs the TeamCity meta-runner script outside TeamCity, for CI.

Extracts the script from deploy/teamcity/mrSecScan_Scan.xml, substitutes TeamCity parameters the way
TeamCity would, and runs it in the scanner image with TEAMCITY_VERSION set. Checks that service messages
are printed and that the severity gate fails the build.

Usage: run-teamcity-meta-runner.py <scanner-image> <directory-to-scan>
"""
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

image, source = sys.argv[1], Path(sys.argv[2])
root = Path(__file__).resolve().parents[2]
tree = ET.parse(root / "deploy/teamcity/mrSecScan_Scan.xml")
script = tree.find(".//param[@name='script.content']").text
values = {p.get("name"): p.get("value") for p in tree.findall("./settings/parameters/param")}
values.update({"mrsecscan.failOn": "high", "teamcity.build.branch": "main", "build.vcs.number": "ci",
               "system.teamcity.projectName": "ci"})

def resolve(text):
    """Substitute %name% the way TeamCity does, including a parameter whose value is another parameter."""
    def replace(match):
        name = match.group(1)
        if name not in values:
            raise SystemExit(f"meta-runner references unknown parameter %{name}%")
        return values[name]

    for _ in range(8):
        updated = re.sub(r"%([A-Za-z0-9_.]+)%", replace, text)
        if updated == text:
            return updated
        text = updated
    raise SystemExit("meta-runner parameter substitution did not settle")

script = resolve(script)
if "%teamcity.build.branch%" in script or "%mrsecscan.branch%" in script:
    raise SystemExit("branch parameter was not substituted")
if '--branch "main"' not in script:
    raise SystemExit("default branch parameter did not resolve to the TeamCity branch")
if '--commit "ci"' not in script:
    raise SystemExit("commit was not taken from build.vcs.number")

with tempfile.TemporaryDirectory() as work:
    target = Path(work) / "src"
    shutil.copytree(source, target)
    (target / "step.sh").write_text(script)
    subprocess.run(["chmod", "-R", "a+rwX", str(target)], check=True)
    run = subprocess.run(["docker", "run", "--rm", "-e", "TEAMCITY_VERSION=ci", "-v", f"{target}:/src", "-w", "/src",
                          "--entrypoint", "sh", image, "/src/step.sh"], capture_output=True, text=True)
    print(run.stdout)
    print(run.stderr, file=sys.stderr)
    checks = {
        "exit code 1 (gate failed)": run.returncode == 1,
        "inspections reported": "##teamcity[inspection " in run.stdout,
        "statistics reported": "key='mrsecscan.findings.total'" in run.stdout,
        "build problem reported": "identity='mrsecscan_fail_on_high'" in run.stdout,
        "artifacts published": "##teamcity[publishArtifacts '/src/mrsecscan.sarif']" in run.stdout,
    }
    for name, ok in checks.items():
        print(("ok   " if ok else "FAIL ") + name)
    sys.exit(0 if all(checks.values()) else 1)
