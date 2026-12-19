"""Prepare bounded evidence and resolve Debian pins independently of Codex."""
import argparse
import datetime as dt
import json
import lzma
import os
from pathlib import Path
import re
import subprocess
import urllib.request

ROOT = Path(".maintenance")
SLOTS = [(image, arch) for image in ("delivery", "development") for arch in ("amd64", "arm64")]
CHROMIUM = r"[0-9]+(?:\.[0-9]+){3}-[0-9]+~deb12u[0-9]+"
SNAPSHOT = r"[0-9]{8}T[0-9]{6}Z"


def inspect_reports(directory):
    fixes, missing = {}, []
    for image, arch in SLOTS:
        name = f"trivy-{image}-{arch}.json"
        path = directory / name
        if not path.is_file():
            missing.append(name)
            continue
        results = json.loads(path.read_bytes())["Results"]
        if not any(r["Type"] == "debian" and r.get("Packages") for r in results):
            raise ValueError(f"Incomplete OS inventory in {name}")
        for result in results:
            for row in result.get("Vulnerabilities", []):
                if row["Severity"] not in ("HIGH", "CRITICAL"):
                    continue
                if not row.get("FixedVersion") and row.get("Status") != "fixed":
                    continue
                key = (result["Type"], row["PkgName"], row["InstalledVersion"], row.get("FixedVersion", ""))
                fixes[key] = fixes.get(key, 0) + 1
    return [dict(ecosystem=t, package=p, installed=i, fixed=f, rows=n)
            for (t, p, i, f), n in sorted(fixes.items())], missing


def context(directory, today):
    fixes, missing = inspect_reports(directory / "reports")
    baseline = json.loads(Path(".trivy-unfixed-baseline.json").read_bytes())
    exceptions = re.findall(r"^\s+expired_at: (\d{4}-\d\d-\d\d)$",
                            Path(".trivyignore.yaml").read_text(), re.M)
    if not exceptions:
        raise ValueError("No exception dates found")
    due = min(map(dt.date.fromisoformat, exceptions)) <= today + dt.timedelta(days=14)
    decision = os.environ.get("DECISION", "")
    jobs = json.loads(os.environ["RESULTS"])
    reasons = [name for name, status in jobs.items() if status in ("failure", "cancelled")]
    if decision == "review":
        reasons.append("inventory changes")
    if missing or fixes:
        reasons.append("incomplete evidence or fixable findings")
    if due:
        reasons.append("exception review due")
    if decision != "renew" and dt.date.fromisoformat(baseline["review_before"]) <= today + dt.timedelta(days=14):
        reasons.append("baseline review due")
    return dict(reasons=reasons, jobs=jobs, decision=decision, fixes=fixes, missing=missing,
                exceptions=exceptions, review_before=baseline["review_before"])


def chromium_version(snapshot, arch):
    url = (f"https://snapshot.debian.org/archive/debian-security/{snapshot}/"
           f"dists/bookworm-security/main/binary-{arch}/Packages.xz")
    with urllib.request.urlopen(url, timeout=60) as response:
        index = lzma.decompress(response.read()).decode()
    versions = re.findall(r"^Package: chromium\nVersion: (" + CHROMIUM + r")$", index, re.M)
    if len(versions) != 1:
        raise ValueError(f"No unique Bookworm Chromium version for {arch}")
    return versions[0]


def bump(snapshot, version):
    if not re.fullmatch(SNAPSHOT, snapshot) or not re.fullmatch(CHROMIUM, version):
        raise ValueError("Invalid pin")
    docker = Path("Dockerfile").read_text()
    previous = re.findall(r"^ARG DEBIAN_SNAPSHOT=(" + SNAPSHOT + r")$", docker, re.M)
    if len(previous) != 2 or previous[0] != previous[1] or snapshot <= previous[0]:
        raise ValueError("Expected a newer snapshot and consistent current pins")
    old, = re.findall(r"^ARG CHROMIUM_VERSION=(" + CHROMIUM + r")$", docker, re.M)
    subprocess.run(["dpkg", "--compare-versions", version, "ge", old], check=True)
    for path, count in (("Dockerfile", 2), (".devcontainer/Dockerfile", 1),
                        ("test/release_contract_test.rb", 1)):
        file = Path(path)
        text = file.read_text()
        needle = "ARG DEBIAN_SNAPSHOT=" + previous[0]
        if text.count(needle) != count:
            raise ValueError(f"Unexpected snapshot references in {path}")
        text = text.replace(needle, "ARG DEBIAN_SNAPSHOT=" + snapshot)
        if path != ".devcontainer/Dockerfile":
            escape = lambda v: v.replace(".", r"\.") if path.endswith(".rb") else v
            pin = "ARG CHROMIUM_VERSION=" + escape(old)
            if text.count(pin) != 1:
                raise ValueError(f"Unexpected Chromium pin in {path}")
            text = text.replace(pin, "ARG CHROMIUM_VERSION=" + escape(version))
        file.write_text(text)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["inspect", "refresh"])
    command = parser.parse_args().command
    today = dt.datetime.now(dt.timezone.utc).date()
    if command == "refresh":
        fixes, missing = inspect_reports(ROOT / "reports")
        if missing or not any(f["ecosystem"] == "debian" for f in fixes):
            raise ValueError("A complete scan and fixable Debian finding are required")
        snapshot = today.strftime("%Y%m%dT000000Z")
        versions = {chromium_version(snapshot, arch) for arch in ("amd64", "arm64")}
        if len(versions) != 1:
            raise ValueError("Chromium versions differ across architectures")
        bump(snapshot, versions.pop())
        return
    ROOT.mkdir(exist_ok=True)
    data = context(ROOT, today)
    (ROOT / "context.json").write_text(json.dumps(data, indent=2))
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print("needed=" + str(bool(data["reasons"])).lower(), file=output)
        print("debian=" + str(not data["missing"] and any(
            f["ecosystem"] == "debian" for f in data["fixes"])).lower(), file=output)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        print("### Trivy maintenance", file=summary)
        print(", ".join(data["reasons"]) or "No intervention needed.", file=summary)
        print(f"\nEarliest scanner exception expiry: {min(data['exceptions'])}", file=summary)


if __name__ == "__main__":
    main()
