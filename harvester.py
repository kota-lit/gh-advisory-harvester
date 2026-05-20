#!/usr/bin/env python3
"""Download every GitHub Security Advisory, zip by severity, and emit a CSV
annotated with CISA KEV membership. See README for details.
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import ssl
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

ADVISORY_DB_TARBALL = (
    "https://github.com/github/advisory-database/archive/refs/heads/main.tar.gz"
)
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
VALID_SEVERITIES = ("low", "moderate", "high", "critical")

CSV_COLUMNS = (
    "ghsa_id",
    "cve_ids",
    "severity",
    "cvss_score",
    "cvss_vector",
    "summary",
    "published",
    "modified",
    "withdrawn",
    "cwe_ids",
    "ecosystems",
    "packages",
    "references",
    "kev",
)


def _ssl_ctx() -> ssl.SSLContext:
    """Use certifi's CA bundle if installed; works around python.org macOS SSL."""
    try:
        import certifi  # type: ignore[import-not-found]

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def _urlopen(url: str):
    return urllib.request.urlopen(url, context=_ssl_ctx())


@dataclass(frozen=True)
class Advisory:
    """A normalized GitHub Security Advisory, flattened from the OSV schema."""

    ghsa_id: str
    severity: str  # one of VALID_SEVERITIES, or "unknown"
    cve_ids: tuple
    summary: str
    published: str
    modified: str
    withdrawn: str
    cwe_ids: tuple
    cvss_score: str
    cvss_vector: str
    ecosystems: tuple
    packages: tuple
    references: tuple
    source_path: str  # used as the zip arcname


def parse_advisory(path: Path, root: Path) -> Optional[Advisory]:
    """Parse one OSV JSON file. Returns None for non-GHSA or malformed files."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None

    ghsa_id = data.get("id") or ""
    if not ghsa_id.startswith("GHSA-"):
        return None

    db_specific = data.get("database_specific") or {}

    severity = (db_specific.get("severity") or "").lower()
    if severity not in VALID_SEVERITIES:
        severity = "unknown"

    cve_ids = tuple(
        alias
        for alias in (data.get("aliases") or ())
        if isinstance(alias, str) and alias.startswith("CVE-")
    )

    cvss_score, cvss_vector = "", ""
    gh_cvss = db_specific.get("cvss")
    if isinstance(gh_cvss, dict):
        if gh_cvss.get("score") is not None:
            cvss_score = str(gh_cvss["score"])
        cvss_vector = gh_cvss.get("vectorString") or ""
    if not cvss_vector:
        for entry in data.get("severity") or ():
            if isinstance(entry, dict) and (entry.get("type") or "").startswith("CVSS"):
                cvss_vector = entry.get("score") or ""
                break

    ecosystems: list = []
    packages: list = []
    for affected in data.get("affected") or ():
        pkg = affected.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if eco and eco not in ecosystems:
            ecosystems.append(eco)
        if eco and name:
            qualified = f"{eco}:{name}"
            if qualified not in packages:
                packages.append(qualified)

    return Advisory(
        ghsa_id=ghsa_id,
        severity=severity,
        cve_ids=cve_ids,
        summary=(data.get("summary") or "").strip(),
        published=data.get("published") or "",
        modified=data.get("modified") or "",
        withdrawn=data.get("withdrawn") or "",
        cwe_ids=tuple(db_specific.get("cwe_ids") or ()),
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        ecosystems=tuple(ecosystems),
        packages=tuple(packages),
        references=tuple(
            ref.get("url", "")
            for ref in (data.get("references") or ())
            if isinstance(ref, dict) and ref.get("url")
        ),
        source_path=str(path.relative_to(root)),
    )


def iter_advisories(root: Path) -> Iterable[Advisory]:
    """Yield every parseable GHSA advisory under *root*."""
    for json_path in sorted(root.rglob("GHSA-*.json")):
        adv = parse_advisory(json_path, root=root)
        if adv is not None:
            yield adv


def fetch_kev_cves(url: str = CISA_KEV_URL) -> set:
    """Download the CISA KEV catalog and return the set of CVE IDs."""
    with _urlopen(url) as resp:
        return _extract_kev_cves(json.load(resp))


def load_kev_cves(path: Path) -> set:
    """Load CISA KEV data from a local JSON file (used by tests)."""
    with Path(path).open(encoding="utf-8") as f:
        return _extract_kev_cves(json.load(f))


def _extract_kev_cves(data: dict) -> set:
    return {
        entry["cveID"]
        for entry in data.get("vulnerabilities", [])
        if isinstance(entry, dict) and entry.get("cveID")
    }


def download_advisory_db(workdir: Path, url: str = ADVISORY_DB_TARBALL) -> Path:
    """Download + extract the advisory-db tarball; return the github-reviewed dir."""
    workdir.mkdir(parents=True, exist_ok=True)
    tarball = workdir / "advisory-database.tar.gz"

    with _urlopen(url) as resp, tarball.open("wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)

    with tarfile.open(tarball, "r:gz") as tf:
        if sys.version_info >= (3, 12):
            tf.extractall(workdir, filter="data")
        else:
            tf.extractall(workdir)

    extracted = next(
        p for p in workdir.iterdir()
        if p.is_dir() and p.name.startswith("advisory-database-")
    )
    return extracted / "advisories" / "github-reviewed"


def write_outputs(
    advisories: Iterable[Advisory],
    source_root: Path,
    output_dir: Path,
    kev_cves: set,
) -> dict:
    """Stream advisories into 4 severity zips + a summary CSV. Returns counts per severity."""
    output_dir.mkdir(parents=True, exist_ok=True)
    counts = {sev: 0 for sev in VALID_SEVERITIES}
    counts["unknown"] = 0

    zips = {
        sev: zipfile.ZipFile(
            output_dir / f"advisories-{sev}.zip", "w", zipfile.ZIP_DEFLATED
        )
        for sev in VALID_SEVERITIES
    }
    csv_file = (output_dir / "advisories.csv").open("w", encoding="utf-8", newline="")
    writer = csv.DictWriter(csv_file, fieldnames=CSV_COLUMNS)
    writer.writeheader()

    try:
        for adv in advisories:
            counts[adv.severity] = counts.get(adv.severity, 0) + 1
            if adv.severity in zips:
                zips[adv.severity].write(
                    source_root / adv.source_path, arcname=adv.source_path
                )
            writer.writerow({
                "ghsa_id": adv.ghsa_id,
                "cve_ids": ";".join(adv.cve_ids),
                "severity": adv.severity,
                "cvss_score": adv.cvss_score,
                "cvss_vector": adv.cvss_vector,
                "summary": adv.summary,
                "published": adv.published,
                "modified": adv.modified,
                "withdrawn": adv.withdrawn,
                "cwe_ids": ";".join(adv.cwe_ids),
                "ecosystems": ";".join(adv.ecosystems),
                "packages": ";".join(adv.packages),
                "references": ";".join(adv.references),
                "kev": "1" if any(cve in kev_cves for cve in adv.cve_ids) else "",
            })
    finally:
        for zf in zips.values():
            zf.close()
        csv_file.close()

    return counts


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(
        description=(
            "Download GitHub Security Advisories, zip them by severity "
            "(low/moderate/high/critical), and emit a CSV summary annotated "
            "with CISA KEV membership."
        ),
    )
    p.add_argument(
        "--output-dir", type=Path, default=Path("output"),
        help="Where to write the 4 severity zips and advisories.csv (default: ./output)",
    )
    p.add_argument(
        "--workdir", type=Path, default=None,
        help="Working directory for the downloaded tarball. Default: temp dir, removed after.",
    )
    p.add_argument(
        "--source-dir", type=Path, default=None,
        help="Skip the download and parse an existing 'advisories/github-reviewed' tree.",
    )
    p.add_argument(
        "--no-kev", action="store_true",
        help="Skip the CISA KEV download; CSV 'kev' column will be empty.",
    )
    args = p.parse_args(argv)

    started = time.monotonic()

    kev_cves: set = set()
    if not args.no_kev:
        print("Fetching CISA KEV catalog...", file=sys.stderr)
        kev_cves = fetch_kev_cves()
        print(f"  loaded {len(kev_cves)} KEV CVEs", file=sys.stderr)

    workdir: Optional[Path] = None
    cleanup_workdir = False
    if args.source_dir:
        source_root = args.source_dir
        if not source_root.is_dir():
            print(f"error: --source-dir does not exist: {source_root}", file=sys.stderr)
            return 2
    else:
        workdir = args.workdir or Path(tempfile.mkdtemp(prefix="ghsa-"))
        cleanup_workdir = args.workdir is None
        print(f"Downloading advisory database into {workdir}...", file=sys.stderr)
        source_root = download_advisory_db(workdir)
        print(f"  extracted to {source_root}", file=sys.stderr)

    try:
        print(f"Parsing advisories under {source_root}...", file=sys.stderr)
        counts = write_outputs(
            iter_advisories(source_root),
            source_root=source_root,
            output_dir=args.output_dir,
            kev_cves=kev_cves,
        )
    finally:
        if cleanup_workdir and workdir is not None:
            shutil.rmtree(workdir, ignore_errors=True)

    elapsed = time.monotonic() - started
    total = sum(counts.values())
    print(f"\nWrote {total} advisories to {args.output_dir} in {elapsed:.1f}s:", file=sys.stderr)
    for sev in (*VALID_SEVERITIES, "unknown"):
        print(f"  {sev:10s} {counts.get(sev, 0):>6d}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
