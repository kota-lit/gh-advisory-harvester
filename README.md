# gh-advisory-harvester

A single-file Python script that:

1. Downloads every advisory from the [GitHub Advisory Database](https://github.com/advisories) (the GitHub-reviewed set).
2. Zips them into four files by severity: `low`, `moderate`, `high`, `critical`.
3. Emits an `advisories.csv` summary row for every advisory, with a `kev` column flagging entries in the [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

Standard library only. Tested on Python 3.9 and 3.10.

## Run

```bash
python3 harvester.py
```

That's it. No `pip install`, no virtualenv, no extra dependencies. The script will:

1. Pull the CISA KEV catalog (~1,500 entries, a few hundred KB).
2. Download the advisory-db tarball (~80 MB) into a temp directory.
3. Walk `advisories/github-reviewed/` and write to `./output/`.

Typical run takes 1–3 minutes depending on bandwidth.

### Options

| Flag | Default | What it does |
| --- | --- | --- |
| `--output-dir PATH` | `./output` | Where the 4 zips and CSV land. |
| `--workdir PATH` | fresh tempdir | Where to download/extract the tarball. If you supply this it is **not** cleaned up afterwards (useful for caching). |
| `--source-dir PATH` | _(unset)_ | Skip the download and parse an existing tree. Point at `advisories/github-reviewed`. |
| `--no-kev` | off | Skip the CISA KEV download. CSV `kev` column will be empty for every row. |

## Test

```bash
python3 -m unittest test_harvester.py -v
```

No network calls; uses the small fixtures under `fixtures/`.

## Pipeline

```mermaid
flowchart LR
    A[github/advisory-database<br/>tarball] -->|HTTPS download| B[Extract to workdir]
    B --> C[Walk advisories/github-reviewed/<br/>**/GHSA-*.json]
    D[CISA KEV<br/>known_exploited_vulnerabilities.json] -->|HTTPS download| E[set of CVE IDs]
    C --> F[Parse OSV JSON<br/>into Advisory record]
    F -->|severity = low| Z1[advisories-low.zip]
    F -->|severity = moderate| Z2[advisories-moderate.zip]
    F -->|severity = high| Z3[advisories-high.zip]
    F -->|severity = critical| Z4[advisories-critical.zip]
    F --> G[CSV writer]
    E --> G
    G --> H[advisories.csv<br/>with kev column]
```

## Output layout

```
output/
├── advisories-low.zip          # raw OSV JSON for every LOW advisory
├── advisories-moderate.zip     # raw OSV JSON for every MODERATE advisory
├── advisories-high.zip         # raw OSV JSON for every HIGH advisory
├── advisories-critical.zip     # raw OSV JSON for every CRITICAL advisory
└── advisories.csv              # one row per advisory, with kev column
```

Each zip preserves the upstream directory layout, so paths inside look like `2024/01/GHSA-xxxx-xxxx-xxxx/GHSA-xxxx-xxxx-xxxx.json`. To inspect one:

```bash
unzip -l output/advisories-critical.zip | head
unzip -p output/advisories-critical.zip 2024/01/GHSA-xxxx-xxxx-xxxx/GHSA-xxxx-xxxx-xxxx.json | jq .
```

## CSV schema

One row per advisory. The columns are `ghsa_id`, `cve_ids` (semicolon-joined CVE aliases), `severity` (one of `low`/`moderate`/`high`/`critical`/`unknown`), `cvss_score`, `cvss_vector`, `summary`, `published`, `modified`, `withdrawn`, `cwe_ids`, `ecosystems`, `packages` (in `<ecosystem>:<name>` form), `references`, and `kev` — which is `1` if any of the advisory's CVE aliases appear in the CISA KEV catalog and empty otherwise.

The long-form advisory text (the markdown `details` field) isn't in the CSV — it's preserved verbatim in the per-severity zips, so the CSV stays manageable in Excel/pandas and the full record is one `zipfile.open()` away.

## Notes

Stdlib only, no install step. Pulls the database as a tarball (no `git` dep) and streams through it so memory stays flat across ~30k advisories. Only the GitHub-reviewed set is processed; point `--source-dir` at a different subtree if you want the unreviewed NVD imports.

If you're on the python.org macOS Python and hit an SSL cert error, `pip install certifi` once — the script picks it up automatically.

## Files

```
gh-advisory-harvester/
├── README.md
├── LICENSE              # MIT
├── harvester.py         # the script
├── test_harvester.py    # unit tests
└── fixtures/            # OSV + KEV samples for the tests
    ├── GHSA-crit.json
    ├── GHSA-high.json
    ├── GHSA-mod.json
    ├── GHSA-low.json
    └── kev.json
```

## License

MIT — see [LICENSE](LICENSE).
