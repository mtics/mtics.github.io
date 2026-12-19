# Container vulnerability review

Both release images are scanned with the digest-pinned Trivy v0.70.0 container
for `UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL` OS and library vulnerabilities. The JSON
reports retain every package (`--list-all-pkgs`) and are uploaded even when the
policy gate fails.

The final images do not contain JAR files: their build steps remove the
non-runtime JRuby and gettext integration JARs and fail if any other JAR is
introduced. Trivy therefore needs only its vulnerability DB, not the unrelated
Java artifact-identification DB. Each CI job downloads that DB exactly once,
mounts the resulting cache read-only for both scans, and disables DB updates,
remote dependency lookup, telemetry, version checks, and non-Docker image
fallbacks. If a future dependency adds a JAR, the image build fails and the
scanner scope must be reviewed before release.

Trivy analyzes image layers, including layers that originally contained a JAR
later deleted from the final filesystem. The scan therefore excludes only the
two reviewed JRuby JAR paths in the delivery image, and the two gettext plus
two removed RVM/JRuby paths in the development image with exact `--skip-files` flags.
These paths are recorded in the review manifest and asserted by the release
contract test. Any other JAR still requires a Java DB and makes this
vulnerability-only scan fail closed.

## Debian package sources

Every APT stage resolves packages from the pinned `DEBIAN_SNAPSHOT` through
`mirror+file:` lists:

- index files (`InRelease`, `Packages`) are fetched only from
  `snapshot.debian.org/archive/{debian,debian-security}/${DEBIAN_SNAPSHOT}`; the
  live-mirror entries carry `type:deb`, so APT never reads an index from them,
  and the build fails if `debian.sources` still names `deb.debian.org`;
- a `.deb` is downloaded from the snapshot first and falls back to
  `deb.debian.org` only when the snapshot cannot serve it. APT verifies every
  file against the SHA256 in the snapshot index, so a fallback download is
  byte-identical to the snapshot copy and the pinned package set is unchanged;
- `Acquire::Retries "8"` and `apt-get update --error-on=any` make a failed
  index download stop the build instead of continuing with a partial index.

On 2026-11-05 the snapshot returned persistent HTTP 504 for
`libsm6_1.2.3-1_arm64.deb` while serving neighbouring files, which blocked every
arm64 build until the verified fallback was added. A package version that has
already left `deb.debian.org` still depends on the snapshot alone.

## Evidence and trust boundary

The DB tag is first resolved from the official GHCR namespace to a raw OCI
manifest. `bin/validate_trivy_oci_manifest.py` rejects malformed manifests,
unexpected artifact/config/layer media types, extra layers, invalid digests,
and non-positive sizes. Trivy then receives only the resulting manifest-digest
repository reference, so a tag move cannot change the downloaded bytes and
there is no mirror or repository fallback.

After both scans, `bin/create_trivy_db_provenance.py` binds:

- the raw OCI manifest and its layer descriptor;
- the extracted DB file and runtime metadata file;
- Trivy's version and DB timestamps;
- both raw reports, image IDs, architectures, timestamps, severity counts, and
  artifact names.

`bin/enforce_trivy_report.py` re-hashes and re-parses those mounted files rather
than accepting recorded digests at face value. The reports are read once, and
the same bytes are used for parsing and hashing. The raw manifests and
provenance are retained with the reports for 30 days.

This is a content-addressed workflow chain, not an independent vendor
signature. Its publisher trust root is TLS plus the reviewed
`ghcr.io/aquasecurity` namespaces; the scanner itself is separately pinned by
container digest. Manifest and layer digests make the selected artifacts
immutable, but do not by themselves prove that a publisher credential was
never compromised.

## Release policy

### Where the gate blocks

CI downloads the current vulnerability DB on every run, while the baseline
freezes the DB from the last review. Debian publishes new CVE records almost
daily, so an exact-match gate starts failing within a day of each review: after
the 2026-09-22 review, every deploy from 2026-09-23 onwards was rejected for a
new unfixed HIGH finding, long before `review_before`.

The scanned images are build tools. The published artifact is the static site
on GitHub Pages, and visitors never execute these packages. The gate therefore
runs in two modes:

| Trigger | Mode | Effect of a gate failure or expired review |
| --- | --- | --- |
| `pull_request` (`validate` job) | strict | blocks the job |
| `workflow_dispatch` (`build` job) | strict | blocks the deploy |
| `push`, citation `workflow_run` (`build` job) | report | records a warning and the step summary; the deploy continues |

Report mode keeps every scan, report upload, and provenance binding. Only the
two `Enforce reviewed … vulnerability baseline` steps use
`continue-on-error`, and `ruby test/release_contract_test.rb` skips just the
`review_before` expiry assertion when `TRIVY_GATE_MODE=report`. A
`Trivy baseline drift` warning in a deploy run is the signal to start a new
review; a manual `workflow_dispatch` run checks a fresh review under the strict
gate.

### Gate rules

The gate applies these rules:

- any HIGH/CRITICAL finding with `Status=fixed` or a non-empty `FixedVersion`
  blocks release;
- unfixed HIGH/CRITICAL findings must exactly equal the short-lived reviewed
  set for that image;
- every severity has an architecture-specific finding count and canonical
  inventory SHA-256; LOW/MEDIUM/UNKNOWN do not decide fixability, but any drift
  still blocks release and requires review;
- every expected Debian, Node, Python, and Ruby result has an
  architecture-specific package count and inventory SHA-256;
- a new, missing, duplicated, contradictory, or truncated logical finding or
  package inventory blocks release;
- malformed, missing, swapped, or tampered report, DB, metadata, provenance,
  or manifest evidence blocks release;
- status values must be one of Trivy v0.70.0's eight canonical lowercase
  values; `not_affected` is rejected if it appears among active findings;
- a DB older than the reviewed minimum, downloaded after a report, or expired
  when a report was created cannot satisfy the gate.

Baseline schema v4 stores the minimum timestamp for the vulnerability DB, the shared unfixed
HIGH/CRITICAL sets, four architecture-specific package inventories, and four
all-severity finding inventories. A severity downgrade or disappearance is
therefore a review event, not a silent reduction in risk.

The normalized HIGH/CRITICAL identity uses `Class`, `Type`, `PkgID`, `PkgName`,
`VulnerabilityID`, `InstalledVersion`, `Severity`, and `Status`. Package
coverage additionally commits package ID, name, version, file path, and PURL.
Raw target names, layer-local UIDs, and layer digests are excluded from those
logical inventories because they are rebuild-local rather than vulnerability
identity.

## Reviewing a baseline update

`.trivy-unfixed-baseline.json` is not an ignore file. Its companion
`.trivy-baseline-review.json` binds the final baseline SHA-256, the vulnerability DB, and
all four amd64/arm64 reports. `bin/create_trivy_baseline.py` generates both
files together and refuses output when a report is fixable, malformed, outside
the frozen vulnerability DB validity window, assigned to the wrong slot, or has a different
HIGH/CRITICAL set across architectures.

The review manifest's scanner image, scan profile, and OCI `resolved_from`
fields record the required reviewed configuration. They are enforced by the CI
workflow and supported by the retained evidence, but the report JSON format
does not independently attest the historical command-line arguments.

The **Trivy baseline review** workflow
(`.github/workflows/trivy_baseline_review.yml`) collects the evidence on
GitHub-hosted runners: it freezes one vulnerability DB, builds both images
natively on `ubuntu-24.04` and `ubuntu-24.04-arm`, scans the four slots with
`bin/trivy_review_scan.sh` (the deploy scan profile), runs the generator, and
uploads `trivy-baseline-candidate` with a step summary of added and removed
HIGH/CRITICAL rows.

### Weekly renewal

Every Tuesday at 03:23 UTC, the workflow rebuilds and scans both images on
both architectures. A manual dispatch still collects evidence only by default.
Set `renew=true` with `review_days=30` to run the weekly checks on demand.
Only the default branch can publish.

- `unchanged` means the same inventory has already been reviewed for this
  date or later. The tests still run and there is no new commit.
- `renew` requires the same scanner profile, package inventories, high-risk
  rows and finding hashes for every severity. The DB timestamp cannot move
  backwards. The script checks each report digest and the curl findings and
  SSH dependencies against the reviewed build. Strict release and Trivy tests
  must pass. Only the two generated JSON files and the matching curl record
  can be committed. The commit links to the four-report run. A concurrent
  branch update rejects the push and requires a fresh run.
- `review` means the inventory changed. The run retains its candidate and
  emits a warning. Check the reports before accepting any changes. A fixable
  HIGH/CRITICAL finding or invalid evidence fails generation before renewal.

The 30-day limit is unchanged. Scanner exceptions expire independently and
are never renewed by this workflow. An exception within 14 days of expiry
produces a warning. The GitHub schedule does not require a local machine.

A Wednesday check at 04:41 UTC covers a missed or cancelled Tuesday run.
A successful renewal dispatches the strict Deploy site workflow. Its result
is recorded separately in Actions.

### Codex maintenance

Set the repository Actions secret `OPENAI_API_KEY` to a dedicated OpenAI
project key. Calls use that project's API budget. A missing key produces
a warning and leaves the normal review and renewal running. To test, dispatch
Trivy baseline review on main with `codex_check=true` and `review_days=30`.
Check that **Review evidence with Codex** ran and that the summary contains
its assessment. This check blocks both publication and repair.

On the default branch, weekly checks and manual renewals consult Codex for
failed jobs, inventory changes, fixable HIGH/CRITICAL findings, missing
reports, a failed latest deployment or approaching deadlines (14 days).
The pinned Action runs read-only without sudo. It receives the checkout
and scan evidence. The summary appears in the public Actions run. Do not
place secrets in reports or prompts.

A separate job can act on a Bookworm refresh recommendation only after
rechecking all four reports for a fixable Debian finding. It resolves the
snapshot and matching Chromium version independently for both architectures,
tests the pins and pushes only Dockerfile updates and matching expectations to
a new `maintenance/trivy-*` branch. The branch receives its own four-image
scan. Check the results and vendor guidance before merging. Other dependency
changes and exceptions require review. Codex cannot accept risk, merge
repairs, or modify the baseline.

### Reviewing changes

Before `review_before`:

1. Build both images for amd64 and arm64.
2. Resolve, validate, and freeze one fresh vulnerability DB.
3. Scan all four image/architecture combinations with the documented profile.
4. Review every addition, removal, package change, and severity/status change
   against an official vendor source.
5. Run the generator with the DB, its metadata/manifest, and all four
   reports; never hand-edit generated commitments.
6. Keep the review window at 30 days or less, then run:

```sh
python3 test/trivy_report_contract_test.py
ruby test/release_contract_test.rb
```

CI currently rebuilds and scans amd64. The committed arm64 evidence comes from
the four-report review manifest; it is not presented as a per-run arm64 CI
scan.

### 2026-07-14 four-architecture review

Review dates are UTC calendar dates, matching the DB timestamps and GitHub
runners even when the reviewer is in a different time zone. The review rebuilt
both images for amd64 and arm64 from Debian snapshot
`20260714T000000Z`, froze one Trivy vulnerability/Java DB pair, and compared
every all-severity row with the previous retained reports. The delivery
all-severity findings and both images' HIGH/CRITICAL findings are identical
across architectures. Development LOW inventories retain expected
architecture-specific binutils rows. None of the remaining HIGH/CRITICAL
findings has `Status=fixed` or a `FixedVersion`.

| Image | Previous counts (C/H/M/L/U) | Current counts (C/H/M/L/U) | Fixable C/H |
| --- | --- | --- | --- |
| delivery | 17 / 89 / 260 / 353 / 79 | 17 / 84 / 199 / 324 / 31 | 0 |
| development | 27 / 324 / 1111 / 1109 / 33 | 26 / 319 / 1039 / 1083 / 43 | 0 |

The snapshot upgrade installs ImageMagick
`8:6.9.11.60+dfsg-1.6+deb12u12`. Debian
[DLA-4680-1](https://lists.debian.org/debian-lts-announce/2026/07/msg00023.html)
fixes 19 CVEs in that version. This removes the five previously reviewed
HIGH/CRITICAL ImageMagick CVEs (CVE-2026-56361, CVE-2026-56367,
CVE-2026-56368, CVE-2026-56370, and CVE-2026-56378) across all five installed
ImageMagick binary packages.

The same current DB classifies CVE-2026-56372 as CRITICAL and CVE-2026-61857,
CVE-2026-61861, and CVE-2026-61870 as HIGH for those packages. The Bookworm
tracker entries still have no fixed version, so these 20 rows remain explicit
unfixed baseline entries. ImageMagick is used only during the build against
repository-controlled inputs; that limits exposure but is not treated as a
substitute for a vendor fix.

The current DB also changes the following HIGH/CRITICAL rows from `affected`
to Debian's `fix_deferred` classification, without adding a `FixedVersion`:

- gzip CVE-2026-41992 in both images;
- wget CVE-2026-58471 and CVE-2026-58472 in the development image;
- openssh-client CVE-2026-59999, CVE-2026-60000, and CVE-2026-60002 in the
  development image;
- python3-jwt CVE-2026-48526 in the development image.

CVE-2026-56123 disappears from socat because Debian Bookworm is not affected.
The fresh DB also removes rows now resolved as fixed or not affected for XZ,
FreeType, Python, and PyJWT. The 27 Chromium CVEs previously reported as
`UNKNOWN` disappear because Debian's
installed `150.0.7871.114-1~deb12u1` package contains the fixes recorded in
[DLA-4677-1](https://lists.debian.org/debian-lts-announce/2026/07/msg00019.html).
These removals were reviewed as vendor-data corrections, not silently accepted
as risk reductions.

At lower severities, the refresh adds current Perl and gawk `UNKNOWN` records
and reintroduces curl CVE-2026-9547 as `LOW`. All additions, removals, severity
changes, and status changes are committed by the architecture-specific counts
and inventory hashes, so later drift still fails closed.

### 2026-09-22 UTC four-architecture review

The review rebuilt both images for amd64 and arm64 from Debian snapshot
`20260922T200000Z` and froze the vulnerability DB updated at
`2026-09-22T19:06:27.093918464Z`. The images contain no JARs; six exact
non-runtime JAR paths in their earlier layers are excluded from Java artifact
analysis. The official Java DB had expired before this review, so the current
scan no longer depends on it. New or unreviewed JAR paths fail the scan.

| Image | Previous counts (C/H/M/L/U) | Current counts (C/H/M/L/U) | Fixable C/H |
| --- | --- | --- | --- |
| delivery | 17 / 76 / 265 / 336 / 671 | 17 / 128 / 280 / 349 / 66 | 0 |
| development | 29 / 446 / 1698 / 1238 / 90 | 29 / 475 / 2107 / 1313 / 74 | 0 |

Each image has the same HIGH/CRITICAL set and all-severity counts on both
architectures. The new DB adds current [libxml2](https://security-tracker.debian.org/tracker/source-package/libxml2)
and [util-linux](https://security-tracker.debian.org/tracker/source-package/util-linux)
findings; the development image also has substantial
[Linux header](https://security-tracker.debian.org/tracker/source-package/linux)
inventory churn after `linux-libc-dev` moved from `6.1.180-1` to `6.1.187-1`.
The Debian snapshot updates `libaom3` to `3.6.0-1+deb12u3` and
[ImageMagick](https://security-tracker.debian.org/tracker/source-package/imagemagick)
to `8:6.9.11.60+dfsg-1.6+deb12u13`. The Python lock now includes fixed
`soupsieve` and `tornado` releases, and the images install Ruby `resolv 0.7.2`.
The generated baseline retains the exact unfixed findings and hashes the full
package and all-severity inventories; additions, removals, and status changes
therefore remain visible and block later unreviewed drift.

### 2026-11-05 UTC four-architecture review

Evidence came from the **Trivy baseline review** workflow (run 41977057944):
both images were built natively on amd64 and arm64 from Debian snapshot
`20261104T200000Z` and scanned against one vulnerability DB updated at
`2026-11-05T01:19:45.907162652Z`, with `.trivyignore.yaml` (SHA256
`0ad92109…645d2`) suppressing only the accepted activesupport advisory. The
generator found no fixable HIGH/CRITICAL finding in any of the four reports, and
each image has identical HIGH/CRITICAL sets and all-severity counts on both
architectures.

| Image | Previous counts (C/H/M/L/U) | Current counts (C/H/M/L/U) | Fixable C/H |
| --- | --- | --- | --- |
| delivery | 17 / 128 / 280 / 349 / 66 | 5 / 148 / 301 / 367 / 473 | 0 |
| development | 29 / 475 / 2107 / 1313 / 74 | 19 / 478 / 2009 / 1551 / 67 | 0 |

Before this review the 2026-11-04 deploy scan reported 1,181 fixable
HIGH/CRITICAL rows in the delivery image. They were removed by the snapshot
upgrade (chromium `156.0.8078.79-1~deb12u1`, ImageMagick `…deb12u15`, perl
`5.36.0-7+deb12u4`, expat `2.5.0-1+deb12u5`, OpenSSL `3.0.22-1~deb12u2`,
python3.11 `3.11.2-6+deb12u9`, `linux-libc-dev 6.1.190-1`), npm 11.21.1 with
undici 6.29.1, pip 26.3 in both images and both Python locks (its vendored
certifi, urllib3, and msgpack are fixed), and nbconvert 7.17.2.

Baseline changes, spot-checked against the Debian security tracker:

- removed: the perl CRITICAL/HIGH set fixed in `5.36.0-7+deb12u4`
  (e.g. CVE-2026-42496, DLA-4821-1), the expat, util-linux, python3.11, and
  ImageMagick CVEs fixed by the upgraded versions;
- re-keyed: unchanged CVE sets that moved to the upgraded installed versions
  (linux-libc-dev, perl, expat, python3.11, ImageMagick);
- status only: libxml2 and libtiff rows moved from `affected` to Debian's
  `fix_deferred` without a fixed version;
- added, all `vulnerable` in Bookworm without a fixed version: chromium 156
  (16 HIGH), libheif (10), MariaDB client libraries (7, development only),
  util-linux CVE-2026-53615, ImageMagick CVE-2026-119123, sqlite3
  CVE-2026-119373, and smaller cups, libxi, X11, python3-jwt, oauthlib,
  openssh-client, and sudo sets.

The UNKNOWN increase in the delivery image is 424 chromium and
chromium-common rows for CVEs that Debian has not yet assigned a severity. The
curl scanner gap below is unchanged (same installed version and package rows)
and was re-reviewed with this DB.

### 2026-12-19 UTC review of delivery and development images

[Review run 50535680920](https://github.com/mtics/mtics.github.io/actions/runs/50535680920)
built revision `1e9e691` on amd64 and arm64 with Debian snapshot
`20261219T200000Z`. The four reports used Trivy 0.70.0 and one database
updated at `2026-12-19T19:08:14.660479824Z`. Regenerating the baseline and
manifest locally from the downloaded evidence reproduced both files byte
for byte. Review again before **2027-01-18 UTC**.

Counts below apply to each architecture after the documented package-specific
exceptions. Each image had the same HIGH/CRITICAL set on both architectures.

| Image | Previous C/H/M/L/U | Current C/H/M/L/U | Fixable C/H |
| --- | --- | --- | --- |
| delivery | 5 / 148 / 301 / 367 / 473 | 7 / 197 / 480 / 401 / 77 | 0 |
| development | 19 / 478 / 2009 / 1551 / 67 | 19 / 496 / 1455 / 1447 / 100 | 0 |

The snapshot includes Chromium 156.0.8078.149, Linux headers 6.1.195-1,
PostgreSQL client libraries 15.20, and expat 2.5.0-1+deb12u6. The midnight
snapshot lacked the expat update on both architectures. The first candidate
was rejected, then rebuilt with the later snapshot and both identifiers for
the existing Rails exception. The curl build and row counts remain unchanged.

All residual HIGH/CRITICAL package and vulnerability pairs matched open
Bookworm entries in the [Debian tracker](https://security-tracker.debian.org/tracker/data/json).
Compared by binary package and vulnerability ID with the November review,
delivery added 149 and removed 98 pairs. Development added 271 and removed
253. Most additions came from [krb5](https://security-tracker.debian.org/tracker/source-package/krb5)
and [ImageMagick](https://security-tracker.debian.org/tracker/source-package/imagemagick).
Of the removed pairs, 97 and 251 respectively were resolved in the tracker.
Trivy downgraded CVE-2026-36849 to MEDIUM in both images and CVE-2025-40025
to LOW in development. Both remain open. Among retained development pairs,
four gawk rows and one python3-cryptography row moved to `fix_deferred`,
and linux-libc-dev CVE-2026-31568 moved to `will_not_fix`.

## Known curl build-configuration scanner gap

Trivy reports CVE-2026-9547 for one delivery package row and four development
package rows on each architecture. The
[Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-9547)
currently labels Bookworm vulnerable but also records that Debian builds curl
with `--without-libssh --with-libssh2`. The
[curl advisory](https://curl.se/docs/CVE-2026-9547.html) states that the flaw
requires the libssh backend, does not affect libssh2, and does not affect the
curl command-line tool. Debian's pinned
[Bookworm build rules](https://sources.debian.org/src/curl/7.88.1-10%2Bdeb12u15/debian/rules/#L19)
confirm that configuration.

This is therefore a conservative package-level false positive for the exact
installed build, not a claim that the source-package tracker is wrong. The
evidence, affected package rows, and verification conditions are recorded in
`.security-scanner-gaps.yml` and bound to the same DB timestamp and review
window as the generated baseline. The record expires within 30 days and must be
removed if Trivy stops reporting it or if the package build configuration
changes.

## Accepted dependency advisories

`bin/dependency_audit` fails on every locked Ruby, Python, and npm advisory
except the single exception below. The release contract test pins the ignore
list to exactly this ID and fails once activesupport leaves the 7.2 line, so the
exception has to be removed as soon as a fixed version can be locked.

| Advisory | Package | Reviewed | Review before |
| --- | --- | --- | --- |
| [GHSA-8474-xrp6-wh69](https://github.com/rails/rails/security/advisories/GHSA-8474-xrp6-wh69) | activesupport 7.2.3.1 | 2026-11-05 | 2027-02-03 |

The advisory is a denial of service in `ActiveSupport::Inflector#safe_constantize`.
It is fixed only in activesupport 8.0.5.2 and 8.1.4.1; the 7.2 line has no fix.
The latest `al_citations` (1.0.1) requires `activesupport (>= 6.0, < 8.0)` and
uses only `ActiveSupport::NumberHelper`. No other gem in the bundle calls
`safe_constantize`, and the build runs on repository-controlled input only, so
the vulnerable code path is not reachable from the published static site. After
the review date the audit fails with an explicit expiry message.

Trivy reports both GHSA-8474-xrp6-wh69 and [CVE-2026-126080](https://github.com/rails/rails/security/advisories/GHSA-8474-xrp6-wh69)
for this advisory. Its exception remains scoped to
`pkg:gem/activesupport@7.2.3.1` and expires on 2027-02-03. Bundler Audit
continues to use the GHSA identifier.

### pip vendor inventory

Both images use the original, hash-locked pip 26.3 wheel for the interpreter
and for ensurepip. The upstream SBOM identifies the bundled `pkg_resources`
as setuptools 70.3.0. The separate build dependency setuptools 84.1.0 does
not change the identity of that bundled code.

[CVE-2025-47273](https://github.com/pypa/setuptools/security/advisories/GHSA-5rjg-fvgr-3xxf)
affects `PackageIndex`. The pip wheel contains only the `pkg_resources` subset
of setuptools. Both builds verify the wheel hash and reject the presence of
`setuptools/` or `package_index.py` in that wheel. The Trivy exception covers
only this CVE for `pkg:pypi/setuptools@70.3.0` until 2027-01-18. Recheck the
wheel contents and remove the exception when pip drops this component.
The review manifest binds the SHA-256 of the exact ignore file.

### npm archive handling

npm 11.21.3 bundles tar 7.5.22. Both images install the checksum-pinned
tar 8.1.10 distribution and apply `bin/npm-tar8.patch` to the npm callers.
The patch passes the input stream to tar 8, preserves pacote’s entry filter
and extraction options, and adapts creation and listing to the new API.
Remove the patch and replacement when npm ships a compatible fixed tar.
