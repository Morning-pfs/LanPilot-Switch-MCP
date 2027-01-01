# Contributing to LanPilot Switch v1.0.0

Use Windows x64, CPython 3.12 with Tcl/Tk and a private checkout. Do not commit a virtual environment, installation folder, settings, audit logs, backups, personal identifiers or local paths.

## Reproduce a release

```powershell
py -3.12 -m venv .venv
.\scripts\ci.ps1 -Python .\.venv\Scripts\python.exe
.\scripts\build_release_bundles.ps1
```

The CI script installs hashed Windows wheels from `requirements.lock`, installs the project editable without network build isolation, runs pip check, Ruff and the source suite. Review lock changes by inspecting the wheel metadata and SHA-256 digest for each CPython 3.12 x64 compatible wheel. Refresh dependencies in an empty environment. Keep the package version, agent version and tests aligned.

The build script uses a fresh staging directory, embeds the UI Automation type library, generates both ZIPs, the pinned PowerShell installer, a double-click launcher and checksums, then tests the actual extracted EXEs. Treat any failure as a release blocker. Use an unlocked interactive desktop. Tests create a temporary local panel, a read-only window and isolated loopback listeners. Keep real input mocked. Never test against a user's AI settings, firewall, clipboard or running applications. All tests must clean up owned processes. Public runners can differ from an interactive workstation. Investigate missing desktop capabilities before releasing.

```powershell
.\.venv\Scripts\python.exe scripts\run_tests.py -q
.\.venv\Scripts\python.exe scripts\run_tests.py tests\frozen.py -q -s
.\.venv\Scripts\python.exe scripts\run_tests.py tests\large_transfer.py -q -s
```

Release acceptance requires all three runs, both GUI self-checks (`--check-pairing` and `--check-locales`), `scripts/check_workflows.py` and `scripts/hygiene.py`. Confirm the SDK reports the project version and exactly 30 tools, and verify that all 29 operations reject ambiguous selection. Check DPAPI migration in an isolated directory. Use mock tunnel adapters and PowerShell parser or synthetic filter fixtures only. Never grant UAC to a test. The third run needs over 4 GiB of free space. It measures a 1 GiB transfer between a Python client and the packaged agent. The frozen suite uses the two portable clients against that agent. The Python MCP SDK is the test harness. Observe the protocol stream before it is parsed and never log to stdout from an MCP entry point.

CI runs for pushes and pull requests. Release builds on a version tag such as `v1.0.0`, or a manual dispatch with an existing tag. The tag must match `pyproject.toml`. The default workflow permission is `contents: read`. Only the Release build job can request an OIDC token and write build provenance attestations for the five release assets. For manual runs select the release tag as the workflow ref so the attested source matches the checkout. The publish job verifies the tag commit and all four SHA-256 values without checking out code. Publication is serialized by tag. The workflow checks all five asset digests on a draft and checks the tag again before publishing. If a draft remains, inspect it and remove the incomplete draft before retrying. Protect version tags, restrict release permissions and review changes to pinned actions. A checksum verifies integrity, not publisher identity.

The CI script runs actionlint and the GitHub workflow JSON schema validator, and runs Gitleaks on the publishable files plus Git history when available. The first run fetches checksum-pinned tools into `.work`. The privacy check also reads working files, staged Git blobs, the installed wheel contents and release archives. Inspect staged diffs manually. A clean pattern scan cannot establish the absence of every secret. Each locked distribution needs a nonempty license or notice in the bundle. Review the third-party texts when changing dependencies.

The automated suite uses synthetic firewall data and disposable MCP settings. Before a broad rollout, validate on separate clean Windows machines with no Python installation, including real client integration, different DPI settings, UAC and firewall policy on a private network.

## Language packs

1. Copy `src/lanpilot_switch/locales/en_US.json` under a new locale code. Use UTF-8 JSON with unique keys, non-empty translations and simple named placeholders such as `{host}`. Keep each placeholder's name and count. Do not translate protocol names, CLI flags or environment variables.
2. Register the display name and locale mapping in `i18n.py`. Extend the expected list and fallback cases in `tests/test_i18n.py`. Update all packs in the same PR for new interface strings.
3. Exercise both dropdowns, including paused and error states. Check long strings, high DPI, saved preferences, the installed wheel and both packaged windows. Update the quick start, README navigation and instructions as appropriate.

Use synthetic test data and describe the behavior, risks and checks in the pull request. By contributing you agree to license your changes under the project's MIT license. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
