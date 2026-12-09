# Maintenance verification

Date: 2026-10-02. Branch: `codex/fettle-maintenance`. This is current execution
evidence, separate from the historical QA pass under `docs/qa/`.

| Check | Outcome |
| --- | --- |
| Advisory test isolation | 64 tests passed, including the formerly failing real-home case. |
| Six confirmed bugs | Regression tests reproduced 20 failures before source fixes; 343 focused tests passed afterward. |
| Core suite after initial fixes | 1,691 passed; six optional-web tests skipped because NiceGUI was absent. Ruff passed. |
| Related fixes with reviewed web dependencies | 271 focused tests passed with local socket access. |
| Broader suite with upgraded dependencies | 1,730 passed; one documentation guard false positive on the setup script's option. Corrected and rechecked. |
| Subsequent source/config/report/packaging checks | 133 passed; Ruff passed. |
| Dependency resolver | Fresh Python 3.14.7 environment; `pip check` passed. |
| Dependency advisory lookup | All 60 pinned versions queried against the [OSV API](https://google.github.io/osv.dev/post-v1-querybatch/); no advisories returned. This describes the database's response at this date, not a guarantee of safety. |
| Final Python 3.14.7 suite, including optional web | 1,781 passed, one Starlette test-client deprecation warning; Ruff and pip check passed. One subsequent smoke-check regression was verified in the 72-test packaging/regression run. |
| Fresh Python 3.11 core container | 1,763 passed, 17 skipped; Ruff and pip check passed. Minimal-image gaps include optional web dependencies, Lua/zip tools and permission fixtures that require a non-root user. |
| Fresh Python 3.11 optional web and final regressions | 75 passed; pip check passed. Same framework deprecation warning; local socket access enabled. |
| Final packaging/dashboard regressions | 72 packaging/maintenance tests and 91 dashboard/maintenance tests passed. Numeric ordering also applies to historical text reports. |
| Python sdist/wheel | Setuptools 84 built both 1.21.0 artifacts. Fresh core-only wheel install reports 1.21.0 and runs scanner help; no runtime dependency required. SPDX/Python metadata, included constraints/fixtures/packaging inputs, excluded private files and documentation links verified. |
| Debian package and zipapp | Built and installed in a clean Python 3.12 Debian-based container with distro Python metadata; version and hardening dry-run passed. Zipapp extraction and invocation passed. |
| Rocky 9 RPM | Built and installed in a clean Rocky 9 container; package dependencies selected a supported versioned interpreter despite system python3 being 3.9. Version and hardening dry-run passed. |
| Arch package | Built using unprivileged makepkg and installed in a clean Arch container; version and hardening dry-run passed. |
| Native rolling-host build | Python 3.14/Nuitka 4 artifact passed host smoke but failed on clean Debian 13 because a bundled extension requires GLIBC_2.44. This disproves the old fixed 2.38 claim; floor measurement and controlled release runner added. |
| Native controlled-base build | Debian 12 / Python 3.11 / Nuitka 4 build passed smoke; all bundled ELF requirements measured a 2.36 floor. Generated tar/zip include that metadata. Extracted tar passed full smoke and scanner help on clean Debian 13 with no Python or locale installed. This verifies those artifacts, not every possible target or future Ubuntu-runner artifact. |
| Extracted sdist checks | 81 packaging, scanner and documentation-flag tests passed from the extracted sdist, verifying its included wrapper/template, constraints and regression fixtures. |
| Shared AUR review | Focused scanner/caller/Lua checks passed. Four real cached trees yielded two heuristic hits and eight unresolved-input gaps; small corpus only, no scripts executed. |
| Focused browser | Harmless NiceGUI fixture exercised read-only -P --user, metadata preview, confirmation, single-run rejection and clearing a submitted synthetic value. Runner was replaced; no subprocess or sudo command ran. Same-origin WebSocket connected; rejection cases are automated HTTP/WS tests. |
| Disposable VM matrix | Arch: 13 PASS. Debian: 12 PASS plus one unsupported AUR action classified ISSUE by the text-marker harness. Rocky: 13 pre-execution FAIL because the existing snapshot lacks Python 3.11+. Those Rocky cells are blocked coverage, not action regressions. |

The sandbox denied networking for dependency downloads and blocked the web
test client's local sockets. The network-enabled reruns succeeded. Optional-web
tests must be run with local socket access; a hanging restricted run is not a
framework failure or a pass. Starlette emits a test-client deprecation warning;
track a future client migration in the issue index.

VM PASS is the harness's coarse result, not proof that every subcheck had tools or
hardware. Full transcripts include findings and coverage notes. Six guests were
reachable with pristine snapshots; only Arch, Debian and Rocky were rerun here.
The lab's classification limitation is LAB-01 in [issues](issues.md). Raw transcripts
remain in ignored local matrix logs because they contain private connection details.
Firmware update availability, physical Chipsec checks, eBPF interception visibility,
and historical interactive/corruption/service cases remain unverified in this pass.
No new guests were built to fill gaps; package installation and mutation ran in
containers or disposable guests, not on the workstation.

The web UI and static build scanner remain experimental. Existing multi-range OSV
fixed-version interpretation and custom remote report-directory discovery remain open;
the issue index gives follow-up acceptance criteria. Separate wiki edits, merge, tags
and release publication are outside this delivery.

## Follow-up: merge readiness

The first GitHub core jobs on Python 3.11–3.14 exposed a test-only import failure:
`tests.test_aur_source` was available under `python -m pytest` but absent from the
import path under the workflow's `pytest` entry point. All jobs failed on that same
fixture, while optional-web and distro-package jobs passed. Reproduced locally with
`env -u PYTHONPATH .../bin/pytest`; the scanner integration fixture is now self-contained.
All 46 scanner/provider tests pass with that entry point, and Ruff passes. Current
remote check outcomes are available on [PR #1](https://github.com/pasadoorian/fettle/pull/1).
The unreleased version remains 1.21.0, consistent in project/package metadata and
the changelog; this fixture correction does not require another version increment.

## 2026-12 review fixes (1.22.0)

Date: 2026-12-02. Branch: `fix/review-2026-12`, from `main` at `0745163`. Host: wopr
(Manjaro, Python 3.14). Every reproduction below ran as an unprivileged user; "root"
means uid 0 inside an unprivileged user namespace created with `unshare
--map-root-user --map-auto`, where uid 1000 or `nobody` is a separate, mapped uid.

| Check | Outcome |
| --- | --- |
| Root writes through planted symlinks | On 1.21.0, root followed a pre-planted `~/.cache/fettle` link into a root-owned 0755 directory, wrote the AUR maintainer snapshot there and chowned the directory to the user; a `run-*.txt` swapped mid-run for a link to a root-only 0600 file had its contents copied into the user's `run-*.json` and its ownership handed over. All four outcomes false on the branch, with an ordinary report still written 0600 and owned by the user. Repeated by `test_root_writes.py` where user namespaces are available. |
| Dashboard markup from a remote report | A `hardening-audit` JSON with `<img src=x onerror=...>` in `scan.analyzed`, served by `fettle web` from a scratch `HOME`, in Chrome through browse. 1.21.0: the page title changed to the script's value and the element was in the DOM. Branch: no element, the entry renders as an unreadable payload. |
| Web ad-hoc host | Actions `clean`, host `--ssh-arg=-oProxyCommand=touch <scratch>/pwned-main`, the preview button. 1.21.0 created the file, so a "safe --dry-run" preview ran a local command. Branch: refused before any command ran, no file. The dashboard script and the host box were each verified in the same origin; the two were not run together as one chain. |
| `fettle web` and the browse extension | The extension's navigations carry `Sec-Fetch-Site: cross-site`, which the 1.21.0 origin guard refuses with 403 as designed; a same-origin navigation from the 127.0.0.1 page was used for the checks above. Typed and bookmarked addresses send `none` and are allowed. |
| Hidden processes | A PID namespace sharing the host cgroup tree, check run as uid 1000. 1.21.0 with `hidepid=0`: Critical "hidden from /proc: 0" (cgroup.procs prints out-of-namespace tasks as 0). With `hidepid=2`: Critical for the namespace's root-owned PIDs 1 and 6. Branch: no finding with `hidepid=0`; a blind entry naming `hidepid=invisible` with `2` or `invisible`. |
| Symlinked startup files on wopr | Persistence group, unprivileged, `--dry-run`. 1.21.0 checked 729 files; the branch checks 735, and the only new findings are Medium `unowned-unit` for `nix-daemon.service` and `nix-daemon.socket`, links into `/nix/var/nix/profiles/default`. The other 21 links in `/etc/systemd/system` and `/usr/lib/systemd/system` point into the scanned directories or to `/dev/null` and add nothing. |
| Locale | `LANG=de_DE.UTF-8 LANGUAGE=de`: `pacman -Qo /usr/bin/ls` printed `ist in coreutils 9.12-3 enthalten` directly and `is owned by` through `command.run(capture=True)`. apt was not measured (no apt on wopr). |
| Regression tests against 1.21.0 | Each new behaviour test was run against the unmodified source: 3 of 3 dashboard, 5 of 7 action-failure (2 are guards), 8 of 12 compromise (4 are guards) failed there and pass on the branch. |
| Suite | 1,833 passed, 6 skipped (optional web, no NiceGUI in the core venv); Ruff passed. Web suite under the optional-web venv: 46 passed with the known Starlette deprecation warning. Python 3.11 to 3.13 were not available locally; changed files parse under the 3.11 grammar and CI runs the matrix. |

Not done in this pass: the disposable VM matrix, distro package builds, and any run as
real root on a physical host. The identity drop was exercised as namespace root only.

The first CI run on PR #2 failed one test on Python 3.11 to 3.14. The test left
`ctx.root` at `/`, so on the Ubuntu runner Debian's orphan fallback read the runner's
real `/var/lib/dpkg/status`, found inferred orphans and, under `--yes`, added a summary
warning. The new failed-command rule backed off on any warning, so the failed
`apt-get autoremove` went unreported. wopr has no dpkg status file, so it passed here.
Reproduced locally with a fixture status file; the rule now backs off under `--yes`
only when the handler already added a failure line, and the test uses a scratch root.

## keyring-audit (1.24.0)

Date: 2026-12-09. Branch: `feature/keyring-audit`, from `main` at `0cb057a`. Host: wopr
(Manjaro, GNOME Keyring, Python 3.14). Full account in [qa/keyring-audit.md](qa/keyring-audit.md).

| Check | Outcome |
| --- | --- |
| Reference desktop, unprivileged, `--dry-run` | 3 collections, 50 items read in 0.37 s; 27 for installed applications, 22 naming none, 1 not found (an application that is not installed). No unlock prompt. |
| Isolated keyring, fake secret | `gnome-keyring-daemon` under `dbus-run-session` with a scratch home and `[reports] dir`. The fake value, stored as the secret of four items, as a `password` attribute and in two labels, was in none of: verbose terminal output, reports, run logs, `report.html`. The first run found it in a saved report, from a label; fixed and pinned by test. |
| Locked collection | `Lock` on the isolated "Login" collection: its items were not read, it is listed under Not checked, exit 1. |
| Test artifacts | The first isolated run wrote one keyring-audit report pair and one run-log pair into the real `~/.fettle` (fettle resolves home from the password database, not `$HOME`). Their only secret-shaped content is the fake value, in one label. Later runs used a scratch reports directory. |
| Suite | 1,962 passed, 6 skipped (optional web); Ruff clean. Optional-web venv: web and keyring tests, 67 passed. |

Not run: KWallet, KeePassXC, `sudo fettle -K`, and a remote run (KEY-01, KEY-02).
