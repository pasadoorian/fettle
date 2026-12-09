# Issue index and improvement recommendations

Reconciled 2026-10-02 for 1.21.0 and updated 2026-12-02 for 1.22.0. Historical QA IDs
and evidence remain in `qa/`; this index records current source status, not a claim
that every historical live case was rerun. Current execution evidence is in
[verification](maintenance-verification.md). The
[approved plan](maintenance-plan-2026-10-01.md) records the 1.21.0 scope and decisions.

## Fixed in the 2026-12 review (1.22.0)

| ID | Outcome | Regression evidence |
| --- | --- | --- |
| SEC-01 | Writes into the invoking user's tree while root (reports, run-logs, report.html, AUR caches, startup baseline) run with that user's identity, so a planted symlink cannot redirect them into root-owned files. A non-tty elevated run no longer orphans a run-log. | `test_root_writes.py`, including a user-namespace reproduction that was true for all four attack outcomes on 1.21.0 |
| SEC-02 | Dashboard hardening scan counters are validated as integers and escaped. The web UI's ad-hoc host box refuses option-like and whitespace targets before running anything. | `test_htmlreport.py`, `test_remote.py`; browser check in verification |
| BUG-07 | A failed command inside an action that did not report it becomes a failure under `--yes` and a warning otherwise. Debian autoremove claims only measured removals; stale firmware metadata and firmware dry runs appear in the summary. | `test_unreported_failures.py` |
| BUG-08 | `pending_upgrades` raises `QueryFailed` instead of returning an empty list, so upgrade-check reports a failed query as blind and exits 1. Captured commands run in `C.UTF-8`, so English-matching parsers work under any locale. | `test_upgrade_check_cli.py`, backend tests, `test_command.py` |
| CMP-01 | compromise-check no longer reports PID 0 or hidepid-hidden processes as hidden, reports unreadable executables as blind, follows symlinked startup files to their targets, and reads the grub2/BLS layout; a populated `/boot` with no reachable configuration is blind. | `test_compromise_blindness.py`; namespace reproductions in verification |

## Fixed in this maintenance effort

| ID | Outcome | Regression evidence |
| --- | --- | --- |
| BUG-01 | Backend failures retain summary category and exit status. | `test_maintenance_regressions.py`, `test_actions.py` |
| BUG-02 | Failed apt/pacman transaction queries cannot become clean previews. | backend transaction regressions |
| BUG-03 | Invalid settings default independently, preserving valid siblings. | config and mixed-invalid regressions |
| BUG-04 | Unsuccessful remote upgrade analysis reports blindness and exits nonzero. | remote-upgrade regressions |
| BUG-05 | Same-second retention, allocation, concurrent writers and dashboard selection use numeric ordering. | report/concurrency/dashboard regressions |
| BUG-06 | Bad JSON envelopes cannot crash collection; malformed known payload containers show unknown coverage. | malformed envelope and nested-payload regressions |
| REL-01 | HTTP/WS origin guard, serialized/cancellable web runs and password clearing. | `test_maintenance_related.py`, optional-web and focused browser checks |
| REL-02 | Actual noninteractive log exit codes; unknown old codes remain unknown. | log and CLI subprocess regressions |
| REL-03 | OSV paging/inventory freshness, package identity and incomplete-feed coverage. | `test_advisory_coverage.py` |
| REL-04 | Remote Python 3.11+ selection, safe baseline/fetch writes and draft-only upload repairs. | remote, baseline and packaging regressions |
| REL-06 | Native archives measure bundled ELF glibc requirements; missing floor metadata is refused. A controlled release runner replaces a floating artifact-build host. | build/target portability and archive regression checks |
| REL-05 | Root-independent test fixtures and exclusion of local data from source staging. | advisory/Arch fixtures and package inspection |

## Remaining recommendations, highest value first

| ID | Status and reason | Recommended next step |
| --- | --- | --- |
| ADV-01 | Open: OSV fixed-version extraction chooses the first fixed event; branch/range interpretation is incomplete. Package identity and feed completeness are now checked. | Add multi-range/multi-branch fixtures and ecosystem-correct version comparison before changing pending/fixable classification. Preserve standard-library runtime. |
| REM-01 | Open: remote fetch-back assumes `~/.fettle`; a remote `[reports].dir` override is not discovered. | Design a structured remote output-location handshake with ownership/path checks and backward compatibility; test local and remote overrides together. |
| AUTO-01 | Open: Arch's curated timer-name heuristic can label an unknown custom updater OFF. [A-02](qa/auto-updates.md) | First qualify the summary as “no recognized timer”; separately review broader timer inspection if needed. |
| AUTO-02 | Open: missing `systemctl`/`apt-config`, and failed posture queries, can leave an undetermined answer. [A-03](qa/auto-updates.md) | Propagate explicit coverage state across all three backends, including query failure fixtures. Do not broaden detection incidentally. |
| AUR-01 | Experimental limitation: token heuristics cannot interpret arbitrary shell or dynamic source/install declarations; cache revision may differ from installed revision. | Gather a larger benign corpus, tune measured false positives, and design optional revision provenance before deeper parsing. No execution as a parsing shortcut. |
| LAB-01 | Open: matrix text markers can classify unsupported actions as ISSUE and miss coverage wording under a PASS. | Derive expected backend applicability and structured coverage in a separately tested harness change; current verification interprets full transcripts explicitly. |
| WEB-01 | Deferred: framework test client emits a Starlette deprecation warning; UI still has no full manual QA sweep. | Review a supported client migration independently and expand browser scenarios with harmless runners. |
| AI-01 | Deferred improvement: upgrade verdict JSON is a prompt contract, not API-enforced structured output. [UC-03](qa/upgrade-check.md) | Verify the provider's current structured-output API and model compatibility, then test refusal/malformed responses. No API/model migration in this pass. |
| PA-02 | Deferred by decision: resolved findings have no explicit provider ledger; disappearance alone may mean unchecked. [P-02](qa/pkg-audit.md) | Use recorded per-provider coverage plus stable identities when designing a resolution ledger; do not infer resolution from an absent provider. |
| PI-01 | Open: Debian `dpkg --verify` fallback does not separate edited config files from other discrepancies. [pkg-integrity](qa/pkg-integrity.md) | Add representative `c`-marked output fixtures and preserve distinct drift/blind/finding states. MD5 is a dpkg manifest limitation; an expected-list suppression knob remains declined. |
| KRN-03 | Open on Manjaro: successful `mhwd-kernel` install/removal still lacks an explicit resulting summary. Plain Arch now inventories instead of removing. [K-03](qa/kernel.md) | Add consent/result-state fixtures and a disposable Manjaro run before revising summaries. |
| CLI-01 | Deferred by decision: `only-update` name is misleading; legacy naming is preserved. [O-06](qa/only-update.md) | Consider additive aliases in a separately reviewed CLI change. |
| CLI-02 | Deferred: quiet behavior varies by family; changing every command's output contract is outside targeted consolidation. [S-03](qa/selection-and-output.md) | Specify desired quiet output and test all entry points before migration. Compromise output's separate quiet defect was already fixed. |
| REM-02 | Open: remote group selection has no controller `--config`; `sys-audit remote` has no `--ssh-arg`. [remote](qa/remote.md), [sys-audit](qa/sys-audit.md) | Design unambiguous pre-host options and completion together; retain forwarding grammar. |
| REPORT-01 | Deferred presentation: long uncovered-package and AUR removal lists need collapsible display with counts/caveats retained. [D1/D2](qa/report.md) | Add focused browser fixtures before changing those lists. |
| REPORT-02 | Deferred migration: local and remote aliases may represent one machine as separate hosts; existing fragmented history is operator data. [reports/logs](qa/reports-logs.md), [report](qa/report.md) | Offer an explicit reviewed migration/export, never silently rewrite historical trees. |
| OUT-01 | Deferred: summaries print warnings before failures. [sys-audit](qa/sys-audit.md) | Review shared summary ordering and snapshots as a cross-cutting output change. |
| FED-01 | Deliberate support policy: Fedora is not auto-detected because its advisory feed differs; forced RHEL maintenance remains available. [F-10](qa/clean.md) | Separate backend maintenance support from native advisory-provider eligibility before claiming Fedora support. |

## Historical items reconciled with current source

| Historical item | Current status |
| --- | --- |
| Clean F-05 / F-07 / F-08 / F-09 / F-11 | Already corrected: pacman lock is never deleted; version retention uses paccache; logs begin private; redundant apt autoclean removed; unsupported distro exits nonzero. This pass adds safer collision/write handling and root-independent permission fixtures. Empty abandoned logs remain a retention concern, not a permissions regression. |
| Clean QA-CLEAN-25 / update QA-UP-26 | Old run-log permission deferrals are superseded by private creation, current regression coverage and safe replacement. Historical counts are not rewritten. |
| Orphans O-04 / QA-ORPH-18 | Already corrected: Arch dry-run says its report would be saved; guarded by `test_dry_run_announces_the_review_report_it_would_write`. |
| Only-update O-05 / QA-ONLY-12 and rebuild R-06 / Q7 | Already corrected by Arch `extra_no_root`; Debian/RHEL retain required elevation. `test_arch_read_only_actions_need_no_root` guards it. |
| Hardening H-06 | Already corrected by lazy remote privilege selection; see [privilege P-03](qa/privilege.md). Hardening itself intentionally elevates unless `--user`. |
| Package audit P-03/P-05 rootless podman/flatpak | Already corrected per runtime/store in 1.15.0; do not reopen from earlier paragraphs that predate the later sweep. |
| Local PLAN phase 20 | Implemented HTTP/WS origin guard and runner lifecycle tests; experimental UI status retained. |
| Local PLAN R3/R4 persistence/eBPF proposal | Superseded by shipped compromise groups and startup inventory. No duplicate implementation added. R1/R2 now share the experimental AUR engine. |
| Retired AUR IoC action | Remains folded into pkg-audit; historical report names still render. |

## Coverage gaps that are not passes

- Firmware QA-FW-03 needs genuinely updatable hardware; VM “nothing available” cannot
  exercise an available-update branch. QA-FW-07 needs an appropriate unprivileged daemon run.
- Chipsec firmware checks still need configured tooling and supported physical hardware;
  mocks and guests do not close that gap. The command is explicitly configured, not auto-detected.
- eBPF checks need bpftool/root for full inventory and cannot see an implant intercepting
  the inspection API. Memory-capture investigation remains outside scope. Proc/sys behavior
  cannot be validated with a scratch `--root` tree alone.
- Historical snapd/systemd service, corruption, permission and interactive prompt cases
  not repeated here retain their recorded status. No new VM was built to fill these gaps.
- The existing Rocky 9 snapshot has no Python 3.11+; remote refusal is correct and its
  action matrix is blocked by that prerequisite. Container installation separately verifies
  a supported interpreter. Debian's AUR-only action is not applicable, not a broken backend.
- The new static scanner has positive and benign fixtures and a small local cached corpus;
  this is not broad real-world malware/false-positive validation or a safety guarantee.

## Open from the 2026-12 review

Found by the same review and deliberately left for a later pass. Severity is the
review's estimate. "Reported" items were described with quoted code by a sub-reviewer
and not independently reproduced.

| ID | Status and reason | Recommended next step |
| --- | --- | --- |
| REV-01 | Open, Medium: `[reports] dir = "~/..."` (the form `fettle.toml.example` shows) expands against `HOME=/root` in an elevated child (`reports.py`). | Expand against the context's invoking-user home and test an elevated run. |
| REV-02 | Open, Medium: a remote host whose hostname is `local`, or cloned guests sharing one, share a local report directory and rotate each other's history. | Refuse `local` from a remote and decide how to key cloned hosts. |
| REV-03 | Open, Medium: a root `advisory_check` leaves `~/.cache/fettle/advisories.db` root-owned; the next unprivileged run raises `sqlite3.OperationalError` instead of reporting blind. | Open the database under `util.writing_as`, including its WAL files, and catch `sqlite3.Error`. |
| REV-04 | Open, Medium (reported): the AUR pre-check gate passes when `yay -Qua` fails, and `python-rebuild-check` uses whichever `python3` is first on the user's PATH. | Treat a failed `-Qua` like a failed `pacman -Qu`; read the system interpreter version from the package database. |
| REV-05 | Open, Medium (reported): hardening certificate glob swallows `PermissionError`, nft base-chain policy lines count as rules, and `configured_watches` returns -1 that is compared as zero. | One fixture per axis for the unreadable or boilerplate case. |
| REV-06 | Open, Medium (reported): an unreadable unowned unit is described as "a unit that only orders others"; `map_files_to_packages` returns `{}` when the package tool fails, which reads as every file unowned. | Report unreadable bodies as blind and make a failed ownership query a single blind entry. |
| REV-07 | Open, Low: malformed values inside an otherwise valid payload can still raise `TypeError` in dashboard summaries outside the per-entry guard. | Extend `_valid_payload` to the list and count fields those summaries read. |
| REV-08 | Open, Low: RHEL advisory findings are matched at refresh time, so an update fixed in the same run stays "fix available" until the cache TTL. | Re-match against installed versions on every run, as Arch and Debian do. |
| REV-09 | Open, Low (reported): per-user flatpaks are never updated; RHEL `keep_orphans` matches `name.arch`; `/tmp/fettle-checkdb-<uid>` is predictable; `timer_health` and the snap revision list ignore failed queries. | Separate fixes; each needs its own failure fixture. |
| REV-10 | Open, Low: the PTY recorder exits 254 rather than 130 on Ctrl-C and copies no window size; the early config read ignores `--config=PATH`. | Map signal exits to 128+N and parse the option with the real parser's rules. |
| REV-11 | Open, Low: group-writable config files are accepted although `[secure] chipsec_cmd` runs as root; `sys-audit` searches `Path.home()` for tools it runs as root. | Refuse group-writable unless the group is root's; drop the home search or run it as the user. |
| REV-12 | Open, Low: the invoking-user home lookup is still hand-written in five places beside `util.invoking_user_home`; release workflow actions are pinned by tag and containers by floating tag. | Consolidate in one change; pin actions by SHA and images by digest in another. |
| REV-13 | Open, test isolation: `test_frozen.py` drives `runlog._run_pty`, which sets `FETTLE_RUNLOG` in `os.environ` for the rest of the session. | Patch the environment in that test. |

## Review of the 1.23.0 host-review changes (2026-12-03)

Fixed before release; each has a regression test.

| ID | Outcome | Regression evidence |
| --- | --- | --- |
| REV-14 | Open tracker groups naming an older version are a warning and stay in the pre-update note and the dashboard count; a pkgrel-only rebuild no longer yields a green "nothing known-vulnerable". | `test_advisories.py` |
| REV-15 | Hook-patched pkg-integrity paths are expected only when the hook or scriptlet is installed under the scanned root; the vscodium pattern cannot cross a directory. | `test_integrity.py` |
| REV-16 | A Python user-site is kept in the scan when an interpreter exists in a system bin directory, `~/.local/bin`, conda, mise, rye, pdm or `/opt`; unscanned ones are on the not-checked list. | `test_advisory_coverage.py` |
| REV-17 | Services: failed `systemctl show` batches are retried per unit and the rest are blind; device nodes are not tamperable files; group write and creatable missing files count. Filesystem: PATH directories and group write are checked. | `test_hardening_new_checks.py` |
| REV-18 | Storage: inactive arrays are findings and an unanswered `is-active` is blind. Containers: a stopped docker daemon and podman are blind, not n/a. | `test_hardening_new_checks.py` |
| REV-19 | The Go section-table read is bounded by the file size; Secure Boot collapses only when no store names Microsoft. | `test_hardening.py`, `test_secureboot.py` |

Left open:

| ID | Status and reason | Recommended next step |
| --- | --- | --- |
| REV-20 | Open, Low: Go detection trusts one section name, so a C program linked with a Go c-archive, and cgo's C half, are not held to canary or FORTIFY. | Measure which sections stripped and `-buildid=` Go builds keep, then require more evidence or assess the C objects separately. |
| REV-21 | Open, Low: the chipsec module hint globs four module directories and misses akmods' `extra/<module>/` and in-tree builds; an unreadable osrelease still names a kernel. | Glob recursively under `/lib/modules/*/` and say "unknown kernel" when osrelease is unreadable. |
| REV-22 | Open, Low: the auditing axis treats a `systemctl is-failed` that cannot answer as "not failed". It never renders clean on its own, but the reason is lost. | Record a blind note when systemctl gives no state. |

## keyring-audit (1.24.0)

| ID | Status and reason | Recommended next step |
| --- | --- | --- |
| KEY-01 | Open: KWallet and KeePassXC have not been run; only GNOME Keyring was available. | Run [K6](qa/keyring-audit.md) on a KDE host and with KeePassXC's Secret Service enabled; check provider naming and per-entry locking. |
| KEY-02 | Open: `sudo fettle -K` (root, dropping to the invoking user's session bus) and a run over `fettle remote` were not run live; the argv is unit-tested. | Run both on a lab desktop and record the result in K4. |
| KEY-03 | Limitation: a secret written as plain words in an item label cannot be told from a name. Token-shaped strings and values after `password:`/`token=` are redacted. | Collect real labels from more hosts before widening the filter; never print labels in fixtures. |
| KEY-04 | Limitation: AppImage, Wine and portable installations may not be recognised, so their entries can be listed for review while the application is in use. The wording says "not found", never "removed". | Add evidence sources only with a measured false-review case. |
| KEY-05 | Deferred by decision: no deletion mode. Removal is left to the keyring manager or a printed `secret-tool clear` command. | Revisit only with per-item confirmation and a backup step, as its own reviewed change. |

Do not bulk-close these entries because unit tests pass. Prioritize ADV-01, REM-01
and AUTO-01/02 for a subsequent correctness pass; retain broader registry, output and
history redesigns as explicit projects with their own acceptance criteria.
