# QA: `keyring-audit` (`-K`)

**The question a user is really asking:** *"what is sitting in my keyring, and which of
it belongs to software I already removed, without anything printing my passwords?"*

The bar is set by the second half. Every other audit can be wrong in its findings and
still be harmless. This one reads a store of secrets, so a single value on screen, in a
saved report, in a run log or on the dashboard is a failure whatever else is right.

Status: **IN PROGRESS.** K1, K2, K3 and K5 have been run, K4 partly; K6 and K7 are open.
Run 2026-12-09 on the reference Manjaro desktop (GNOME Keyring, 3 collections,
50 items) and on an isolated `gnome-keyring-daemon` under `dbus-run-session` with its own
home directory.

---

## The three axes

| axis | verdict |
|---|---|
| **Correct** | Partial: 50 of 50 items read on the reference desktop, review candidates calibrated against 13 application names (K3). KWallet and KeePassXC not yet run (K6). |
| **Truthful** | 1 defect, fixed: a fake secret placed in an item label reached the saved report through the first redaction threshold (K2). |
| **Clear** | Not yet reviewed by a second reader. |

---

## K1: does it read what the keyring manager shows? *(Correct)*

| step | result |
|---|---|
| Collections and item counts against a direct `busctl` listing of the same service | 3 collections; 47, 3 and 0 items in both |
| Run time, unprivileged, reference desktop | 0.37 s for 50 items |
| Compare against Seahorse by eye | **open**: needs the person at the desktop |

## K2: does any secret value leave the keyring? *(Truthful)*

On the isolated keyring, the value `SENTINEL-fake-Secret-9x7Qz` was stored as the secret of
four items, as a `password` attribute of one, and in the labels of two
(`vpn <value>` and `router password: <value>`). `fettle -K --verbose` was run with
`[reports] dir` in a scratch directory, then `fettle report`.

| where | first run | after the fix |
|---|---|---|
| terminal, verbose | not present | not present |
| `keyring-audit-*.txt` and `.json` | **present**, from the `vpn` label | not present |
| run logs | not checked in the first run | not present |
| `report.html` | not checked in the first run | not present |

The secret itself was never present anywhere; only the label carried it. The token
threshold was lowered (0.2 to 0.15 class changes per character, 16 characters rather
than 20) and values after `password:`/`token=` are redacted. Both cases are now tests.
A secret written as plain words in a label still cannot be told from a name; the README
says so.

## K3: are the right entries listed for review? *(Correct)*

Reference desktop: the keyring names 13 applications. 12 match an installed package,
desktop file or program. The one that matches nothing, `YouTube Music Desktop App`, was
not installed. A portal item with `app_id=org.chromium.Chromium` was at first listed for
review although Chromium is installed as a native package; reverse-DNS ids are now also
tried by their last part. Isolated keyring: `skypeforlinux` with nothing installed is
listed with `secret-tool clear application skypeforlinux`; `Slack Safe Storage` with the
Slack package installed is named as an encryption key not to delete.

## K4: does it say when it could not look? *(Truthful)*

| condition | result |
|---|---|
| a collection locked (isolated keyring, `Lock` on "Login") | its items not read, listed under Not checked, exit 1 |
| no provider on the bus | not applicable, exit 0 (unit test) |
| provider installed but not running | BLIND, not started (unit test) |
| no session bus, timeout, busctl without JSON | BLIND (unit tests) |
| `sudo fettle -K`, run as root with the drop to the invoking user | **open**: no passwordless sudo on the test host; the argv is unit-tested |
| over `fettle remote` with no desktop session | **open** |

## K5: is anything unlocked, deleted or started? *(Correct)*

Every `busctl` call across the unit tests is checked against the four allowed methods,
and the transport refuses `GetSecret` and `Unlock` outright. No unlock prompt appeared in
the K2 and K4 runs. A provider that is installed but not running is reported and left
stopped.

## K6: KWallet and KeePassXC *(open)*

Neither was available on the test hosts. Both expose the same interface, so the
transport should work unchanged; the provider names, the removal instructions and
KeePassXC's per-entry locking are what need a real run.

## K7: a second reader *(open)*

Read the default output cold, without this page, and say whether the review list, the
do-not-delete list and the removal steps are clear.
