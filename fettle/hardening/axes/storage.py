"""Storage: if an array loses a disk, will anything tell you?

Software RAID is the case this exists for. ``mdadm --monitor`` is what turns "a member
failed" into mail or a script call, and it needs somewhere to send it: a ``MAILADDR`` or
``PROGRAM`` line in ``mdadm.conf``. Without one the monitor runs and says nothing, and the
first sign of the failure is the second disk going.

Measured 2026-12-02 on a Manjaro host with a four-disk RAID5: ``mdmonitor.service`` was in
the failed state, ``/etc/mdadm.conf`` had neither line, and the array itself was healthy
(``[4/4] [UUUU]``), so nothing about the machine looked wrong until the monitor was read.

Three things are asked and they are separate findings, because the fixes differ:

* the array is **degraded now** (a member is missing),
* the monitor service is **not running** (or failed),
* the monitor has **nowhere to send** what it sees.

Read from ``/proc/mdstat``, the config files and ``systemctl``, none of which needs root.
"""

from __future__ import annotations

import re
from pathlib import Path

from ... import command
from . import HIGH, MEDIUM, AxisResult, Finding

# Where each family keeps it. Debian uses a subdirectory; the .d form is read by newer
# mdadm on every family.
_CONF_FILES = ("etc/mdadm.conf", "etc/mdadm/mdadm.conf")
_CONF_DIRS = ("etc/mdadm.conf.d", "etc/mdadm/mdadm.conf.d")
_UNIT = "mdmonitor.service"

# `md0 : active raid5 sdb[1] sda[0] …` then, on the next line, `… [4/3] [UUU_]`.
_COUNT = re.compile(r"\[(\d+)/(\d+)\]")


def arrays(mdstat: str) -> list[tuple[str, str, int | None, int | None]]:
    """``(name, level, members expected, members up)`` for every md array listed."""
    out = []
    blocks = re.split(r"\n(?=md\d+\s*:)", mdstat)
    for block in blocks:
        head = re.match(r"(md\d+)\s*:\s*(\w+)\s+(\w+)?", block)
        if not head:
            continue
        counts = _COUNT.search(block)
        if head.group(2) == "inactive":
            out.append((head.group(1), "inactive", None, None))
            continue
        out.append((head.group(1), head.group(3) or head.group(2),
                    int(counts.group(1)) if counts else None,
                    int(counts.group(2)) if counts else None))
    return out


def alert_destination(root: Path) -> tuple[bool, bool]:
    """``(a MAILADDR/PROGRAM line exists, every file was readable)``.

    Both spellings are accepted and a commented line is not: `#MAILADDR root` is how the
    stock file ships, and counting it would report the default as configured.
    """
    readable = True
    texts = []
    for rel in _CONF_FILES:
        p = root / rel
        if p.is_file():
            try:
                texts.append(p.read_text(errors="replace"))
            except OSError:
                readable = False
    for rel in _CONF_DIRS:
        d = root / rel
        if d.is_dir():
            try:
                for p in sorted(d.iterdir()):
                    try:
                        texts.append(p.read_text(errors="replace"))
                    except OSError:
                        readable = False
            except OSError:
                readable = False
    found = any(re.match(r"\s*(MAILADDR|PROGRAM)\s+\S", ln, re.I)
                for t in texts for ln in t.splitlines())
    return found, readable


def _conf_path(root: Path) -> str:
    """The mdadm.conf this host has, for the fix text: Debian's lives in /etc/mdadm/."""
    for rel in _CONF_FILES:
        if (root / rel).is_file():
            return "/" + rel
    return "/" + _CONF_FILES[0]


def run(backend, ctx) -> AxisResult:
    res = AxisResult(name="storage", title="Storage")
    root = Path(getattr(ctx, "root", "/") or "/")
    try:
        mdstat = (root / "proc/mdstat").read_text(errors="replace")
    except OSError:
        res.na = "this host has no md software RAID (no /proc/mdstat)"
        return res
    found = arrays(mdstat)
    if not found:
        res.na = "no md software RAID arrays are assembled"
        return res
    res.checked = len(found)
    res.notes.append("arrays: " + ", ".join(
        f"{n} {lvl} [{up}/{want}]" if want is not None else f"{n} {lvl}"
        for n, lvl, want, up in found))

    for name, level, want, up in found:
        if level == "inactive":
            # `md127 : inactive sdb[0](S)`: the array did not assemble. This was parsed
            # with the first member as the RAID level and no counts, so it said nothing,
            # and an array that is not running at all is the worst state there is.
            res.findings.append(Finding(
                check="raid-inactive", subject=name, severity=HIGH,
                summary="md array is not running (inactive)",
                detail=(f"{name} is listed in /proc/mdstat as inactive, so it did not "
                        f"assemble and its data is not available until it does"),
                fix=f"mdadm --detail /dev/{name}; mdadm --examine on each member"))
            continue
        if want is not None and up is not None and up < want:
            res.findings.append(Finding(
                check="raid-degraded", subject=name, severity=HIGH,
                summary=f"{level} array is running with {up} of {want} members",
                detail=(f"{level} array is running with {up} of {want} members — it has "
                        f"lost redundancy, and one more failure may lose the data"),
                fix=f"mdadm --detail /dev/{name}   then replace the failed member"))

    mail, readable = alert_destination(root)
    if not readable:
        res.blind.append(("the RAID alert destination was NOT read",
                          "mdadm.conf could not be read, so a missing MAILADDR cannot "
                          "be told from one that is there", ""))
    elif not mail:
        res.findings.append(Finding(
            check="raid-monitor-no-alert", subject="mdadm.conf", severity=MEDIUM,
            summary="mdadm has nowhere to send RAID failure alerts",
            detail=("mdadm.conf has no MAILADDR or PROGRAM line — the monitor can see a "
                    "member fail and has nowhere to report it, so the first notice is "
                    "likely the next failure"),
            fix=("add MAILADDR you@example.com, or PROGRAM /usr/local/bin/script, to "
                 f"{_conf_path(root)}, then systemctl restart mdmonitor")))

    if command.which("systemctl"):
        proc = command.run(["systemctl", "is-active", _UNIT], capture=True, timeout=10)
        state = (proc.stdout or "").strip().splitlines()[0] if (proc.stdout or "").strip() else ""
        # is-active exits non-zero for every state but active and still prints the state,
        # so the text is what is read. No text at all (a timeout, a host not booted with
        # systemd) is not an answer, and was read as "nothing wrong".
        if not state:
            res.blind.append((f"{_UNIT} was NOT checked",
                              "systemctl is-active gave no answer"
                              + (f" (exit {proc.returncode})" if proc.returncode else ""),
                              ""))
        elif state != "active":
            res.findings.append(Finding(
                check="raid-monitor-not-running", subject=_UNIT, severity=MEDIUM,
                summary=f"{_UNIT} is {state}, so nothing watches the array",
                detail=(f"{_UNIT} is {state} — it is the process that notices a failed "
                        f"member and sends the alert, and with it down the array is "
                        f"unwatched"),
                fix=f"systemctl status {_UNIT}; journalctl -u {_UNIT} -b"))
    else:
        res.blind.append(("the RAID monitor service was NOT checked",
                          "systemctl is not available", ""))
    return res
