"""Central report/log storage under ``~/.fettle/{reports,logs}/<host>/``.

Every report is timestamped (never clobbered), ``0600``, written with the invoking
user's identity even when fettle runs as root (see :func:`as_owner`), and rotated to keep the newest N per ``(host, type)``. ``<host>`` is
``local`` for a local run or the target hostname for a remote-driven one, so each
host keeps its own independent history.

This module owns the *file plumbing* only — callers pass a rendered text body.
Keeping generation separate from storage is deliberate: a future JSON/HTML phase
swaps what goes in the body without touching any of this.
"""

from __future__ import annotations

import datetime as _dt
import fcntl
import json
import os
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .util import writing_as

# 10, not 5: retention is also the length of the dashboard's history, and the
# delta compares against the newest report from an EARLIER DAY. Five rotates
# out of a single busy afternoon -- measured, during the QA pass that added the
# delta. These are small text/JSON pairs; a 14-host tree was 690 KB at keep=5.
DEFAULT_KEEP = 10
_BASE = ".fettle"
_TS_FMT = "%Y%m%d-%H%M%S"
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
REPORT_SCHEMA = "fettle.report/1"


def _settings(ctx) -> tuple[Path, int]:
    """(base dir, keep) from ``[reports]`` config, with safe fallbacks."""
    cfg = getattr(ctx, "config", None)
    r = getattr(cfg, "reports", None)
    r = r if isinstance(r, dict) else {}
    raw_dir = r.get("dir")
    base = (Path(os.path.expanduser(str(raw_dir))) if raw_dir
            else _user_home(ctx) / _BASE)
    try:
        keep = max(1, int(r.get("keep", DEFAULT_KEEP)))  # always keep >=1 (this run)
    except (TypeError, ValueError):
        keep = DEFAULT_KEEP
    return base, keep


def _user_home(ctx) -> Path:
    return getattr(ctx, "user_home", None) or Path.home()


def as_owner(ctx):
    """Perform the enclosed writes as the user who owns the report tree.

    See :func:`fettle.util.writing_as`. Every function here that creates, replaces,
    reads back or removes a file under the tree goes through this, so a symlink planted
    anywhere along the path is resolved with the user's permissions rather than root's.
    """
    return writing_as(getattr(ctx, "sudo_user", None))


def host_tag(host: str | None) -> str:
    """Filesystem-safe subdir name for a host; ``local`` for a local run."""
    if not host or host == "local":
        return "local"
    # sub unsafe chars, then strip leading/trailing "_"/"." so a host like
    # "../etc" can't escape the dir and ".."/"." can't name a parent/self.
    tag = _UNSAFE.sub("_", host).strip("_.")
    if not tag or tag in (".", ".."):
        return "local"
    return tag


def _dir(ctx, kind: str, host: str) -> Path:
    """Ensure ``<base>/<kind>/<host>`` exists as 0700, owned by the user."""
    base, _ = _settings(ctx)
    target = base / kind / host_tag(host)
    with as_owner(ctx):
        # Kept although the identity drop already makes a link into a root-owned
        # directory harmless: a link to another directory the user owns would still be
        # followed, and the tree is documented as plain directories.
        if any(level.is_symlink() for level in (base, base / kind, target)):
            raise OSError("refusing a symlink in the report storage directory")
        base.mkdir(parents=True, exist_ok=True)
        for level in (base, base / kind, target):
            try:
                level.mkdir(exist_ok=True)
            except OSError:
                pass
            try:
                os.chmod(level, 0o700)
            except OSError:
                pass
    return target


def reports_dir(ctx, host: str = "local") -> Path:
    return _dir(ctx, "reports", host)


def logs_dir(ctx, host: str = "local") -> Path:
    return _dir(ctx, "logs", host)


def _timestamp(now) -> str:
    return (now or _dt.datetime.now()).strftime(_TS_FMT)


def _stem(directory: Path, name: str, ts: str) -> Path:
    """`<name>-<ts>` path stem (no extension), disambiguated on the `.txt` sibling
    if two writes land in the same second. The `.txt` and `.json` share this stem
    so rotation treats them as one unit."""
    base = directory / f"{name}-{ts}"
    entries = [p for p in directory.glob(f"{name}-{ts}*")
               if p.suffix in (".txt", ".json") and entry_key(p)[0] == ts]
    if not entries:
        return base
    return directory / f"{name}-{ts}-{max(entry_key(p)[1] for p in entries) + 1}"


def entry_key(path: Path) -> tuple[str, int]:
    """Timestamp and numeric collision suffix; old unsuffixed entries are first."""
    match = re.search(r"-(\d{8}-\d{6})(?:-(\d+))?$", path.stem)
    return (match[1], int(match[2] or 0)) if match else (path.stem, 0)


@contextmanager
def writer_lock(directory: Path, ctx):
    """Serialize stem allocation and rotation for writers in this host directory."""
    lock = directory / ".writer.lock"
    with as_owner(ctx):
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def atomic_text(path: Path, text: str, ctx) -> None:
    """Publish complete UTF-8 content from a private file in the same directory."""
    atomic_bytes(path, text.encode("utf-8"), ctx)


def atomic_bytes(path: Path, content: bytes, ctx) -> None:
    """Private atomic publication, also used for reports fetched from a remote."""
    with as_owner(ctx):
        fd, raw = tempfile.mkstemp(prefix=".fettle-", dir=path.parent)
        temporary = Path(raw)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)   # mkstemp's 0600, made explicit
                stream.write(content)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def _json_enabled(ctx) -> bool:
    """`[reports] json` — write a JSON sibling for each report (default on)."""
    cfg = getattr(ctx, "config", None)
    r = getattr(cfg, "reports", None)
    r = r if isinstance(r, dict) else {}
    val = r.get("json", True)
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() not in ("false", "0", "no", "off")


def invocation() -> str:
    """The command line that is producing this report, e.g. ``fettle -a`` — the
    actual ``fettle`` args of the running process. On a remote host this is
    recorded there (its own ``-a``), so a fetched report shows how *it* was made."""
    import shlex
    import sys
    args = sys.argv[1:]
    return "fettle" + ("".join(" " + shlex.quote(a) for a in args))


def envelope(name: str, host: str, ts: str, *, data=None, body: str = "") -> dict:
    """The JSON document wrapping a report: metadata + structured ``data`` (or a
    ``{"text": body}`` fallback so every file still has a machine-readable form)."""
    from . import __version__
    return {
        "schema": REPORT_SCHEMA,
        "tool": name,
        "host": host_tag(host),
        "timestamp": ts,
        "fettle_version": __version__,
        "command": invocation(),
        "data": data if data is not None else {"text": body},
    }


# report basenames that used to be written straight into $HOME (pre-0.11).
_LEGACY_NAMES = ("aur-audit", "aur-ioc-scan", "pkg-audit", "hardening-audit",  # stale-flag-ok
                 "upgrade-check", "alien-pkgs", "obsolete-pkgs", "sys-audit",
                 "advisory-check")  # stale-flag-ok: historical filenames


def maybe_legacy_note(ctx) -> None:
    """Once ever, if pre-0.11 ``~/<name>.txt`` reports are lying around, tell the
    user reports moved (and leave the old files untouched). A marker under the
    base dir suppresses the note on subsequent runs."""
    out = getattr(ctx, "output", None)
    if out is None:
        return
    home = _user_home(ctx)
    try:
        legacy = [f"~/{n}.txt" for n in _LEGACY_NAMES if (home / f"{n}.txt").exists()]
        legacy += [f"~/{f.name}" for f in home.glob("upgrade-check-*.txt")]
    except OSError:
        return
    if not legacy:
        return
    base, _ = _settings(ctx)
    marker = base / ".reports-migrated"
    try:
        if marker.exists():
            return
    except OSError:
        return
    sample = legacy[0] + (f" (and {len(legacy) - 1} more)" if len(legacy) > 1 else "")
    out.note(f"reports now live under {base}/reports/<host>/ — your old "
             f"{sample} is left as-is; delete it when you're ready")
    try:
        with as_owner(ctx):
            base.mkdir(parents=True, exist_ok=True)
            os.chmod(base, 0o700)
            marker.write_text("")
            os.chmod(marker, 0o600)  # keep the whole ~/.fettle tree owner-only
    except OSError:
        pass


def write_report(name: str, body: str, ctx, *, host: str = "local", now=None,
                 data=None) -> Path:
    """Write ``~/.fettle/reports/<host>/<name>-<ts>.txt`` (0600, written as the user, rotated),
    plus a ``.json`` sibling (unless ``[reports] json = false``). ``data`` is the
    structured payload for the JSON; when omitted it falls back to the text body.
    Returns the ``.txt`` path."""
    maybe_legacy_note(ctx)
    directory = reports_dir(ctx, host)
    ts = _timestamp(now)
    with writer_lock(directory, ctx):
        stem = _stem(directory, name, ts)
        txt = stem.with_suffix(".txt")
        atomic_text(txt, body if body.endswith("\n") else body + "\n", ctx)
        if _json_enabled(ctx):
            js = stem.with_suffix(".json")
            atomic_text(js, json.dumps(envelope(name, host, ts, data=data, body=body),
                                      indent=2) + "\n", ctx)
        _, keep = _settings(ctx)
        with as_owner(ctx):
            prune(directory, name, keep)
    return txt


def prune_known(directory: Path, keep: int) -> None:
    """Rotate every known report type in ``directory`` to the newest ``keep``.
    Used after pulling a batch of reports back from a remote host."""
    names = set(_LEGACY_NAMES)
    for path in directory.glob("*.txt"):
        match = re.fullmatch(r"(.+)-\d{8}-\d{6}(?:-\d+)?", path.stem)
        if match:
            names.add(match[1])
    for name in names:
        prune(directory, name, keep)


def prune(directory: Path, name: str, keep: int) -> list[Path]:
    """Keep only the newest ``keep`` ``<name>-<ts>`` entries, removing each older
    entry's ``.txt`` **and** its ``.json`` sibling together.

    Timestamp and numeric collision suffix determine age. Returns removed paths.
    """
    files = sorted(directory.glob(f"{name}-[0-9]*.txt"), key=entry_key)
    doomed = files[:-keep] if keep > 0 else files
    removed = []
    for old in doomed:
        try:
            old.unlink()
            removed.append(old)
        except OSError:
            pass
        try:
            old.with_suffix(".json").unlink()  # sibling (may not exist)
        except OSError:
            pass
    return removed
