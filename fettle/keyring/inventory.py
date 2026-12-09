"""Is the application a keyring item names still installed?

Matching is deliberately generous towards "installed" and strict towards "not found".
A false "installed" leaves an entry the user can still remove by hand; a false "not
found" suggests deleting the encryption key of an application that is in use, which
logs the user out of it or makes its stored data unreadable. So every source that can
show an application exists is consulted, and the answer "not found" is only given when
the one source that can fail, the package database, answered.

Calibrated 2026-12-09 on the reference desktop: of the 13 application names in its
keyring (Slack, Claude, Signal, chromium, teams-for-linux, YouTube Music Desktop App,
discord, VSCodium, OpenCode, brave, chrome, Teams for Linux, Mailspring), 12 match an
installed package, desktop file or program. The one that matches nothing was the only
app on that list no longer installed.

No daemon is asked. Flatpak and snap are read from their install directories, because
``snap list`` blocks indefinitely on a host where snapd is disabled (see util.snap_ready)
and a keyring audit should not depend on either service being up.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..util import writing_as

#: Application names that differ from every installed name. Keys are normalized
#: candidates; values are names that count as the same application.
ALIASES: dict[str, tuple[str, ...]] = {
    "skype": ("skypeforlinux", "com.skype.client"),
    "chrome": ("google-chrome", "google-chrome-stable", "google-chrome-beta",
               "google-chrome-unstable", "com.google.chrome"),
    "chromium": ("chromium-browser", "ungoogled-chromium", "org.chromium.chromium"),
    "slack": ("slack-desktop", "com.slack.slack"),
    "discord": ("com.discordapp.discord",),
    "code": ("visual-studio-code-bin", "com.visualstudio.code"),
    "vscodium": ("codium", "vscodium-bin", "com.vscodium.codium"),
    "brave": ("brave-browser", "brave-bin", "com.brave.browser"),
    "microsoft-edge": ("microsoft-edge-stable", "microsoft-edge-stable-bin",
                       "com.microsoft.edge"),
    "signal": ("signal-desktop", "org.signal.signal"),
}

def _groups() -> dict[str, frozenset[str]]:
    """Every alias-table name, normalized, mapped to its whole group. Both ways round:
    a keyring item saying ``skypeforlinux`` must find a Flatpak called
    ``com.skype.Client`` as surely as one saying ``skype`` does."""
    out: dict[str, frozenset[str]] = {}
    for key, names in ALIASES.items():
        group = frozenset(normalize(n) for n in (key, *names))
        for member in group:
            out[member] = group
    return out


#: Library names that appear as an ``application`` but are not an application: the
#: program that used them is what owns the item, and it is not recorded.
NOT_APPLICATIONS = {"python-keyring-library", "python-keyring", "libsecret", "secret-tool",
                    "keyring"}

#: Words a multi-word name adds that installed names usually leave off
#: ("YouTube Music Desktop App" ships as youtube-music).
_FILLER = ("desktop", "app", "application", "client", "for", "linux")
_SUFFIXES = ("-bin", "-git", "-stable", "-beta", "-nightly", "-appimage")
_DESKTOP_DIRS = ("usr/share/applications", "usr/local/share/applications",
                 "var/lib/flatpak/exports/share/applications",
                 "var/lib/snapd/desktop/applications")
_USER_DESKTOP_DIRS = (".local/share/applications",
                      ".local/share/flatpak/exports/share/applications")
_BIN_DIRS = ("usr/bin", "usr/local/bin", "bin", "usr/games", "opt")
_USER_BIN_DIRS = (".local/bin", "bin", "Applications", ".local/share/applications")
_MAX_ENTRIES = 20000          # per directory: a pathological directory is not a hang
_MAX_DESKTOP_BYTES = 64 * 1024


def normalize(name: str) -> str:
    """``"Teams for Linux"`` -> ``teams-for-linux``; ``"VSCodium"`` -> ``vscodium``."""
    n = re.sub(r"[^a-z0-9.+]+", "-", (name or "").lower()).strip("-.")
    for suffix in _SUFFIXES:
        if n.endswith(suffix):
            n = n[: -len(suffix)]
    return n


def core(name: str) -> str:
    """The name without filler words, never empty if the name was not."""
    words = [w for w in normalize(name).split("-") if w]
    kept = [w for w in words if w not in _FILLER]
    return "-".join(kept or words)


@dataclass
class Inventory:
    """Normalized names that show something is installed, and where each came from."""

    names: dict[str, str] = field(default_factory=dict)   # name -> source
    failed: list[str] = field(default_factory=list)       # sources that did not answer

    def add(self, raw: str, source: str) -> None:
        n = normalize(raw)
        if not n:
            return
        for form in (n, n.replace("-", ""), *n.split("."), *n.split("-")):
            if len(form) >= 3:
                self.names.setdefault(form, f"{source} {raw}")
        c = core(raw)
        if c and c != n:
            self.names.setdefault(c, f"{source} {raw}")
            self.names.setdefault(c.replace("-", ""), f"{source} {raw}")

    def find(self, app: str) -> str:
        """Where *app* was seen installed, or "".

        A reverse-DNS id (``org.chromium.Chromium``, the form the desktop portal records
        as ``app_id``) is also tried by its last part. On the reference desktop that
        item belonged to a Chromium installed as a native package, and the full id
        alone reported it as not found.
        """
        c = core(app)
        forms = [normalize(app), c, c.replace("-", "")]
        parts = normalize(app).split(".")
        if len(parts) >= 3:
            forms.append(parts[-1])
        groups = _groups()
        forms += [m for f in list(forms) for m in groups.get(f, ())]
        for form in forms:
            hit = self.names.get(normalize(form))
            if hit:
                return hit
        return ""


def _listdir(path: Path) -> list[str]:
    try:
        with os.scandir(path) as it:
            return [e.name for _, e in zip(range(_MAX_ENTRIES), it)]
    except OSError:
        return []


def _desktop(inv: Inventory, directory: Path, source: str) -> None:
    for name in _listdir(directory):
        if not name.endswith(".desktop"):
            continue
        inv.add(name[: -len(".desktop")], source)
        try:
            with open(directory / name, "rb") as fh:
                text = fh.read(_MAX_DESKTOP_BYTES).decode("utf-8", "replace")
        except OSError:
            continue
        for line in text.splitlines():
            key, _, value = line.partition("=")
            if key == "StartupWMClass" or key == "Name":
                inv.add(value.strip(), source)
            elif key == "Exec" and value.split():
                argv = value.split()
                inv.add(os.path.basename(argv[0]), source)
                if os.path.basename(argv[0]) == "flatpak" and "run" in argv:
                    rest = [a for a in argv[argv.index("run") + 1:] if not a.startswith("-")]
                    if rest:
                        inv.add(rest[0], "flatpak")


def gather(backend, ctx, user: str | None) -> Inventory:
    inv = Inventory()
    root = Path(getattr(ctx, "root", None) or "/")
    home = Path(getattr(ctx, "user_home", None) or Path.home())

    try:
        packages = backend.installed_packages(ctx)
    except Exception:            # a backend that cannot list is the same as an empty answer
        packages = set()
    if packages:
        for p in packages:
            inv.add(p, "package")
    else:
        # Every real host has packages, so an empty set is a query that failed.
        inv.failed.append("the package database could not be listed")

    for rel in _DESKTOP_DIRS:
        _desktop(inv, root / rel, "desktop file")
    for rel in _BIN_DIRS:
        for name in _listdir(root / rel):
            inv.add(name, "program")
    for rel in ("var/lib/flatpak/app",):
        for name in _listdir(root / rel):
            inv.add(name, "flatpak")
    for name in _listdir(root / "snap"):
        inv.add(name, "snap")
    for name in _listdir(root / "var/lib/snapd/snaps"):
        if name.endswith(".snap"):
            inv.add(name.rsplit("_", 1)[0], "snap")

    # The user's own directories are read with the user's identity: as root, a link a
    # user planted there would otherwise be followed into a file they cannot read.
    with writing_as(user):
        for rel in _USER_DESKTOP_DIRS:
            _desktop(inv, home / rel, "desktop file")
        for rel in _USER_BIN_DIRS:
            for name in _listdir(home / rel):
                inv.add(name, "program")
        for name in _listdir(home / ".local/share/flatpak/app"):
            inv.add(name, "flatpak")
    return inv
