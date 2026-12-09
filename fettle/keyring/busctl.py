"""The metadata-only Secret Service transport, over ``busctl --user --json=short``.

``busctl`` ships with systemd, so this adds no Python dependency, and its JSON mode
returns typed values that need no D-Bus parser of our own. Measured on the reference
desktop: one ``Properties.GetAll`` per item takes about 24 ms, and returns ``Label``,
``Attributes``, ``Locked``, ``Created``, ``Modified`` and GNOME's ``Type``, never the
secret, which the Secret Service API only returns from ``GetSecret``.

The allowlist below is the security boundary of the whole feature. :meth:`Bus.call`
refuses any method not on it, so a later change cannot reach ``GetSecret``,
``SearchItems``, ``Unlock`` or ``Delete`` by accident, and a test asserts the same thing
against every argv the audit produces.
"""

from __future__ import annotations

import json
import re

from .. import command

SERVICE = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"
_DBUS = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")

#: (interface, method) pairs this module may invoke. Nothing else.
ALLOWED = frozenset({
    ("org.freedesktop.DBus", "NameHasOwner"),
    ("org.freedesktop.DBus", "ListActivatableNames"),
    ("org.freedesktop.DBus", "GetConnectionUnixProcessID"),
    ("org.freedesktop.DBus.Properties", "GetAll"),
})

#: Methods that must never run, named so the test can say what it is guarding.
FORBIDDEN = ("GetSecret", "GetSecrets", "SearchItems", "Unlock", "Lock", "Delete",
             "CreateItem", "SetSecret", "OpenSession")

# A D-Bus object path. Checked before any provider-supplied path reaches argv, so a
# hostile provider cannot hand back something busctl would read as an option.
_PATH = re.compile(r"/[A-Za-z0-9_]+(/[A-Za-z0-9_]+)*")

#: Per call. GetAll on a healthy provider answers in tens of milliseconds; a provider
#: waiting on a prompt it raised for someone else can hang, and the audit must not.
TIMEOUT = 10.0


class BusError(Exception):
    """A query that did not answer. ``kind`` is one of: ``no-busctl``, ``no-bus``,
    ``old-busctl``, ``timeout``, ``gone`` (the object vanished mid-scan), ``failed``,
    ``malformed``. The provider's own error text is never kept: it can quote the
    arguments of the call, and those are object paths at best."""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def valid_path(path) -> bool:
    return isinstance(path, str) and bool(_PATH.fullmatch(path))


def _classify(proc) -> str:
    if proc.returncode == command.TIMED_OUT:
        return "timeout"
    if proc.returncode == 127:
        return "no-busctl"
    err = (proc.stderr or "").lower()
    if "failed to connect to bus" in err or "no such file or directory" in err \
            or "connection refused" in err:
        return "no-bus"
    if "unrecognized option" in err or "unknown option" in err:
        return "old-busctl"
    if "does not exist" in err or "unknown object" in err or "no such object" in err:
        return "gone"
    return "failed"


class Bus:
    """The invoking user's session bus. ``user`` is who to run busctl as when fettle is
    root (:func:`fettle.util.invoking_user_for`), or None to run as ourselves."""

    def __init__(self, user: str | None, *, timeout: float = TIMEOUT):
        self.user = user
        self.timeout = timeout
        self.calls: list[list[str]] = []          # every argv, for the safety test

    def call(self, dest: str, path: str, iface: str, method: str, *args: str):
        if (iface, method) not in ALLOWED:
            raise ValueError(f"keyring transport refuses {iface}.{method}")
        if not valid_path(path):
            raise BusError("malformed")
        argv = ["busctl", "--user", "--json=short", "call", dest, path, iface, method,
                *args]
        self.calls.append(argv)
        proc = command.run(argv, capture=True, as_user=self.user, session=True,
                           timeout=self.timeout)
        if proc.returncode != 0:
            raise BusError(_classify(proc))
        try:
            obj = json.loads((proc.stdout or "").strip().splitlines()[0])
            return obj["data"]
        except (ValueError, IndexError, KeyError, TypeError):
            raise BusError("malformed") from None

    # -- the four questions ----------------------------------------------------------
    def has_owner(self, name: str) -> bool:
        data = self.call(*_DBUS, "NameHasOwner", "s", name)
        return bool(data and data[0] is True)

    def activatable(self, name: str) -> bool:
        data = self.call(*_DBUS, "ListActivatableNames")
        return bool(data and isinstance(data[0], list) and name in data[0])

    def owner_pid(self, name: str) -> int | None:
        try:
            data = self.call(*_DBUS, "GetConnectionUnixProcessID", "s", name)
        except BusError:
            return None
        return data[0] if data and isinstance(data[0], int) else None

    def properties(self, path: str, iface: str) -> dict:
        """``{name: value}`` from one ``Properties.GetAll``. Values arrive as
        ``{"type": ..., "data": ...}`` and only ``data`` is kept."""
        data = self.call(SERVICE, path, "org.freedesktop.DBus.Properties", "GetAll",
                         "s", iface)
        if not data or not isinstance(data[0], dict):
            raise BusError("malformed")
        return {k: v.get("data") for k, v in data[0].items() if isinstance(v, dict)}
