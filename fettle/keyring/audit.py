"""keyring-audit: list the desktop keyring's contents, never its secrets.

Flow: is there a Secret Service on the user's session bus, without starting one; read
every unlocked collection's items through ``Properties.GetAll``; keep only sanitized
metadata (:mod:`.model`); work out which items name an application, and whether that
application is still installed (:mod:`.inventory`); report, with removal guidance for
the ones that are not. Nothing is unlocked, read in plaintext or deleted.

Exit status follows the rest of fettle. Not finding an application is a warning, not a
failure, because it is not proof the application is gone. Not being able to look (no
session bus, a locked collection, an item that would not answer) is BLIND.
"""

from __future__ import annotations

import datetime as _dt
import os
import shlex
import time
from pathlib import Path

from .. import command, util
from ..backends.base import Result
from ..output import BLIND
from . import busctl, inventory
from .model import REDACTED, Collection, Item, clean, safe_attributes

#: Collections and items read per run, and the whole scan's time budget. The reference
#: desktop has 3 and 50, read in about 1.5 s; these bound a pathological provider, they
#: do not shape a normal one.
MAX_COLLECTIONS = 64
MAX_ITEMS = 5000
BUDGET_SECONDS = 120.0

_PROVIDERS = {
    # /proc/<pid>/comm is cut at 15 characters, hence the truncated GNOME name.
    "gnome-keyring-d": ("GNOME Keyring",
                        "Seahorse (\"Passwords and Keys\"): find the item by its label, "
                        "right-click it, Delete",
                        "cp -a ~/.local/share/keyrings ~/keyrings-backup-$(date +%F)"),
    "kwalletd5": ("KWallet", "KWalletManager: open the wallet, find the entry, Delete",
                  "cp -a ~/.local/share/kwalletd ~/kwallet-backup-$(date +%F)"),
    "kwalletd6": ("KWallet", "KWalletManager: open the wallet, find the entry, Delete",
                  "cp -a ~/.local/share/kwalletd ~/kwallet-backup-$(date +%F)"),
    "ksecretd": ("KWallet", "KWalletManager: open the wallet, find the entry, Delete",
                 "cp -a ~/.local/share/kwalletd ~/kwallet-backup-$(date +%F)"),
    "keepassxc": ("KeePassXC",
                  "KeePassXC: open the database group exposed to Secret Service, find "
                  "the entry, Delete",
                  "copy your .kdbx database file somewhere safe first"),
}
_GENERIC = ("the Secret Service provider",
            "your keyring manager's own window: find the item by its label and delete it",
            "back up your keyring files first")

_SELECTOR_KEYS = ("application", "app", "app_id")


def _date(value) -> str:
    if not isinstance(value, int) or value <= 0:
        return ""
    try:
        return _dt.datetime.fromtimestamp(value).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return ""


def _provider(bus: busctl.Bus) -> tuple[str, str, str, str]:
    """``(process name, display name, removal UI, backup advice)``."""
    pid = bus.owner_pid(busctl.SERVICE)
    comm = ""
    if pid:
        try:
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
        except OSError:
            comm = ""
    name, ui, backup = _PROVIDERS.get(comm, _GENERIC)
    return clean(comm, 40), name, ui, backup


def _app_of(item: Item, label_raw: str) -> tuple[str, str]:
    """``(application name, why it is ambiguous or "")`` for an item."""
    for key in ("application", "app", "app_id"):
        value = item.attributes.get(key, "")
        if value and REDACTED not in value:
            if inventory.normalize(value) in inventory.NOT_APPLICATIONS:
                return "", ""
            if len(inventory.core(value)) >= 3:
                return value, ""
    if label_raw.endswith(" Safe Storage"):
        name = clean(label_raw[: -len(" Safe Storage")], 60)
        if inventory.normalize(name) == "chromium":
            # Electron's default label. The real Chromium sets application=chromium;
            # without it this is some Electron app that did not say which.
            return name, "Electron applications use this label too, and this item does not name one"
        if len(inventory.core(name)) >= 3:
            return name, ""
    return "", ""


class _Scan:
    def __init__(self):
        self.collections: list[Collection] = []
        self.items: list[Item] = []
        self.labels: list[str] = []        # raw labels, parallel to items, never stored
        self.not_checked: list[tuple[str, str]] = []
        self.locked_items = 0
        self.unreadable = 0
        self.vanished = 0


def _read(bus: busctl.Bus) -> _Scan:
    """Every unlocked collection and item. Raises BusError only for the service itself."""
    scan = _Scan()
    service = bus.properties(busctl.SERVICE_PATH, "org.freedesktop.Secret.Service")
    paths = [p for p in (service.get("Collections") or []) if busctl.valid_path(p)]
    started = time.monotonic()
    for cpath in list(dict.fromkeys(paths))[:MAX_COLLECTIONS]:
        try:
            props = bus.properties(cpath, "org.freedesktop.Secret.Collection")
        except busctl.BusError as exc:
            if exc.kind != "gone":
                scan.not_checked.append(("a keyring collection",
                                         f"its properties could not be read ({exc.kind})"))
            continue
        items = [p for p in (props.get("Items") or []) if busctl.valid_path(p)]
        col = Collection(label=clean(props.get("Label") or "(unnamed)", 60),
                         locked=props.get("Locked") is True, items=len(items),
                         created=props.get("Created") if isinstance(props.get("Created"), int) else None,
                         modified=props.get("Modified") if isinstance(props.get("Modified"), int) else None)
        scan.collections.append(col)
        if col.locked:
            # Never unlocked from here: Unlock raises a password prompt on the desktop,
            # and an audit has no business doing that.
            scan.not_checked.append((f"keyring collection \"{col.label}\"",
                                     "it is locked; unlock it in your keyring manager "
                                     "and run fettle keyring-audit again"))
            continue
        for ipath in items:
            if len(scan.items) >= MAX_ITEMS or time.monotonic() - started > BUDGET_SECONDS:
                scan.not_checked.append((f"part of \"{col.label}\"",
                                         f"stopped after {len(scan.items)} items or "
                                         f"{BUDGET_SECONDS:.0f} s"))
                break
            try:
                ip = bus.properties(ipath, "org.freedesktop.Secret.Item")
            except busctl.BusError as exc:
                if exc.kind == "gone":
                    scan.vanished += 1      # deleted while we read: not a gap
                else:
                    scan.unreadable += 1
                continue
            if ip.get("Locked") is True:
                scan.locked_items += 1
                continue
            attrs, exact, hidden = safe_attributes(ip.get("Attributes")
                                                   if isinstance(ip.get("Attributes"), dict)
                                                   else {})
            raw_label = ip.get("Label") if isinstance(ip.get("Label"), str) else ""
            scan.items.append(Item(
                collection=col.label, label=clean(raw_label) or "(no label)",
                attributes=attrs, exact=exact, hidden=hidden,
                created=ip.get("Created") if isinstance(ip.get("Created"), int) else None,
                modified=ip.get("Modified") if isinstance(ip.get("Modified"), int) else None))
            scan.labels.append(raw_label)
    if scan.locked_items:
        scan.not_checked.append((f"{scan.locked_items} locked keyring item(s)",
                                 "they are locked and were not read"))
    if scan.unreadable:
        scan.not_checked.append((f"{scan.unreadable} keyring item(s)",
                                 "their properties could not be read"))
    return scan


def _classify(scan: _Scan, inv: inventory.Inventory | None, *, complete: bool,
              have_secret_tool: bool) -> None:
    for item, raw_label in zip(scan.items, scan.labels):
        item.safe_storage = (raw_label.endswith(" Safe Storage")
                             or item.attributes.get("xdg:schema", "").startswith(
                                 "chrome_libsecret_os_crypt_password"))
        app, ambiguous = _app_of(item, raw_label)
        item.app = app
        if not app:
            item.status = "unattributed"
        elif ambiguous:
            item.status, item.evidence = "unknown", ambiguous
        elif inv is None:
            item.status, item.evidence = "unknown", "the installed applications were not listed"
        elif (hit := inv.find(app)):
            item.status, item.evidence = "present", hit
        elif inv.failed:
            item.status, item.evidence = "unknown", "; ".join(inv.failed)
        else:
            item.status = "review"
            item.evidence = ("no package, Flatpak, snap, desktop file or program by that "
                             "name was found")

    # A secret-tool selector clears EVERY item that matches it, including ones in a
    # locked collection this run could not see. So it is offered only when the run saw
    # everything and exactly one visible item carries that attribute value.
    if not (complete and have_secret_tool):
        return
    for item in scan.items:
        if item.status != "review":
            continue
        for key in _SELECTOR_KEYS:
            value = item.attributes.get(key)
            if not value or not item.exact.get(key):
                continue
            same = [i for i in scan.items if i.attributes.get(key) == value]
            if len(same) == 1:
                item.selector = [key, value]
            break


def _item_line(item: Item) -> str:
    attrs = ", ".join(f"{k}={v}" for k, v in item.attributes.items())
    hidden = f", +{item.hidden} hidden" if item.hidden else ""
    when = _date(item.modified)
    return (f"[{item.collection}] {item.label}"
            + (f"  ({attrs}{hidden})" if attrs or hidden else "")
            + (f"  modified {when}" if when else ""))


def run(backend, ctx) -> Result:
    out = ctx.output
    user = util.invoking_user_for(ctx)

    if not command.which("busctl"):
        out.warn("busctl (part of systemd) is not installed, so the keyring could not be "
                 "read.")
        out.not_checked("desktop keyring", "busctl is not available", "systemd")
        out.summary_fail("keyring was NOT read: busctl is not available", kind=BLIND)
        return Result()

    bus = busctl.Bus(user)
    try:
        running = bus.has_owner(busctl.SERVICE)
        startable = (not running) and bus.activatable(busctl.SERVICE)
    except busctl.BusError as exc:
        why = {"no-bus": "there is no session bus to ask",
               "old-busctl": "this busctl has no --json output (systemd 240 or newer "
                             "is needed)",
               "timeout": "the session bus did not answer"}.get(exc.kind,
                                                                f"the query failed ({exc.kind})")
        if exc.kind == "no-bus" and not user and os.geteuid() == 0:
            why += "; fettle is running as root with no invoking user, run it as yourself"
        out.warn(f"could not reach the desktop keyring: {why}.")
        out.not_checked("desktop keyring", why)
        out.summary_fail(f"keyring was NOT read: {why}", kind=BLIND)
        return Result()

    if not running:
        if startable:
            # Not started from here. Bus activation of a keyring daemon can raise an
            # unlock prompt, and that is a side effect an audit must not have.
            why = ("a Secret Service provider is installed but not running in this "
                   "session; fettle does not start it. Log in to the desktop, then run "
                   "fettle keyring-audit again")
            out.warn(why)
            out.not_checked("desktop keyring", "the keyring service is not running")
            out.summary_fail("keyring was NOT read: the keyring service is not running",
                             kind=BLIND)
            return Result()
        out.ok("no desktop keyring (Secret Service) on this session bus; nothing to audit.")
        out.summary_add("not applicable: no desktop keyring service")
        return Result()

    comm, provider, ui, backup = _provider(bus)
    try:
        scan = _read(bus)
    except busctl.BusError as exc:
        out.warn(f"the keyring service did not list its collections ({exc.kind}).")
        out.not_checked("desktop keyring", f"the service did not answer ({exc.kind})")
        out.summary_fail("keyring was NOT read: the service did not list its collections",
                         kind=BLIND)
        return Result()

    complete = not scan.not_checked
    named = [i for i, lbl in zip(scan.items, scan.labels) if _app_of(i, lbl)[0]]
    inv = inventory.gather(backend, ctx, user) if named else None
    _classify(scan, inv, complete=complete, have_secret_tool=command.which("secret-tool"))

    review = [i for i in scan.items if i.status == "review"]
    unknown = [i for i in scan.items if i.status == "unknown"]
    present = [i for i in scan.items if i.status == "present"]
    unattributed = [i for i in scan.items if i.status == "unattributed"]

    out.note(f"provider: {provider}" + (f" ({comm})" if comm else "")
             + ". Labels, application names and usernames only; no secret was requested.")
    for col in scan.collections:
        out.detail(f"collection \"{col.label}\": {col.items} item(s)"
                   + (", LOCKED, not read" if col.locked else ""))
    out.ok(f"{len(scan.items)} item(s) read: {len(present)} for installed applications, "
           f"{len(review)} for applications not found, {len(unknown)} undetermined, "
           f"{len(unattributed)} naming no application.")

    if review:
        out.warn(f"{len(review)} item(s) belong to applications that were not found "
                 "installed. Not proof they are gone: an AppImage, a Wine program or a "
                 "copy in your own directories may not be recognised.")
        for item in review:
            out.detail(f"  {_item_line(item)}")
            out.detail(f"      application: {item.app}; {item.evidence}")
    for item in unknown:
        if getattr(out, "verbose", False) or not review:
            out.detail(f"  undetermined: {_item_line(item)} ({item.evidence})")
    keep = [i for i in present if i.safe_storage]
    if keep:
        out.note("encryption keys of installed applications, do NOT delete: "
                 + ", ".join(sorted({inventory.core(i.app): i.app for i in keep}.values(),
                                    key=str.lower)) + ". Each is an Electron "
                 "\"Safe Storage\" key; removing it logs you out of that application "
                 "or makes its stored data unreadable.")
    if getattr(out, "verbose", False):
        for item in scan.items:
            out.detail(f"  {item.status:<12} {_item_line(item)}")

    guidance = _guidance(review, provider, ui, backup)
    for line in guidance:
        out.detail(line)

    for what, why in scan.not_checked:
        out.not_checked(what, why)
    if inv is not None and inv.failed:
        out.not_checked("whether keyring items belong to removed applications",
                        "; ".join(inv.failed))

    if not complete:
        out.summary_fail(f"keyring was NOT fully read: {len(scan.not_checked)} part(s) "
                         "could not be checked, see Not checked", kind=BLIND)
    if review:
        out.summary_warn(f"{len(review)} keyring item(s) belong to applications not found "
                         "installed; review and remove the ones you no longer use")
    elif unknown and inv is not None and inv.failed:
        out.summary_warn(f"{len(unknown)} keyring item(s) undetermined: "
                         + "; ".join(inv.failed))
    elif complete:
        out.summary_add(f"{len(scan.items)} keyring item(s) read; none belongs to an "
                        "application that was not found")

    _report(ctx, scan, provider, comm, guidance, inv)
    return Result()


def _guidance(review: list[Item], provider: str, ui: str, backup: str) -> list[str]:
    if not review:
        return []
    lines = ["", "To remove them (fettle deletes nothing):",
             f"  1. Back up first: {backup}",
             f"  2. Remove each one in {ui}."]
    selectors = [i for i in review if i.selector]
    if selectors:
        lines.append("     Or from a terminal, once you are sure the application is gone. "
                     "Each command removes every item with that attribute, and this run "
                     "found exactly one:")
        lines += [f"       secret-tool clear {shlex.join(i.selector)}" for i in selectors]
    lines += ["  3. Do not preview with `secret-tool search`: it prints the secret values.",
              "  4. The application may have left its settings behind as well, usually "
              "under ~/.config/<app> or ~/.local/share/<app>; remove those separately."]
    return lines


def _report(ctx, scan: _Scan, provider: str, comm: str, guidance: list[str],
            inv) -> None:
    out = ctx.output
    if ctx.dry_run:
        out.note("report would be saved to ~/.fettle/reports/")
        return
    from .. import reports

    body = ["DESKTOP KEYRING (Secret Service)", "=" * 32, "",
            f"Provider: {provider}" + (f" ({comm})" if comm else ""),
            "Metadata only. No secret value was requested, and attribute values outside "
            "the allowlist are counted, not recorded.", ""]
    for col in scan.collections:
        body.append(f"Collection \"{col.label}\": {col.items} item(s)"
                    + (", locked, not read" if col.locked else ""))
    body.append("")
    for status, title in (("review", "Applications not found installed"),
                          ("unknown", "Undetermined"),
                          ("present", "Installed applications"),
                          ("unattributed", "No application named")):
        rows = [i for i in scan.items if i.status == status]
        body.append(f"{title} ({len(rows)})")
        for item in rows:
            body.append(f"  {_item_line(item)}")
            if item.app:
                body.append(f"      application: {item.app}"
                            + (f"; {item.evidence}" if item.evidence else ""))
        body.append("")
    body += [ln for ln in guidance]
    if scan.not_checked:
        body += ["", "Not checked:"] + [f"  {w}: {y}" for w, y in scan.not_checked]
    data = {
        "provider": {"name": provider, "process": comm},
        "collections": [vars(c) for c in scan.collections],
        "items": [i.to_dict() for i in scan.items],
        "counts": {s: sum(i.status == s for i in scan.items)
                   for s in ("review", "unknown", "present", "unattributed")},
        "coverage": {"complete": not scan.not_checked,
                     "not_checked": [{"what": w, "why": y} for w, y in scan.not_checked],
                     "inventory_failed": list(inv.failed) if inv is not None else []},
    }
    try:
        path = reports.write_report("keyring-audit", "\n".join(body), ctx, data=data)
        out.note(f"full inventory saved to {path}")
    except OSError as exc:
        out.warn(f"could not write keyring-audit report: {exc}")
