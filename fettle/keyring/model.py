"""Sanitized keyring metadata: what may be kept, and how it is cleaned.

Measured 2026-12-09 on the reference desktop (GNOME Keyring, 3 collections, 50 items):
the attribute keys in use were ``xdg:schema`` 50, ``app_id`` 16, ``application`` 13,
``filename`` 9, ``key`` 9, ``service`` 5, ``account`` 3, ``username`` 2, and one each of
``user``, ``server``, ``domain``, ``protocol``, ``keyring``, ``explanation``,
``encryptedVM.guid`` and ``gnome-connections-connection-uuid``, plus two ``UUID`` and
two ``ITEM_TYPE``. Remmina's ``key`` and the VM ``guid`` are exactly the kind of value
that must not be printed, which is why the rule is an allowlist rather than a denylist.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

#: Attribute keys whose values are kept. Everything else is counted, never stored.
#: ``app_id`` is not in the original plan; it was added after the measurement above,
#: because it is how the xdg-desktop-portal records which Flatpak owns an item, and it
#: is an application identifier, nothing more.
SAFE_KEYS = ("application", "app", "app_id", "service", "username", "user", "account",
             "xdg:schema")

#: A key containing any of these is never kept, whatever the allowlist says. Defensive:
#: none of SAFE_KEYS matches today, and this keeps a later addition honest.
_SENSITIVE_KEY = re.compile(r"pass|secret|token|cookie|credential|auth|key|bearer|"
                            r"private|session|pin", re.I)

#: Long runs that may be tokens. "." and ":" are not in the set, so a reverse-DNS
#: schema such as ``org.gnome.keyring.NetworkPassword`` is never one run.
#:
#: 16 characters and a class-change rate of 0.15, not the 20 and 0.2 first written:
#: the live check put ``SENTINEL-fake-Secret-9x7Qz`` (0.19) in an item label on an
#: isolated keyring, and it came out in the saved report. Redacting a little of an
#: ordinary label is the cheap side of that trade.
_RUN = re.compile(r"[A-Za-z0-9+/=_~-]{16,}")
_RATE = 0.15
#: Whatever follows ``password:`` or ``token=`` in a label is a value, whatever it looks
#: like.
_ASSIGNED = re.compile(r"(?i)\b(pass(?:word|wd)?|pwd|token|secret|api[_-]?key|key|pin)"
                       r"(\s*[:=]\s*)\S+")
_MAX_LABEL = 120
REDACTED = "[redacted]"


def _looks_like_token(run: str) -> bool:
    """Whether a long run reads as random rather than as words.

    Counted as changes of character class (lower, upper, digit) per character. A word
    identifier changes class rarely: ``chrome_libsecret_os_crypt_password_v2`` changes
    once in 37 characters. A UUID, a hex digest, base64 or an API key changes on most
    characters. The threshold sits between them, and the tests pin both sides.
    """
    def cls(c):
        return "d" if c.isdigit() else "u" if c.isupper() else "l" if c.islower() else "o"
    letters = sum(c.isalpha() for c in run)
    digits = sum(c.isdigit() for c in run)
    if not letters or not digits:
        return False
    changes = sum(1 for a, b in zip(run, run[1:]) if cls(a) != cls(b) and "o" not in (cls(a), cls(b)))
    return changes / len(run) >= _RATE


def clean(value, limit: int = _MAX_LABEL) -> str:
    """A label or attribute value made safe to print and store.

    Control characters are shown as escapes, token-like runs are replaced with
    ``[redacted]``, and the result is cut to *limit* characters. A label an application
    chose can still say anything in plain words; this removes the machine-shaped secrets,
    not the human ones, and the README says so.
    """
    if not isinstance(value, str):
        return ""
    text = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" if ord(c) < 256
                   else f"\\u{ord(c):04x}" for c in value)
    text = _ASSIGNED.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
    text = _RUN.sub(lambda m: REDACTED if _looks_like_token(m.group(0)) else m.group(0),
                    text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def safe_attributes(attrs) -> tuple[dict[str, str], dict[str, bool], int]:
    """``(kept values, whether each was kept verbatim, how many were hidden)``.

    Verbatim matters for one thing: a ``secret-tool clear`` selector is only offered
    when the value printed is exactly the value stored.
    """
    kept: dict[str, str] = {}
    exact: dict[str, bool] = {}
    hidden = 0
    for key, value in (attrs or {}).items():
        if (key in SAFE_KEYS and not _SENSITIVE_KEY.search(key)
                and isinstance(value, str)):
            shown = clean(value)
            kept[key] = shown
            exact[key] = shown == value
        else:
            hidden += 1
    return kept, exact, hidden


@dataclass
class Collection:
    label: str
    locked: bool
    items: int
    created: int | None = None
    modified: int | None = None


@dataclass
class Item:
    collection: str
    label: str
    attributes: dict[str, str] = field(default_factory=dict)
    exact: dict[str, bool] = field(default_factory=dict)
    hidden: int = 0
    created: int | None = None
    modified: int | None = None
    # filled by the audit
    app: str = ""                 # the application this item names, "" if none
    status: str = "unattributed"  # present | review | unknown | unattributed
    evidence: str = ""            # what showed the app is installed, or why unknown
    safe_storage: bool = False    # an Electron "<App> Safe Storage" encryption key
    selector: list[str] = field(default_factory=list)  # secret-tool clear argv tail

    def to_dict(self) -> dict:
        return {"collection": self.collection, "label": self.label,
                "attributes": dict(self.attributes), "hidden_attributes": self.hidden,
                "created": self.created, "modified": self.modified, "app": self.app,
                "status": self.status, "evidence": self.evidence,
                "safe_storage": self.safe_storage, "selector": list(self.selector)}
