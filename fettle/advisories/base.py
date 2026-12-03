"""The normalized advisory model + provider ABC (PLAN.md §19.2/19.8).

One :class:`AdvisoryFinding` per (installed package, vulnerability group). Each
:class:`AdvisoryProvider` bulk-fetches its distro tracker into the shared SQLite
cache (see ``db.py``) and classifies installed packages against it — separate from
``supplychain``'s provenance-shaped ``Finding`` (this family is cve/version-shaped).
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field

# Distro-native severity names, worst first (Arch/Debian/Ubuntu all map onto these).
BANDS = ("Critical", "High", "Medium", "Low", "Unknown")
_SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unknown": 0}

# Normalized per-package status against a vulnerability group.
FIXED_AVAILABLE = "fixed_available"   # a fix exists in a version newer than installed
PENDING_FIX = "pending_fix"           # vulnerable, no fix released yet (the tell)
UNKNOWN = "unknown"                   # affected but the fix state can't be determined
# The tracker group is still open ("Vulnerable", no fix recorded) but it names an affected
# version OLDER than the installed one. It says nothing about the installed version either
# way: the group may simply never have been closed, or the fix may not have landed. arch-audit
# treats every such group as affecting every installed version, and a pkgrel-only rebuild
# (1.2.3-1 to 1.2.3-2) qualifies here with the code unchanged, so these are an open question,
# never a clean result. They are listed apart from "pending" and always reported as a warning. Measured 2026-12-02 on a Manjaro host: all 32
# "no fix released" rows had an installed version newer than the tracker's affected version
# (pam 1.7.3 vs 1.7.0, grub 2:2.16-4 vs 2:2.06-5, openssl 4.1.0 vs 1.1.1.o).
TRACKER_STALE = "tracker_stale"


def severity_rank(sev: str) -> int:
    return _SEVERITY_RANK.get(sev, 0)


@dataclass
class AdvisoryFinding:
    source: str                                  # "arch" | "debian" | "ubuntu"
    package: str
    installed_version: str
    status: str                                  # FIXED_AVAILABLE / PENDING_FIX / UNKNOWN
    severity: str                                # Critical/High/Medium/Low/Unknown
    cves: list[str] = field(default_factory=list)
    fixed_version: str | None = None
    group_id: str | None = None                  # AVG-xxxx (Arch) / CVE / OSV id
    advisory_id: str | None = None               # ASA / DSA / USN, if one exists
    distro_class: str = ""                       # native rating/status tag (for filtering)
    url: str = ""
    cvss: str = ""                               # CVSS vector (OSV) — the "second opinion"
    # Where the package lives, when it isn't distro-managed (a venv/uv/pipx/bun
    # environment). Empty for the OS providers, whose packages are installed once.
    # Reporting collapses findings that differ ONLY by this — see check._group.
    environment: str = ""
    # Language registry for OSV findings (PyPI / npm / crates.io); "" for the OS
    # providers. Without it the report cannot tell a Python `certifi` from a node one,
    # so it cannot link either anywhere precise.
    ecosystem: str = ""
    # The version the tracker says is affected. Only kept for TRACKER_STALE rows, where it
    # is the whole explanation of why the row is not reported as pending.
    affected_version: str = ""


def advisory_to_dict(f: AdvisoryFinding) -> dict:
    """JSON-serializable form of an AdvisoryFinding."""
    return {
        "source": f.source, "package": f.package,
        "installed_version": f.installed_version, "status": f.status,
        "severity": f.severity, "cves": list(f.cves),
        "fixed_version": f.fixed_version, "group_id": f.group_id,
        "advisory_id": f.advisory_id, "distro_class": f.distro_class, "url": f.url,
        "cvss": f.cvss, "environment": f.environment,
        "ecosystem": f.ecosystem, "affected_version": f.affected_version,
    }


class AdvisoryProvider(abc.ABC):
    """One per distro. Fetches its tracker's data into the shared DB and classifies
    installed packages against it."""

    source: str = "base"

    @abc.abstractmethod
    def is_present(self, ctx) -> bool:
        """True if this distro's tracker applies to the running system."""

    @abc.abstractmethod
    def refresh(self, conn, ctx=None) -> int:
        """Bulk-fetch the tracker into ``conn`` (replacing this source's rows).
        ``ctx`` (optional) gives config access for providers that need it. Returns the
        row count stored, or ``-1`` on a fetch/parse failure (the caller keeps
        whatever was already cached — best-effort, never destructive)."""

    @abc.abstractmethod
    def findings(self, ctx, conn) -> list[AdvisoryFinding]:
        """Classify installed packages against the cached data."""

    @abc.abstractmethod
    def scope(self, ctx) -> str:
        """One line saying what this provider actually looked at.

        QA: the report mixed rows from the distro's package database with rows from a
        walk of the user's home directory, distinguished only by a ``arch/`` vs
        ``osv/`` prefix you had to already know how to read. A tool that walks your
        filesystem should say that it did, and where.
        """
        return ""

    def uncovered(self, ctx) -> list[str]:
        """Installed packages this tracker does NOT cover (AUR/manual/foreign) — for
        the honesty report so a clean result never over-reassures."""
