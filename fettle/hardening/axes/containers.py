"""Containers: what do the running ones publish, and what are they holding?

One ``docker ps -a -s`` answers both questions, so both are asked from it.

1. **Is a running container published on every interface?** ``0.0.0.0:5001->5000/tcp``
   means anything that can reach this host can reach that port. Docker adds its own
   iptables rules for published ports, and those normally run ahead of ufw and firewalld,
   so a host firewall that looks like it blocks the port frequently does not. Measured
   2026-12-02: a local web app container listened on ``0.0.0.0:5001`` on a host whose
   firewall service was running, and the project's own compose file said ``"5001:5000"``.
2. **Is a writable layer very large?** Whatever a container writes outside a volume lives
   in its layer until the container is removed, so a stopped container keeps its disk.
   Measured on the same host: 15 containers, 14 of them 1.2 GB or smaller, and one
   stopped emulator container at 453 GB, which was about a quarter of the 1.7 TB in use.

Docker only. Podman keeps per-user storage and a different ``ps`` column set, and
reading it correctly would be its own axis. When podman is installed the axis says its
containers were not examined, whether or not docker is there too.
"""

from __future__ import annotations

import re

from ... import command
from . import LOW, MEDIUM, AxisResult, Finding

_TOOL = "docker"
_FORMAT = "{{.Names}}\t{{.State}}\t{{.Size}}\t{{.Ports}}"

# Between the 1.2 GB largest ordinary layer and the 453 GB one on the measured host there
# was no container at all, so any threshold in that gap gives the same answer there; 10 GB
# is the round number inside it. Docker prints sizes in SI units (go-units HumanSize).
LARGE_LAYER_BYTES = 10 * 1000**3

_SI = {"B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4, "PB": 1000**5}
_ALL_INTERFACES = ("0.0.0.0", "[::]", "::")


def parse_size(text: str) -> int | None:
    """Bytes in the leading size of docker's ``453GB (virtual 453GB)``, or None."""
    m = re.match(r"\s*([\d.]+)\s*([kKMGTP]?B)\b", text or "")
    if not m:
        return None
    try:
        return int(float(m.group(1)) * _SI[m.group(2).upper()])
    except (KeyError, ValueError):
        return None


def human(n: int) -> str:
    for unit, size in (("TB", 1000**4), ("GB", 1000**3), ("MB", 1000**2)):
        if n >= size:
            return f"{n / size:.0f} {unit}" if n >= 10 * size else f"{n / size:.1f} {unit}"
    return f"{n} B"


def published_on_all_interfaces(ports: str) -> list[str]:
    """``["5001/tcp", …]`` for ports bound to 0.0.0.0 or [::], one entry per port.

    The same port usually appears twice, once for IPv4 and once for IPv6, and reads as
    two problems if listed twice. A bare ``5000/tcp`` (exposed, not published) is skipped.
    """
    out: list[str] = []
    for item in (p.strip() for p in (ports or "").split(",")):
        m = re.match(r"^(\[[^\]]*\]|[\d.]+|::):(\d+)(?:-(\d+))?->.*?/(\w+)$", item)
        if not m or m.group(1) not in _ALL_INTERFACES:
            continue
        port = m.group(2) + (f"-{m.group(3)}" if m.group(3) else "")
        entry = f"{port}/{m.group(4)}"
        if entry not in out:
            out.append(entry)
    return out


def run(backend, ctx) -> AxisResult:
    res = AxisResult(name="containers", title="Containers")
    if command.which("podman"):
        # Rootless podman containers live in each user's storage. They were mentioned
        # only when docker was absent, so a host with both said nothing about them.
        res.blind.append(("podman containers were NOT examined",
                          "this axis reads docker only", ""))
    if not command.which(_TOOL):
        if not res.blind:
            res.na = "docker and podman are not installed"
        return res

    # `-s` makes docker measure every writable layer, and it is the slow part: 3.1 s on
    # the measured host with the 453 GB one. Bounded, because a wedged daemon should not
    # stop the other axes.
    proc = command.run([_TOOL, "ps", "-a", "-s", "--format", _FORMAT], capture=True,
                       timeout=120)
    err = (proc.stderr or "").lower()
    if proc.returncode == command.TIMED_OUT:
        res.blind.append(("containers were NOT checked",
                          "docker ps -s did not answer within 120 s", ""))
        return res
    if proc.returncode != 0:
        if "cannot connect" in err or "daemon running" in err:
            # Nothing is published with the daemon down, but stopped containers keep
            # their writable layers on disk, and only the daemon can measure them.
            res.blind.append(("container writable layers were NOT measured",
                              "the docker daemon is not running, so nothing is published "
                              "now, but the disk held by stopped containers is unknown",
                              ""))
        else:
            why = ("permission denied reading the docker socket; run as root or as a "
                   "member of the docker group" if "permission denied" in err
                   else f"docker ps exited {proc.returncode}")
            res.blind.append(("containers were NOT checked", why, ""))
        return res

    rows = []
    for line in (proc.stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and parts[0]:
            rows.append(parts[:4])
    res.checked = len(rows)

    for name, state, size, ports in rows:
        if state == "running":
            exposed = published_on_all_interfaces(ports)
            if exposed:
                shown = ", ".join(exposed[:3]) + (f" +{len(exposed) - 3} more"
                                                  if len(exposed) > 3 else "")
                res.findings.append(Finding(
                    check="container-published-all-interfaces", subject=name,
                    severity=MEDIUM,
                    summary=f"publishes {shown} on every interface",
                    detail=(f"publishes {shown} on 0.0.0.0 — anything that can reach this "
                            f"host can reach it, and Docker's own iptables rules for "
                            f"published ports normally run ahead of ufw and firewalld, so "
                            f"the host firewall does not necessarily filter it"),
                    fix=("bind it to loopback unless it must be public: "
                         "-p 127.0.0.1:<host>:<container>, or in compose "
                         '"127.0.0.1:<host>:<container>"')))
        nbytes = parse_size(size)
        if nbytes is not None and nbytes >= LARGE_LAYER_BYTES:
            res.findings.append(Finding(
                check="container-large-writable-layer", subject=name, severity=LOW,
                summary=f"writable layer holds {human(nbytes)} ({state})",
                detail=(f"writable layer holds {human(nbytes)} while {state} — data "
                        f"written inside the container instead of a volume stays on this "
                        f"disk until the container is removed"),
                fix=(f"look at what is in it (docker diff {name} | head), copy out what "
                     f"matters, then docker rm {name}")))
    return res
