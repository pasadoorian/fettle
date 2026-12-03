"""The distro-neutral sys-audit checks (ported from supply_chain_check.sh).

Each takes a :class:`~fettle.secure.base.Scan` and emits via it. Unlike the bash
original, external tools are not individually `sudo`-prefixed — run the whole
`fettle sys-audit` under sudo for root-only data (the checks note when that's
needed). Filesystem reads go through the injected `root` so they're testable.
"""

from __future__ import annotations

import re
from pathlib import Path

# External helper tools (chipsec etc.) are looked for under these roots.
_TOOL_DIRS = ("/opt", "/usr/share")


def _ran(scan, label: str, rc: int, tool: str) -> bool:
    """Report (loudly) a security check whose tool failed, and return False so the
    caller skips its verdict branches.

    A check that could not run is not a pass: silence — or a "no problems found"
    verdict derived from an error message — reads to a human as "this machine is fine".
    Callers pair this with a neutral "Unknown" for the tool ran-but-reported-nothing
    case, so hardware where a module simply doesn't apply isn't flagged red.

    It is also not a *finding*, which is the distinction the exit status now turns on:
    "chipsec failed" means you do not know, where "SPI is writable" means you do. Both
    print the same; only one is something to go and fix.
    """
    if rc != 0:
        scan.status(label, f"UNKNOWN — {tool} failed (exit {rc})", "error", blind=True)
        # Also on the coverage list, so the end of the run answers "how much of this
        # machine did you actually see?". On the QA workstation two chipsec modules
        # fail this way on every single run, and a summary of what was *found* has no
        # way to say so.
        scan.output.not_checked(label, f"{tool} failed (exit {rc})")
        return False
    return True


def _find_tool(scan, subdir: str, marker: str):
    """Return the path to ``<dir>/<subdir>/<marker>`` for the first dir that has it."""
    candidates = [scan.path(f"{d}/{subdir}") for d in _TOOL_DIRS]
    candidates.append(Path.home() / subdir)
    for base in candidates:
        tool = base / marker
        if tool.is_file():
            return tool
    return None


# ---------------------------------------------------------------------------
def bios(scan) -> None:
    if not scan.is_root():
        scan.status("Warning", "run as root for complete BIOS information", "warn")
    scan.sub("BIOS Version and Date")
    if scan.which("dmidecode"):
        for label, key in (("Vendor", "bios-vendor"), ("Version", "bios-version"),
                           ("Release Date", "bios-release-date")):
            p = scan.run(["dmidecode", "-s", key])
            scan.status(label, p.stdout.strip() if p.ok else "Unknown", "info")
        if scan.verbose:
            scan.sub("Full BIOS Details (dmidecode -t 0)")
            scan.result(scan.run_text(["dmidecode", "-t", "0"]))
    else:
        scan.status("dmidecode", "not installed — BIOS/DMI was NOT read", "warn")
        scan.output.not_checked("BIOS/DMI information", "dmidecode is not installed",
                                "dmidecode")

    scan.sub("Machine/Motherboard Info")
    if scan.which("inxi"):
        scan.result(scan.run_text(["inxi", "-M"]))
    else:
        scan.status("inxi", "Not installed", "warn")
        scan.output.not_checked("hardware inventory detail", "inxi is not installed",
                                "inxi")

    if scan.verbose and scan.which("lshw"):
        scan.sub("Firmware Details (lshw)")
        scan.result(scan.run_text(["lshw"]))


# ---------------------------------------------------------------------------
def _chipsec_cmd(scan) -> list | None:
    """The argv prefix that runs ``chipsec_main``, from ``[secure] chipsec_cmd``.

    Configured, not guessed. chipsec ships in at least three shapes — a git checkout
    run as ``python3 /opt/chipsec/chipsec_main.py``, a distro package that puts a
    console script at ``/usr/bin/chipsec_main``, and a pip install whose entry point
    lands wherever that interpreter keeps scripts. fettle used to look only for the
    checkout layout, so on a packaged install (measured on the QA host: chipsec 2.0.7
    at ``/usr/bin/chipsec_main``) it reported "Not found" while chipsec was installed
    and working. Searching harder would have traded one wrong guess for another; the
    invocation differs between the layouts too, so a path alone is not enough.
    """
    cfg = getattr(getattr(scan, "config", None), "secure", None) or {}
    cmd = cfg.get("chipsec_cmd")
    if isinstance(cmd, str):
        cmd = [cmd]
    return [str(c) for c in cmd] if cmd else None


# chipsec's own vocabulary, in the order a reader wants it. The JSON summary is an
# ordered dict of {bucket: [module names]} plus a `total` -- documented, stable, and
# far better than matching "PASSED" in prose, which is the trap this project has
# fixed everywhere else.
_CHIPSEC_BUCKETS = (
    ("failed", "error", "FAILED"),
    ("warnings", "warn", "warning"),
    ("failed to run", "warn", "could not run"),
    ("information", "info", "info"),
)


def _chipsec_unknown_platform(text: str) -> bool:
    """Whether chipsec said it does not recognise this machine.

    It says so three times over -- ``Unknown Platform``, ``Unrecognized Platform``,
    ``Results from this system may be incorrect`` -- and it matters more than any
    single verdict: on the QA host (Ryzen/Matisse) **26 of 33 modules were NOT
    APPLICABLE** for want of register definitions, which is not 26 things being fine.
    Reporting the seven that did run without this caveat would be presenting a blind
    scan as a scan.
    """
    low = text.lower()
    return ("unknown platform" in low or "unrecognized platform" in low
            or "may be incorrect" in low)


# chipsec's own exit codes are bit flags (chipsec/testcase.py, ExitCode). 32 is EXCEPTION,
# which chipsec_main returns when initialising the platform raised: the kernel driver
# could not be opened, the platform is unsupported, or anything else went wrong early.
_CHIPSEC_EXCEPTION = 32
# What chipsec prints when the driver is the problem (chipsec 2.0.7, linuxhelper.init).
_CHIPSEC_NO_DRIVER = "unable to open chipsec device"


def _chipsec_module_kernels(scan) -> list[str]:
    """Kernel releases that carry a ``chipsec`` module, from /lib/modules.

    Only the directories a packaged or dkms/akmod build installs into are looked at.
    Walking the whole tree of every installed kernel to find one file is thousands of
    stats per kernel for no gain.
    """
    kernels = set()
    for sub in ("updates/dkms", "updates", "extra", "extramodules"):
        for ko in scan.glob(f"/lib/modules/*/{sub}/chipsec.ko*"):
            kernels.add(ko.relative_to(scan.root).parts[2])    # lib/modules/<release>/…
    return sorted(kernels)


def _chipsec_start_failure(scan, text: str, rc: int) -> tuple[str, str] | None:
    """``(status text, hint line)`` when the exit code and output say why chipsec could
    not start, else None so the caller keeps its generic wording.

    Measured 2026-12-03 on a host running kernel 7.3.4 whose chipsec dkms module was
    built for 6.12 and 6.18 only: ``sys-audit`` printed "produced no readable results
    (exit 32)", which names neither the cause nor the way out. Exit 32 is chipsec's
    EXCEPTION code, and its own message for a missing driver is "Unable to open chipsec
    device". The kernel facts below are read from /lib/modules, not guessed.
    """
    if rc != _CHIPSEC_EXCEPTION:
        return None
    driver = _CHIPSEC_NO_DRIVER in text.lower()
    if not driver and _chipsec_unknown_platform(text):
        return None          # the platform explanation in the caller says more
    running = (scan.read("/proc/sys/kernel/osrelease") or "").strip()
    built = _chipsec_module_kernels(scan)
    if driver:
        why = "chipsec's kernel driver could not be opened"
    else:
        why = "chipsec stopped during start-up (its exit code 32 is EXCEPTION)"
    hint = ""
    if built and running and running not in built:
        why += f"; the running kernel {running} has no chipsec module"
        hint = (f"chipsec modules exist for {', '.join(built)} — boot one of those, "
                f"or build the module for {running} (`dkms status | grep chipsec`).")
    elif not built:
        hint = "no chipsec kernel module is installed for any kernel under /lib/modules."
    elif driver:
        hint = ("a chipsec module exists for this kernel, so run as root and load it: "
                "`sudo modprobe chipsec`.")
    return why, hint


def firmware(scan) -> None:
    """chipsec's full default module set, reported by what it actually found.

    fettle used to run exactly two modules, ``common.me_mfg_mode`` and
    ``common.bios_wp``, chosen when the only target was Intel. Measured on an AMD
    workstation both are NOT APPLICABLE -- no Intel ME, no SPI HAL -- so the check
    produced nothing at all, while the default set found an unprotected flash
    (``rom_armor``) and Secure Boot disabled with no PK/KEK/db. chipsec already knows
    which of its modules apply to the platform, and it decides that better than a
    hardcoded list can. The whole set took 5.0s.
    """
    import json
    import tempfile

    chipsec = _chipsec_cmd(scan)
    if chipsec is None:
        scan.status("Chipsec", "not configured — firmware was NOT audited", "warn")
        scan.output.not_checked(
            "SPI/BIOS write protection, SMM, Secure Boot variables (chipsec)",
            "chipsec is not configured — set [secure] chipsec_cmd in your config")
        for line in ("Set the command in ~/.config/fettle/config.toml:",
                     "    [secure]",
                     '    chipsec_cmd = ["/usr/bin/chipsec_main"]   # packaged install',
                     '    # or ["python3", "/opt/chipsec/chipsec_main.py"]  # git checkout',
                     "Packaging varies per distro, so fettle asks rather than guesses.",
                     "Would check: SPI/BIOS write protection, SMM, Secure Boot "
                     "variables, and more."):
            scan.dim(line)
        return
    scan.status("Chipsec", " ".join(chipsec), "ok")
    if not scan.is_root():
        scan.status("Chipsec", "needs root — firmware was NOT audited "
                    "(re-run without --user)", "warn")
        scan.output.not_checked("firmware audit (chipsec)",
                                "needs root — re-run without --user")
        return

    with tempfile.TemporaryDirectory() as td:
        out_file = f"{td}/chipsec.json"
        text, rc = scan.run_text_rc([*chipsec, "-j", out_file])
        try:
            summary = json.loads(Path(out_file).read_text())
        except (OSError, ValueError):
            summary = None

    if not isinstance(summary, dict):
        start = _chipsec_start_failure(scan, text, rc)
        if start is not None:
            why, hint = start
            scan.status("Chipsec", f"could not start (exit {rc}) — {why}; firmware was "
                        "NOT audited", "error", blind=True)
            if hint:
                scan.dim(hint)
            scan.output.not_checked("firmware audit (chipsec)",
                                    f"chipsec could not start (exit {rc}) — {why}")
            if scan.verbose:
                scan.result(text)
            return
        scan.status("Chipsec", f"produced no readable results (exit {rc}) — firmware "
                    "was NOT audited", "error", blind=True)
        scan.output.not_checked(
            "firmware audit (chipsec)",
            "this platform is not supported by chipsec — it has no register "
            f"definitions for this CPU (exit {rc})" if _chipsec_unknown_platform(text)
            else f"chipsec produced no readable results (exit {rc})")
        if scan.verbose:
            scan.result(text)
        return

    if _chipsec_unknown_platform(text):
        scan.status("Platform", "chipsec does NOT recognise this platform — every "
                    "verdict below is provisional, and the checks it skipped were "
                    "skipped for want of register definitions, not because they "
                    "passed", "warn")

    def names(bucket):
        return [str(n) for n in (summary.get(bucket) or [])]

    for bucket, level, label in _CHIPSEC_BUCKETS:
        for mod in names(bucket):
            scan.status(mod.replace("chipsec.modules.", ""), label, level)

    passed, na = names("passed"), names("not applicable")
    tally = f"{len(passed)} passed"
    if na:
        # Counted, never silent: this is the difference between a clean scan and a
        # blind one.
        tally += f", {len(na)} not applicable (chipsec has no checks for this platform)"
    scan.status("Chipsec modules", f"{summary.get('total', '?')} run — {tally}", "info")
    if scan.verbose:
        scan.result(text)


# ---------------------------------------------------------------------------
def fwupd(scan) -> None:
    if not scan.which("fwupdmgr"):
        scan.status("fwupd", "not installed — firmware updates were NOT checked",
                    "warn")
        scan.output.not_checked("firmware updates", "fwupd is not installed", "fwupd")
        return
    scan.sub("Devices with Firmware")
    devices = scan.run_text(["fwupdmgr", "get-devices", "--no-unreported-check"])
    if scan.verbose:
        scan.result(devices)
    else:
        wanted = ("Device ID", "Current version", "Vendor")
        for ln in devices.splitlines():
            if (ln[:1].isalpha() and not ln.startswith(" ")) or any(w in ln for w in wanted):
                print(f"    {ln}")

    scan.sub("Available Updates")
    # Keyed on the exit code, not on the prose — the same fix the maintenance-side
    # firmware check got in v0.61.0, which this copy never received. fwupdmgr
    # documents 2 as "no actions but successfully executed", and the guard here
    # matched the English string "no updates" while fwupd actually prints "Devices
    # with no available firmware updates:" — so a fully up-to-date machine was
    # reported as an ERROR by the security scan. Measured on the QA host.
    updates, rc = scan.run_text_rc(["fwupdmgr", "get-updates", "--no-unreported-check"])
    if rc == 2 or "no updates" in updates.lower():
        scan.status("Firmware Updates", "System is up to date", "ok")
    elif rc != 0:
        scan.status("Firmware Updates",
                    f"UNKNOWN — fwupdmgr exited {rc}; firmware was NOT assessed",
                    "error")
        scan.result(updates)
    else:
        scan.status("Firmware Updates", "Updates available", "warn")
        scan.result(updates)

    scan.sub("Security Attributes")
    security = scan.run_text(["fwupdmgr", "security", "--force"])
    if scan.verbose:
        scan.result(security)
    else:
        for ln in security.splitlines():
            if any(w in ln for w in ("HSI:", "✔", "✘", "Host Security ID")):
                print(f"    {ln}")


# ---------------------------------------------------------------------------
def _cpu_vendor(scan) -> str:
    """``vendor_id`` from /proc/cpuinfo, or "" when it cannot be read.

    x86 only: an arm64 machine has no ``vendor_id`` line at all, and that is a real
    answer ("not an Intel CPU") only when the file itself was readable.
    """
    cpuinfo = scan.read("/proc/cpuinfo")
    if not cpuinfo:
        return ""
    for line in cpuinfo.splitlines():
        if line.startswith("vendor_id"):
            return line.partition(":")[2].strip()
    return "none"


def intel_me(scan) -> None:
    vendor = _cpu_vendor(scan)
    if vendor and vendor != "GenuineIntel":
        # Measured on a Ryzen board: the check warned "MEI Device: Not accessible (may
        # need mei_me module)" and printed a download hint for a tool that does not
        # apply, which reads as a finding on a machine that has no Intel ME to find.
        # Said plainly, and kept as `info` so it is not counted as a warning. An AMD
        # CPU's equivalent (the PSP) is not examined here, and the line says so.
        what = "this is not an Intel CPU" if vendor == "none" else f"this CPU is {vendor}"
        scan.status("Intel ME", f"not applicable — {what}, so it has no Intel Management "
                    "Engine (AMD's PSP is not examined by this check)", "info")
        return
    scan.sub("ME Version via MEI")
    if scan.exists("/dev/mei0") or scan.exists("/dev/mei"):
        scan.status("MEI Device", "Present", "ok")
        fw = scan.read("/sys/class/mei/mei0/fw_ver")
        if fw:
            scan.status("ME Firmware Version", fw.strip(), "info")
    else:
        scan.status("MEI Device", "Not accessible (may need mei_me module)", "warn")

    tool = _find_tool(scan, "intel_csme", "intel_csme_version_detection_tool")
    if tool is not None:
        scan.sub("Intel CSME Version Detection Tool")
        scan.result(scan.run_text(["python3", str(tool)]))
    else:
        scan.dim("Intel CSME version detection tool not found.")
        scan.dim("Download from Intel for detailed ME analysis.")

    scan.sub("ME Controller (lspci)")
    if scan.which("lspci"):
        out = scan.run_text(["lspci"])
        hits = [ln for ln in out.splitlines()
                if re.search(r"management engine|MEI|HECI", ln, re.I)]
        if hits:
            scan.result("\n".join(hits))
        else:
            scan.dim("No ME controller found in lspci")


# ---------------------------------------------------------------------------
def microcode(scan) -> None:
    scan.sub("CPU Information")
    cpuinfo = scan.read("/proc/cpuinfo")
    if cpuinfo:
        scan.result("\n".join(cpuinfo.splitlines()[:7]))
        ucode = _cpuinfo_microcode(cpuinfo)
        if ucode:
            scan.status("Microcode Version", ucode, "ok")

    scan.sub("CPU Vulnerabilities")
    for v in scan.glob("/sys/devices/system/cpu/vulnerabilities/*"):
        try:
            status = v.read_text(errors="replace").strip()
        except OSError:
            continue
        level = "ok" if re.search(r"not affected|mitigat", status, re.I) else "warn"
        scan.status(v.name, status, level)

    if scan.verbose and scan.which("inxi"):
        scan.sub("Detailed CPU Info (inxi)")
        scan.result(scan.run_text(["inxi", "-C", "-a"]))


def _cpuinfo_microcode(cpuinfo: str) -> str:
    for line in cpuinfo.splitlines():
        if "microcode" in line:
            parts = line.split()
            return parts[2] if len(parts) >= 3 else ""
    return ""


# ---------------------------------------------------------------------------
def tpm(scan) -> None:
    scan.sub("TPM Device")
    if scan.exists("/dev/tpm0") or scan.exists("/dev/tpmrm0"):
        scan.status("TPM Device", "Present (/dev/tpm0)", "ok")
    else:
        scan.status("TPM Device", "Not found", "warn")
    if scan.exists("/sys/class/tpm/tpm0"):
        ver = scan.read("/sys/class/tpm/tpm0/tpm_version_major")
        if ver:
            scan.status("TPM Version", f"{ver.strip()}.x", "info")

    scan.sub("TPM DMI Information")
    if not scan.which("dmidecode"):
        scan.status("TPM DMI", "not checked — dmidecode is not installed", "warn")
        scan.output.not_checked("TPM presence via DMI",
                                "dmidecode is not installed", "dmidecode")
    elif not scan.is_root():
        # Printing nothing here left the subsection header above an empty space,
        # which reads as "checked, found nothing".
        scan.status("TPM DMI", "not checked — needs root (re-run with sudo)", "warn")
    else:
        dmi = scan.run_text(["dmidecode", "-t", "43"])
        if dmi and "not present" not in dmi.lower():
            scan.result(dmi)
        else:
            scan.dim("No TPM information in DMI tables")

    tool = _find_tool(scan, "tpm-vuln-checker", "tpm-vuln-checker")
    # The binary is also shipped as `tpm-vuln-checker-bin` (the Eclypsium agent package
    # installs it at /usr/bin/tpm-vuln-checker-bin, a Go program whose `--help` lists the
    # same `check` command), and a PATH install is not under any of the directories
    # _find_tool searches. The report said "not found" on a host that had it.
    cmd = [str(tool)] if tool is not None else next(
        ([n] for n in ("tpm-vuln-checker", "tpm-vuln-checker-bin") if scan.which(n)), None)
    if cmd is not None:
        scan.sub("TPM Vulnerability Check")
        scan.result(scan.run_text([*cmd, "check"]))
    else:
        scan.dim("tpm-vuln-checker not found.")
        scan.dim("Install from https://github.com/google/tpm-vuln-checker")

    if scan.which("tpm2_getcap"):
        scan.sub("TPM2 Capabilities")
        caps = scan.run_text(["tpm2_getcap", "properties-fixed"])
        if caps:
            scan.result("\n".join(caps.splitlines()[:20]))


# ---------------------------------------------------------------------------
def hardware(scan) -> None:
    if scan.which("inxi"):
        scan.sub("System Summary")
        scan.result(scan.run_text(["inxi", "-b"]))
        scan.sub("Memory Modules")
        scan.result(scan.run_text(["inxi", "-m", "-a"]))
        if scan.verbose:
            scan.sub("PCI Slots")
            scan.result(scan.run_text(["inxi", "--slots", "-a"]))

    scan.sub("PCI Devices")
    if scan.which("lspci"):
        cmd = ["lspci", "-nnmmvkD"] if scan.verbose else ["lspci"]
        scan.result(scan.run_text(cmd))

    if scan.verbose and scan.which("lshw"):
        scan.sub("Memory Details (lshw)")
        scan.result(scan.run_text(["lshw", "-class", "memory"]))


# ---------------------------------------------------------------------------
def storage(scan) -> None:
    if not scan.which("smartctl"):
        scan.status("smartctl", "not installed (smartmontools) — storage firmware "
                    "was NOT checked", "warn")
        scan.output.not_checked("storage device firmware",
                                "smartctl is not installed", "smartmontools")
        return
    scan.sub("Storage Devices")
    devices = _storage_devices(scan)
    empty = [d for d in devices if _is_empty_device(scan, d)]
    if empty:
        # A card-reader slot with no card is a block device of 0 bytes, and smartctl
        # answers it with its usage text ("Use smartctl -h to get a usage summary"),
        # which printed as a warning that the device could not be queried. Skipped, but
        # named, so a device that really is zero-sized is not silently dropped.
        scan.dim("skipped (0 bytes, no media): " + ", ".join(str(d) for d in empty))
    for dev in (d for d in devices if d not in empty):
        print()
        print(f"  {scan.output.B}{dev}{scan.output.NC}")
        info, rc = scan.run_text_rc(["smartctl", "-i", str(dev)])
        model = _smart_field(info, ("Model", "Device Model"), ci=False)
        fw = _smart_field(info, ("firmware",), ci=True)
        serial = _smart_field(info, ("serial",), ci=True)
        if not info or (rc != 0 and not model):
            # smartctl merges its error onto stdout, so "Permission denied" is a
            # non-empty string: the old emptiness test passed, no field matched, and
            # the device printed nothing at all — indistinguishable from a healthy
            # one. Unprivileged runs hit this for every disk on the machine.
            why = (info.splitlines() or ["no output"])[-1].strip()
            scan.status(str(dev), f"could NOT be queried — {why}", "warn")
            continue
        if model:
            scan.status("Model", model, "info")
        if fw:
            scan.status("Firmware", fw, "info")
        if serial:
            scan.status("Serial", serial, "info")
        if scan.verbose:
            for ln in scan.run_text(["smartctl", "-H", str(dev)]).splitlines():
                if re.search(r"health|result", ln, re.I):
                    print(f"    {ln}")
                    break


def _is_empty_device(scan, dev: Path) -> bool:
    """Whether the kernel reports ``dev`` as 0 sectors. An unreadable size is not empty,
    so a device that cannot be judged is still queried."""
    size = scan.read(f"/sys/block/{dev.name}/size")
    return size is not None and size.strip() == "0"


def _storage_devices(scan) -> list[Path]:
    devs = scan.glob("/dev/nvme[0-9]*") + scan.glob("/dev/sd[a-z]")
    out = []
    for dev in devs:
        name = dev.name
        if name[-1:].isdigit() and name.startswith("sd"):
            continue                       # sd partition
        if re.search(r"p[0-9]+$", name):
            continue                       # nvme partition
        out.append(dev)
    return sorted(out)


def _smart_field(text: str, keys, *, ci: bool) -> str:
    for line in text.splitlines():
        hay = line.lower() if ci else line
        if any((k.lower() if ci else k) in hay for k in keys):
            parts = line.split(":")
            if len(parts) >= 2:
                return parts[1].strip()
    return ""
