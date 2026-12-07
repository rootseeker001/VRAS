"""Command-line interface shared by the Linux and Windows agents.

    vras-agent register --server https://api.example.com/api/v1   (token via VRAS_ORG_TOKEN)
    vras-agent run                  collect + upload (what the timer/task calls)
    vras-agent run --dry-run        collect and print JSON, upload nothing
    vras-agent allow-jobs [--revoke]  let the VRAS server order approved updates on this machine (Linux, Windows, Mac); --allow-reboot also allows restarts, --allow-scripts also allows saved scripts
    vras-agent jobs                 ask the server for an approved job and run it (what the 5-minute timer calls)

Exit codes: 0 ok | 1 error | 2 nothing collected | 3 server rejected credentials
"""
from __future__ import annotations

import argparse
import inspect
import json
import logging
import os
import socket
import sys
from collections.abc import Callable, Sequence

from agent.shared import client, config, jobs as jobs_mod
from agent.shared.models import Package, clean
from agent.shared.pending import UpdatesInfo
from agent.shared.sysinfo import SystemInfo
from agent.shared.version import JOB_LEVEL, __version__

log = logging.getLogger("vras")

Collector = Callable[[], list[Package]]
HardwareCollector = Callable[[], SystemInfo]
UpdatesCollector = Callable[..., UpdatesInfo | None]


def local_ip() -> str | None:
    """Primary outbound IPv4 address. A UDP 'connect' sends no packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1, never routed
            return s.getsockname()[0]
    except OSError:
        return None


def run_collectors(collectors: Sequence[Collector]) -> list[Package]:
    found: list[Package] = []
    for collect in collectors:
        name = collect.__module__.rsplit(".", 1)[-1]
        try:
            pkgs = collect()
        except Exception:  # one broken collector must not sink the run
            log.exception("collector '%s' crashed; continuing", name)
            continue
        log.info("collector '%s' found %d packages", name, len(pkgs))
        found.extend(pkgs)
    return clean(found)


def run_hardware(collect: HardwareCollector | None) -> dict | None:
    """System and hardware details. Never allowed to stop the package upload: any failure means 'no details'."""
    if collect is None:
        return None
    try:
        info = collect().to_dict()
    except Exception:  # noqa: BLE001 - hardware is a bonus, the package list is the job
        log.exception("hardware collector crashed; continuing without system details")
        return None
    return info or None


def run_updates(collect: UpdatesCollector | None, *, force: bool = False) -> dict | None:
    """Waiting updates. None means 'could not find out' (the server keeps its last answer).

    `force` asks a collector that rations itself (Windows checks at most every few hours, because the check
    contacts the update service) to look now, which is what a dry run wants."""
    if collect is None:
        return None
    try:
        if force and "force" in inspect.signature(collect).parameters:
            info = collect(force=True)
        else:
            info = collect()
    except Exception:  # noqa: BLE001 - never lets updates stop the package upload
        log.exception("update collector crashed; continuing without waiting updates")
        return None
    return info.to_dict() if info is not None else None


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vras-agent")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"vras-agent {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    reg = sub.add_parser("register", help="register this machine with the server")
    reg.add_argument("--server", required=True, help="API base URL, e.g. https://host/api/v1")
    reg.add_argument("--org-token", default=None,
                     help="one-time org token (prefer the VRAS_ORG_TOKEN env var: "
                          "command-line arguments are visible to other users)")
    reg.add_argument("--allow-insecure", action="store_true",
                     help="permit plain http:// to a non-localhost server (not recommended)")

    run = sub.add_parser("run", help="collect inventory and upload it")
    run.add_argument("--dry-run", action="store_true", help="print JSON instead of uploading")

    allow = sub.add_parser("allow-jobs", help="opt this machine in to (or out of) update-now jobs from the dashboard")
    allow.add_argument("--revoke", action="store_true", help="opt out again: forget the key and stop polling")
    allow.add_argument(
        "--allow-reboot", action="store_true",
        help="also let an approved job restart this machine (after a 10 minute warning) when an update needs it",
    )  # fmt: skip
    allow.add_argument(
        "--allow-scripts", action="store_true",
        help="also let an approved job run a saved script on this machine (a separate switch: a script can do anything)",
    )  # fmt: skip

    sub.add_parser("jobs", help="check for an approved job and run it")
    return p


def _register(args, os_type: str, os_version_fn: Callable[[], str]) -> int:
    token = args.org_token or os.environ.get("VRAS_ORG_TOKEN")
    if not token:
        log.error("No org token. Set VRAS_ORG_TOKEN or pass --org-token.")
        return 1
    data = client.register(
        args.server, token, socket.gethostname(), os_type,
        os_version_fn(), local_ip(), allow_insecure=args.allow_insecure,
    )
    cfg = config.AgentConfig(
        server_url=args.server.rstrip("/"),
        agent_id=data["agent_id"],
        agent_token=data["agent_token"],
        allow_insecure=args.allow_insecure,
    )
    path = config.save(cfg)
    log.info("Registered as agent %s. Config saved to %s", cfg.agent_id, path)
    return 0


def _run(
    args,
    collectors: Sequence[Collector],
    hardware: HardwareCollector | None = None,
    updates: UpdatesCollector | None = None,
    jobs: jobs_mod.JobsSupport | None = None,
) -> int:
    packages = run_collectors(collectors)
    if not packages:
        log.error("No packages collected; nothing to upload.")
        return 2
    system = run_hardware(hardware)
    pending = run_updates(updates, force=args.dry_run or getattr(args, "force_updates", False))
    if args.dry_run:
        out: dict = {"packages": [p.to_dict() for p in packages]}
        if system:
            out["system"] = system
        if pending is not None:
            out["updates"] = pending
        print(json.dumps(out, indent=2))
        return 0
    cfg = config.load()
    resp = client.submit_inventory(
        cfg, packages, system=system, updates=pending,
        jobs_enabled=cfg.jobs_enabled if jobs is not None else None,
        job_level=JOB_LEVEL if jobs is not None else None,
        reboot_enabled=(cfg.allow_reboot and cfg.jobs_enabled) if jobs is not None else None,
    )  # fmt: skip
    log.info("Uploaded %d packages (snapshot %s)", len(packages), resp.get("snapshot_id", "?"))
    return 0


def _allow_jobs(args, jobs: jobs_mod.JobsSupport | None, os_type: str = "") -> int:
    if jobs is None:
        log.error("Update-now jobs are not available for this platform yet.")
        return 1
    if not jobs.is_privileged():
        log.error("Run this as root (sudo) or from an elevated Administrator prompt: it changes the agent's configuration and installs the polling timer.")
        return 1
    cfg = config.load()
    if args.revoke:
        cfg.jobs_enabled = False
        cfg.job_public_key = ""
        cfg.allow_reboot = False
        cfg.allow_scripts = False
        config.save(cfg)
        jobs.remove_timer()
        log.info("Update-now jobs are switched off on this machine. The dashboard will notice at the next report.")
        return 0
    if args.allow_scripts and os_type == "macos":
        log.error("Saved scripts are not available on Macs yet, so --allow-scripts was not accepted. Run allow-jobs without it.")
        return 1
    key = client.fetch_job_key(cfg)
    cfg.job_public_key = key
    cfg.jobs_enabled = True
    cfg.allow_reboot = bool(args.allow_reboot) and jobs.restart is not None
    cfg.allow_scripts = bool(args.allow_scripts)
    config.save(cfg)
    started = jobs.install_timer()
    log.info("Update-now jobs are switched on. Pinned server key fingerprint: %s", jobs_mod.fingerprint(key))
    log.info("This machine will only run jobs signed by that key, for this machine, for the named updates it lists.")
    if cfg.allow_reboot:
        log.info("Restarts are ALLOWED: a job that asks for it may restart this machine after a 10 minute warning. Run allow-jobs again without --allow-reboot to turn that off.")
    else:
        log.info("This machine will never be restarted by a job. (Add --allow-reboot to allow it.)")
    if cfg.allow_scripts:
        log.info("Scripts are ALLOWED: an administrator can ask this machine to run a saved script, after another admin approved it. Run allow-jobs again without --allow-scripts to turn that off.")
    else:
        log.info("This machine will never run a script. (Add --allow-scripts to allow it.)")
    if started:
        log.info("It checks for approved jobs every 5 minutes; the dashboard will show it as ready shortly.")
    else:
        log.warning("Could not start the polling timer. Run 'vras-agent jobs' every 5 minutes (cron or Task Scheduler) to receive jobs.")
    return 0


def _jobs(
    args, collectors, hardware, updates, jobs: jobs_mod.JobsSupport | None
) -> int:
    if jobs is None:
        log.error("Update-now jobs are not available for this platform yet.")
        return 1
    cfg = config.load()
    if not cfg.jobs_enabled:
        log.info("Update-now jobs are not switched on here (see 'vras-agent allow-jobs').")
        return 0
    outcome = jobs_mod.poll(cfg, jobs.executor, restart=jobs.restart)
    if outcome is None:
        log.info("No approved job waiting.")
        return 0
    log.info("Job %s: %s. %s", outcome.job_id, outcome.status, outcome.summary)
    if outcome.status != "refused" and not outcome.dry_run:
        # The machine just changed: tell the server now instead of waiting for the hourly report.
        return _run(argparse.Namespace(dry_run=False, force_updates=True), collectors, hardware, updates, jobs)
    return 0


def main(
    collectors: Sequence[Collector],
    os_type: str,
    os_version_fn: Callable[[], str],
    argv: Sequence[str] | None = None,
    hardware: HardwareCollector | None = None,
    updates: UpdatesCollector | None = None,
    jobs: jobs_mod.JobsSupport | None = None,
) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    try:
        if args.command == "register":
            return _register(args, os_type, os_version_fn)
        if args.command == "allow-jobs":
            return _allow_jobs(args, jobs, os_type)
        if args.command == "jobs":
            return _jobs(args, collectors, hardware, updates, jobs)
        return _run(args, collectors, hardware, updates, jobs)
    except client.AuthError as exc:
        log.error("Server rejected our credentials: %s", exc)
        return 3
    except (client.ServerError, config.ConfigError, ValueError) as exc:
        log.error("%s", exc)
        return 1
