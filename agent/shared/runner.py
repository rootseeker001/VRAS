"""Command-line interface shared by the Linux and Windows agents.

    vras-agent register --server https://api.example.com/api/v1   (token via VRAS_ORG_TOKEN)
    vras-agent run                  collect + upload (what the timer/task calls)
    vras-agent run --dry-run        collect and print JSON, upload nothing
    vras-agent allow-jobs [--revoke]  let the VRAS server order approved updates on this machine (Linux, Windows, Mac); --allow-reboot also allows restarts, --allow-scripts also allows saved scripts
    vras-agent jobs                 ask the server for an approved job and run it (what the 5-minute timer calls)
    vras-agent scan-paths add|remove|list|clear [FOLDER...]   choose project folders whose dependency files may be read (off by default)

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
from pathlib import Path
from collections.abc import Callable, Sequence

from agent.shared import client, config, depfiles, jobs as jobs_mod
from agent.shared.models import Package, clean
from agent.shared.pending import UpdatesInfo
from agent.shared.sysinfo import SystemInfo
from agent.shared.version import JOB_LEVEL, __version__

log = logging.getLogger("vras")

Collector = Callable[[], list[Package]]
HardwareCollector = Callable[[], SystemInfo]
UpdatesCollector = Callable[..., UpdatesInfo | None]
ConfigCollector = Callable[[], list[dict]]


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


def run_config(collect: ConfigCollector | None) -> dict | None:
    """Configuration checks. None means 'did not run' (the server keeps its last answer). Never allowed to stop the upload."""
    if collect is None:
        return None
    try:
        checks = collect()
    except Exception:  # noqa: BLE001 - a bonus, like hardware
        log.exception("configuration checks crashed; continuing without them")
        return None
    return {"checks": checks} if checks else None


def run_projects(paths: Sequence[str]) -> dict:
    """The dependency files in the folders the owner opted in. Never allowed to stop the package upload."""
    try:
        found = depfiles.scan(paths).to_dict()
        if paths:
            log.info("project folders: read %d dependency file(s), found %d libraries", found.get("files", 0), len(found.get("items", [])))
        return found
    except Exception:  # noqa: BLE001 - a bonus, like hardware
        log.exception("dependency-file scan crashed; continuing without project dependencies")
        return {"items": [], "files": 0, "truncated": False, "skipped": 0}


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
    run.add_argument(
        "--scan-path", action="append", default=None, metavar="FOLDER",
        help="with --dry-run: look for dependency files in this folder instead of the saved ones (can be repeated)",
    )  # fmt: skip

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

    scan = sub.add_parser("scan-paths", help="choose the project folders whose dependency files VRAS may read (off by default)")
    scan.add_argument("action", choices=["add", "remove", "list", "clear"])
    scan.add_argument("folders", nargs="*", help="project folder(s), the full path")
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
    config_checks: ConfigCollector | None = None,
) -> int:
    packages = run_collectors(collectors)
    if not packages:
        log.error("No packages collected; nothing to upload.")
        return 2
    system = run_hardware(hardware)
    pending = run_updates(updates, force=args.dry_run or getattr(args, "force_updates", False))
    hardening = run_config(config_checks)
    if args.dry_run:
        paths = getattr(args, "scan_path", None)
        if paths is None:
            try:
                paths = config.load().scan_paths
            except config.ConfigError:
                paths = []
        out: dict = {"packages": [p.to_dict() for p in packages]}
        if system:
            out["system"] = system
        if pending is not None:
            out["updates"] = pending
        if hardening is not None:
            out["config"] = hardening
        if paths:
            out["projects"] = run_projects(paths)
        print(json.dumps(out, indent=2))
        return 0
    cfg = config.load()
    resp = client.submit_inventory(
        cfg, packages, system=system, updates=pending,
        projects=run_projects(cfg.scan_paths),
        config=hardening,
        jobs_enabled=cfg.jobs_enabled if jobs is not None else None,
        job_level=JOB_LEVEL if jobs is not None else None,
        reboot_enabled=(cfg.allow_reboot and cfg.jobs_enabled) if jobs is not None else None,
    )  # fmt: skip
    log.info("Uploaded %d packages (snapshot %s)", len(packages), resp.get("snapshot_id", "?"))
    return 0


def _scan_paths(args) -> int:
    cfg = config.load()
    if args.action == "list":
        if not cfg.scan_paths:
            print("No project folders are chosen. VRAS reads no dependency files on this machine.")
        for p in cfg.scan_paths:
            print(p)
        return 0
    if not depfiles.is_privileged():
        log.error("Run this as root (sudo) or from an elevated Administrator prompt: it changes the agent's configuration.")
        return 1
    if args.action == "clear":
        cfg.scan_paths = []
    elif not args.folders:
        log.error("Name at least one project folder, for example: vras-agent scan-paths add /srv/app")
        return 1
    elif args.action == "add":
        for raw in args.folders:
            try:
                folder = str(depfiles.check_path(raw))
            except ValueError as exc:
                log.error("%s", exc)
                return 1
            if folder not in cfg.scan_paths:
                if len(cfg.scan_paths) >= depfiles.MAX_PATHS:
                    log.error("At most %d project folders can be chosen.", depfiles.MAX_PATHS)
                    return 1
                cfg.scan_paths.append(folder)
    else:  # remove
        keep = {os.path.normcase(str(Path(f).expanduser())) for f in args.folders}
        keep |= {os.path.normcase(str(Path(f).expanduser().resolve())) for f in args.folders}
        cfg.scan_paths = [p for p in cfg.scan_paths if os.path.normcase(p) not in keep]
    config.save(cfg)
    if cfg.scan_paths:
        log.info("VRAS may read these dependency files (requirements.txt, package-lock.json, go.sum, pom.xml and a few more) in:")
        for p in cfg.scan_paths:
            log.info("  %s", p)
        log.info("The next report (within the hour) includes them. 'vras-agent run --dry-run' shows exactly what would be sent.")
    else:
        log.info("No project folders are chosen. The next report tells the server to forget this machine's project dependencies.")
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
    args, collectors, hardware, updates, jobs: jobs_mod.JobsSupport | None, config_checks=None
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
        return _run(argparse.Namespace(dry_run=False, force_updates=True), collectors, hardware, updates, jobs, config_checks)
    return 0


def _log_to_file(path: Path) -> None:
    """The Windows job checker runs as a hidden scheduled task, so nothing it prints is seen: keep a small log of it
    (two files of at most 200 KB, only job ids, package names and outcomes) so a stuck job can be explained."""
    try:
        from logging.handlers import RotatingFileHandler

        handler = RotatingFileHandler(path, maxBytes=200_000, backupCount=1, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logging.getLogger().addHandler(handler)
    except OSError:
        pass  # a log that cannot be written must never stop a job


def main(
    collectors: Sequence[Collector],
    os_type: str,
    os_version_fn: Callable[[], str],
    argv: Sequence[str] | None = None,
    hardware: HardwareCollector | None = None,
    updates: UpdatesCollector | None = None,
    jobs: jobs_mod.JobsSupport | None = None,
    config_checks: ConfigCollector | None = None,
) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    if args.command == "jobs" and os_type == "windows":
        _log_to_file(config.default_path().with_name("jobs.log"))
    try:
        if args.command == "register":
            return _register(args, os_type, os_version_fn)
        if args.command == "allow-jobs":
            return _allow_jobs(args, jobs, os_type)
        if args.command == "scan-paths":
            return _scan_paths(args)
        if args.command == "jobs":
            return _jobs(args, collectors, hardware, updates, jobs, config_checks)
        return _run(args, collectors, hardware, updates, jobs, config_checks)
    except client.AuthError as exc:
        log.error("Server rejected our credentials: %s", exc)
        return 3
    except (client.ServerError, config.ConfigError, ValueError) as exc:
        log.error("%s", exc)
        return 1
