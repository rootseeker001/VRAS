"""Command-line interface shared by the Linux and Windows agents.

    vras-agent register --server https://api.example.com/api/v1   (token via VRAS_ORG_TOKEN)
    vras-agent run                  collect + upload (what the timer/task calls)
    vras-agent run --dry-run        collect and print JSON, upload nothing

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

from agent.shared import client, config
from agent.shared.models import Package, clean
from agent.shared.pending import UpdatesInfo
from agent.shared.sysinfo import SystemInfo
from agent.shared.version import __version__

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
) -> int:
    packages = run_collectors(collectors)
    if not packages:
        log.error("No packages collected; nothing to upload.")
        return 2
    system = run_hardware(hardware)
    pending = run_updates(updates, force=args.dry_run)
    if args.dry_run:
        out: dict = {"packages": [p.to_dict() for p in packages]}
        if system:
            out["system"] = system
        if pending is not None:
            out["updates"] = pending
        print(json.dumps(out, indent=2))
        return 0
    cfg = config.load()
    resp = client.submit_inventory(cfg, packages, system=system, updates=pending)
    log.info("Uploaded %d packages (snapshot %s)", len(packages), resp.get("snapshot_id", "?"))
    return 0


def main(
    collectors: Sequence[Collector],
    os_type: str,
    os_version_fn: Callable[[], str],
    argv: Sequence[str] | None = None,
    hardware: HardwareCollector | None = None,
    updates: UpdatesCollector | None = None,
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
        return _run(args, collectors, hardware, updates)
    except client.AuthError as exc:
        log.error("Server rejected our credentials: %s", exc)
        return 3
    except (client.ServerError, config.ConfigError, ValueError) as exc:
        log.error("%s", exc)
        return 1
