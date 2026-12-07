"""Where the agent stores its identity (server URL, agent id, agent token).

The agent token is a credential: anyone who can read it can submit
inventory as this machine. The file is created with 0600 permissions on
POSIX; install.ps1 locks the folder down with icacls on Windows.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path


class ConfigError(Exception):
    pass


@dataclass
class AgentConfig:
    server_url: str
    agent_id: str
    agent_token: str
    allow_insecure: bool = False
    # Update-now jobs (agent 0.6.0): off unless the machine's owner ran 'allow-jobs', which pins the server's
    # signing key here. Both are needed before the agent will even ask for a job.
    jobs_enabled: bool = False
    job_public_key: str = ""
    # Also set by the owner ("allow-jobs --allow-reboot"): an approved job may restart this machine after an update that
    # needs it. Off unless asked for, and cleared whenever allow-jobs is run without the flag.
    allow_reboot: bool = False
    # Also set by the owner ("allow-jobs --allow-scripts", agent 0.10.0): an approved job may run a saved script on this
    # machine. A separate switch because a script can do anything. Cleared whenever allow-jobs is run without the flag.
    allow_scripts: bool = False
    # Folders of the owner's own projects whose dependency files may be read (agent 0.13.0, 'vras-agent scan-paths add').
    # Empty unless the owner chose some; nothing outside these folders is ever looked at.
    scan_paths: list[str] = field(default_factory=list)


def default_path() -> Path:
    override = os.environ.get("VRAS_CONFIG")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "vras" / "agent.json"
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return Path("/etc/vras/agent.json")
    return Path.home() / ".vras" / "agent.json"


def save(cfg: AgentConfig, path: Path | None = None) -> Path:
    path = path or default_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(asdict(cfg), f, indent=2)
    os.replace(tmp, path)
    return path


def load(path: Path | None = None) -> AgentConfig:
    path = path or default_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(
            f"No agent config at {path}. Run 'vras-agent register' first."
        ) from None
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Could not read agent config at {path}: {exc}") from exc
    try:
        return AgentConfig(
            server_url=data["server_url"],
            agent_id=data["agent_id"],
            agent_token=data["agent_token"],
            allow_insecure=bool(data.get("allow_insecure", False)),
            jobs_enabled=bool(data.get("jobs_enabled", False)),
            job_public_key=str(data.get("job_public_key", "")),
            allow_reboot=bool(data.get("allow_reboot", False)),
            allow_scripts=bool(data.get("allow_scripts", False)),
            scan_paths=[p for p in data.get("scan_paths", []) if isinstance(p, str)][:20],
        )
    except KeyError as exc:
        raise ConfigError(f"Agent config at {path} is missing {exc}") from exc
