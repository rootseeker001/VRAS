"""Small building blocks the API tests share."""

import json
import uuid
from datetime import date
from pathlib import Path

from sqlalchemy import text

from app.services.feeds import epss, exploitdb, nvd
from tests.conftest import auth, make_jwt

FIXTURES = Path(__file__).parent / "fixtures"
NVD_SAMPLE = json.loads((FIXTURES / "nvd_sample.json").read_text())


async def seed_threat_data(engine, *, with_epss=True, with_exploits=True):
    """Load the fixture CVEs (Log4Shell, an old vim CVE, ...) + EPSS + ExploitDB into the DB."""
    cves = [p for v in NVD_SAMPLE["vulnerabilities"] if (p := nvd.parse_vulnerability(v))]
    async with engine.begin() as conn:
        await nvd.store_cves(conn, cves)
        if with_epss:
            _, rows = epss.parse_epss_csv((FIXTURES / "epss_sample.csv").read_text())
            await epss.store_epss(conn, date.today(), rows, keep_days=1)
        if with_exploits:
            refs = exploitdb.parse_exploitdb_csv((FIXTURES / "exploitdb_sample.csv").read_text())
            await exploitdb.store_exploits(conn, refs)


class User:
    """A dashboard user: a login token plus the org they belong to."""

    def __init__(self, user_id: uuid.UUID | None = None, org_id: str | None = None, email: str = "admin@example.com", **claims):
        self.id = user_id or uuid.uuid4()
        self.org_id = org_id
        self.email = email
        self.token = make_jwt(self.id, email=email, **claims)

    @property
    def h(self) -> dict:
        return auth(self.token)


async def onboard(client, name="Acme Corp") -> User:
    """A new user signs in and creates their organization (becoming its admin)."""
    user = User()
    resp = await client.post("/api/v1/orgs", json={"name": name}, headers=user.h)
    assert resp.status_code == 201, resp.text
    user.org_id = resp.json()["id"]
    return user


async def add_member(engine, org_id: str, role: str, email: str | None = None) -> User:
    user = User(org_id=org_id)
    async with engine.begin() as conn:
        await conn.execute(
            text("INSERT INTO org_members (org_id, user_id, role, email) VALUES (:o, :u, :r, :e)"),
            {"o": org_id, "u": user.id, "r": role, "e": email},
        )
    return user


async def register_machine(
    client, admin: User, hostname="web-01", os_type="linux", os_version="Ubuntu 22.04"
) -> dict:
    """Admin creates an invite token; the machine exchanges it for an agent token."""
    tok = await client.post("/api/v1/org/tokens", headers=admin.h)
    assert tok.status_code == 201, tok.text
    reg = await client.post(
        "/api/v1/agents/register",
        json={"org_token": tok.json()["org_token"], "hostname": hostname, "os_type": os_type,
              "os_version": os_version, "ip_address": "10.0.1.42"},
    )  # fmt: skip
    assert reg.status_code == 201, reg.text
    body = reg.json()
    body["h"] = auth(body["agent_token"])
    return body


def pkg(name, version, source="dpkg", **extra):
    return {"name": name, "version": version, "install_source": source, **extra}


async def submit(client, agent: dict, packages: list[dict]):
    resp = await client.post("/api/v1/inventory", json={"packages": packages}, headers=agent["h"])
    assert resp.status_code == 202, resp.text
    return resp.json()
