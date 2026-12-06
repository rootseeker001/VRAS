"""Shared storage for distro fix rows (see app/services/distro.py)."""

import json
from dataclasses import dataclass
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.services.matcher import PackageRef, candidates_for


@dataclass(frozen=True)
class FixRow:
    distro: str
    source_package: str
    cve_id: str
    fixes: str  # "bookworm=1.2-3|trixie=0"


# A distro publishes fixes for every package and CVE it has ever shipped (Ubuntu alone: ~90,000 rows
# per year, mostly kernel variants and libraries NVD never names). Only a row whose CVE NVD lists
# under a product name our matcher would try for that source package can ever change a finding.
# Storing just those keeps the table to a few thousand rows, which matters on a 500 MB database.
_INSERT = text(
    """
    INSERT INTO distro_fixes (distro, source_package, cve_id, fixes)
    SELECT x.distro, x.source_package, x.cve_id, x.fixes
    FROM jsonb_to_recordset(CAST(:payload AS jsonb)) AS x(
        distro text, source_package text, cve_id text, fixes text, products text[])
    WHERE EXISTS (SELECT 1 FROM cpe_matches m
                  WHERE m.cve_id = x.cve_id AND m.cpe_product = ANY(x.products))
    ON CONFLICT (distro, source_package, cve_id) DO UPDATE SET fixes = EXCLUDED.fixes
    """
)


def nvd_products_for(source_package: str, install_source: str = "dpkg") -> list[str]:
    """The NVD product names the matcher would look up for a distro source package (or an rpm's root name)."""
    probe = PackageRef(uuid4(), source_package, "0", install_source)
    return sorted({c.product for c in candidates_for(probe)})


async def replace_distro_fixes(conn: AsyncConnection, distro: str, rows: list[FixRow]) -> int:
    """Swap in a fresh copy of one distro's data (so fixes that were withdrawn disappear).
    Call inside a transaction. Returns how many rows ended up stored."""
    await conn.execute(text("DELETE FROM distro_fixes WHERE distro = :d"), {"d": distro})
    install_source = "rpm" if distro == "rhel" else "dpkg"
    products: dict[str, list[str]] = {}
    for i in range(0, len(rows), 20000):
        payload = []
        for r in rows[i : i + 20000]:
            prods = products.setdefault(r.source_package, nvd_products_for(r.source_package, install_source))
            if prods:  # e.g. a one-letter or generic name the matcher refuses to look up
                payload.append({"distro": r.distro, "source_package": r.source_package, "cve_id": r.cve_id,
                                "fixes": r.fixes, "products": prods})  # fmt: skip
        if payload:
            await conn.execute(_INSERT, {"payload": json.dumps(payload)})
    return (
        await conn.execute(text("SELECT count(*) FROM distro_fixes WHERE distro = :d"), {"d": distro})
    ).scalar_one()
