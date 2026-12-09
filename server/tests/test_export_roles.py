"""Downloads and exports need the analyst role (9o): a viewer can read the screens but not take the data away."""

import pytest

from tests.helpers import add_member, onboard
from tests.test_api_keys import make_key, use
from tests.test_groups import call
from tests.test_saved_reports import body

# every route that hands a file (or the rows of one) to the caller, and is not already analyst or admin only
EXPORTS = [
    "/software/export",
    "/reports/remediation/export",
    "/reports/download?report_type=machines",
    "/config/export.csv",
]


@pytest.mark.parametrize("path", EXPORTS)
async def test_a_viewer_cannot_export_but_an_analyst_can(client, db, path):
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    analyst = await add_member(db, admin.org_id, "analyst", "a@example.com")
    denied = await client.get(f"/api/v1{path}", headers=viewer.h)
    assert denied.status_code == 403 and denied.json()["code"] == "FORBIDDEN", path
    assert "analyst" in denied.json()["detail"]
    assert (await client.get(f"/api/v1{path}", headers=analyst.h)).status_code == 200, path
    assert (await client.get(f"/api/v1{path}", headers=admin.h)).status_code == 200, path


async def test_a_saved_report_download_needs_an_analyst(client, db):
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    analyst = await add_member(db, admin.org_id, "analyst", "a@example.com")
    made = await call(client, admin, "POST", "/saved-reports", 201, json=body())
    path = f"/saved-reports/{made['id']}/download"
    await call(client, viewer, "GET", path, 403)
    resp = await client.get(f"/api/v1{path}", headers=analyst.h)
    assert resp.status_code == 200, resp.text
    # reading the list of saved reports stays open: it is a screen, not a file
    await call(client, viewer, "GET", "/saved-reports", 200)


@pytest.mark.parametrize("path", EXPORTS[:3])
async def test_a_read_only_api_key_still_reaches_the_export_routes_it_was_given(client, db, path):
    admin = await onboard(client)
    key = (await make_key(client, admin))["key"]
    assert (await use(client, key, path)).status_code == 200, path


async def test_the_screens_a_viewer_reads_still_work(client, db):
    admin = await onboard(client)
    viewer = await add_member(db, admin.org_id, "viewer", "v@example.com")
    for path in ("/dashboard/summary", "/risks", "/actions", "/machines", "/software", "/sla", "/reports/remediation"):
        assert (await client.get(f"/api/v1{path}", headers=viewer.h)).status_code == 200, path
