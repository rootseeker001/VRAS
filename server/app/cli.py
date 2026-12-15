"""Command line for jobs that run outside the web server.

    python -m app.cli sync nvd [--full]    # CVE data (first run: everything since NVD_MIN_YEAR)
    python -m app.cli sync epss            # exploit-probability scores
    python -m app.cli sync exploitdb       # public-exploit flags (ExploitDB)
    python -m app.cli sync kev             # CISA known-exploited CVEs (also public-exploit flags)
    python -m app.cli sync debian          # Debian security tracker (which releases already fixed what)
    python -m app.cli sync ubuntu          # Ubuntu fixes; needs UBUNTU_OSV_DIR (a checkout of canonical/ubuntu-security-notices)
    python -m app.cli sync rhel            # Red Hat family fixes (RHEL, Alma, Rocky); needs RHEL_OSV_DIR (the OSV AlmaLinux and Rocky Linux zips)
    python -m app.cli sync all             # everything above in the right order, then rescore
    python -m app.cli rescore              # re-run matching for every machine
    python -m app.cli digest               # e-mail each organization's admins their weekly summary
    python -m app.cli check-stale          # webhook alert for machines that stopped reporting (daily)
    python -m app.cli exploit-watch        # tell webhooks about CVEs that entered CISA's list or whose EPSS jumped (daily, after the sync)
    python -m app.cli osv-sync             # ask OSV.dev about every Python package version in use, forget old answers (daily, after the sync)
    python -m app.cli send-reports         # e-mail the saved reports that are due today (daily)

Needs DATABASE_URL (see server/.env.example). Scheduled daily by
.github/workflows/sync-feeds.yml.
"""

import argparse
import asyncio
import logging
import sys

import httpx

from app.config import get_settings
from app.db import make_engine
from app.services import sync
from app.services.history import prune_history
from app.services.pipeline import rescore_all, rescore_language_machines


async def _run(args: argparse.Namespace) -> int:
    settings = get_settings()
    engine = make_engine(null_pool=True)
    try:
        if args.command == "digest":
            from app.services.digest import send_weekly_digests

            print(f"sent {await send_weekly_digests(engine, settings)} weekly summary e-mail(s)")
            return 0
        if args.command == "send-reports":
            from app.services.report_schedules import send_due_reports

            sent, failed = await send_due_reports(engine, settings)
            print(f"sent {sent} scheduled report(s), {failed} failed")
            return 1 if failed else 0
        if args.command == "check-stale":
            from app.services.webhooks import notify_stale_machines

            print(f"announced {await notify_stale_machines(engine, settings)} silent machine(s)")
            return 0
        if args.command == "exploit-watch":
            from app.services.exploit_watch import run as run_exploit_watch

            found, sent = await run_exploit_watch(engine, settings)
            print(f"exploit watch: {found} event(s), {sent} message(s) delivered")
            return 0
        if args.command == "osv-sync":
            from app.services import osv

            async with engine.begin() as conn:
                targets = await osv.versions_in_use(conn)
            async with engine.begin() as conn:
                res = await osv.check_versions(conn, targets)
                refreshed = await osv.refresh_old_vulns(conn)
                pruned = await osv.prune(conn)
            rescored = await rescore_language_machines(engine, settings)
            print(
                f"osv: asked about {res.asked} package version(s), {res.recorded} answered "
                f"({res.with_advisories} with advisories), {res.skipped} left for next time; "
                f"{res.advisories_fetched} new and {refreshed} refreshed advisory record(s); {pruned} old row(s) dropped; {rescored} machine(s) re-scored with it"
            )
            return 0
        if args.command == "rescore":
            print(f"rescored {await rescore_all(engine, settings)} machine(s)")
            return 0
        async with httpx.AsyncClient(headers={"User-Agent": "vras-sync/0.1"}) as client:
            if args.feed in ("nvd", "all"):
                print("nvd:", await sync.sync_nvd(engine, settings, client, full=args.full), "CVEs")
                await sync.vacuum_feed_tables(engine)
            if args.feed in ("epss", "all"):
                print("epss:", await sync.sync_epss(engine, settings, client), "scores")
            if args.feed in ("exploitdb", "all"):
                print("exploitdb:", await sync.sync_exploitdb(engine, settings, client), "references")
            if args.feed in ("kev", "all"):
                print("kev:", await sync.sync_kev(engine, settings, client), "tracked CVEs known to be exploited")
            if args.feed in ("debian", "all"):
                print("debian:", await sync.sync_debian(engine, settings, client), "fix records")
            if args.feed in ("ubuntu", "all"):
                if settings.ubuntu_osv_dir:
                    print("ubuntu:", await sync.sync_ubuntu(engine, settings), "fix records")
                elif args.feed == "ubuntu":
                    print("UBUNTU_OSV_DIR is not set (see server/.env.example)", file=sys.stderr)
                    return 2
                else:
                    print("ubuntu: skipped (UBUNTU_OSV_DIR not set)")
            if args.feed in ("rhel", "all"):
                if settings.rhel_osv_dir:
                    print("rhel:", await sync.sync_rhel(engine, settings), "fix records")
                elif args.feed == "rhel":
                    print("RHEL_OSV_DIR is not set (see server/.env.example)", file=sys.stderr)
                    return 2
                else:
                    print("rhel: skipped (RHEL_OSV_DIR not set)")
        if args.feed == "all":
            print(f"rescored {await rescore_all(engine, settings)} machine(s)")
            print(f"pruned {await prune_history(engine, settings)} old history row(s)")
            from app.services.agent_jobs import prune as prune_jobs

            async with engine.begin() as conn:
                print(f"pruned {await prune_jobs(conn, settings.jobs_keep_days)} old job(s)")
        return 0
    finally:
        await engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sync", help="download threat-intel feeds")
    s.add_argument("feed", choices=["nvd", "epss", "exploitdb", "kev", "debian", "ubuntu", "rhel", "all"])
    s.add_argument("--full", action="store_true", help="re-download all CVEs, not just changes")
    sub.add_parser("rescore", help="recompute findings for every machine")
    sub.add_parser("gen-job-key", help="make a signing key for update-now jobs (JOB_SIGNING_KEY)")
    sub.add_parser("gen-evidence-key", help="make a key that signs insurer evidence packs (EVIDENCE_SIGNING_KEY)")
    sub.add_parser("gen-secrets-key", help="make a key that encrypts saved GitHub/Jira tokens (SECRETS_KEY)")
    sub.add_parser("exploit-watch", help="send webhook alerts for CVEs that became more dangerous")
    sub.add_parser("osv-sync", help="check Python package versions against OSV.dev")
    sub.add_parser("check-stale", help="send webhook alerts for machines that stopped reporting")
    sub.add_parser("send-reports", help="e-mail the saved reports that are due today")
    sub.add_parser("digest", help="e-mail each organization's admins a weekly summary")
    args = parser.parse_args(argv)
    if args.command == "gen-job-key":
        from app.services.signing import generate

        seed, public = generate()
        print("Set this on the VRAS API (Render > Environment) as JOB_SIGNING_KEY. Keep it secret; do not commit it:")
        print(f"  JOB_SIGNING_KEY={seed}")
        print(f"(matching public key, which agents pin: {public})")
        return 0
    if args.command == "gen-evidence-key":
        from app.services.signing import generate

        seed, public = generate()
        print("Set this on the VRAS API (Render > Environment) as EVIDENCE_SIGNING_KEY. Keep it secret; do not commit it.")
        print("Packs signed with an old key stay checkable offline with the public key printed on them, but the VRAS verify page only accepts the current key:")
        print(f"  EVIDENCE_SIGNING_KEY={seed}")
        print(f"(matching public key, which insurers can use to check a pack: {public})")
        return 0
    if args.command == "gen-secrets-key":
        from app.services.secrets_box import generate

        print("Set this on the VRAS API (Render > Environment) as SECRETS_KEY. Keep it secret; do not commit it.")
        print("If you lose or change it, saved GitHub/Jira tokens stop working and must be added again:")
        print(f"  SECRETS_KEY={generate()}")
        return 0
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    return asyncio.run(_run(args))


if __name__ == "__main__":
    sys.exit(main())
