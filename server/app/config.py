"""Settings loaded from environment variables / a local .env file."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    app_env: str = "development"
    cors_origins: str = "http://localhost:5173"
    # Where people open the dashboard; used in invitation and digest e-mails.
    dashboard_url: str = "http://localhost:5173"
    # Per-IP throttles (see app/ratelimit.py). Failed logins: 30 per 5 minutes. Registrations: 60 per 10 minutes.
    rate_limit_fail_max: int = 30
    rate_limit_fail_window: int = 300
    rate_limit_register_max: int = 60
    rate_limit_register_window: int = 600

    # Database and auth
    database_url: str = ""
    db_use_null_pool: bool = False  # tests use this so connections never cross event loops
    supabase_url: str = ""
    supabase_jwt_secret: str = ""  # only for legacy HS256 projects

    # Org invite tokens
    org_token_ttl_hours: int = 24

    # Feeds
    nvd_api_key: str = ""
    nvd_min_year: int = 2023
    db_size_limit_mb: int = 480  # feed syncs stop before the 500 MB free tier fills up; 0 = no limit
    history_keep_days: int = 400  # closed findings older than this are removed from finding_history; 0 = keep forever
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    epss_urls: str = (
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz,"
        "https://epss.cyentia.com/epss_scores-current.csv.gz"
    )
    epss_keep_days: int = 1
    exploitdb_url: str = (
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    )

    kev_urls: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json,"
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
    )
    debian_tracker_url: str = "https://security-tracker.debian.org/tracker/data/json"
    # A checkout of github.com/canonical/ubuntu-security-notices (the daily workflow creates one)
    ubuntu_osv_dir: str = ""
    # A folder holding OSV.dev's AlmaLinux and Rocky Linux exports (AlmaLinux.zip, Rocky_Linux.zip); the workflow downloads them
    rhel_osv_dir: str = ""

    # Job channel (item 13): base64 of a 32-byte Ed25519 seed. Make one with `python -m app.cli gen-job-key`.
    # Empty = jobs are switched off (creating one answers 503).
    job_signing_key: str = ""
    job_valid_hours: int = 2  # an approved job must be picked up within this time or it expires
    job_approval_hours: int = 24  # a request nobody approves expires after this
    jobs_keep_days: int = 180

    # Insurer evidence packs (9g): base64 of a 32-byte Ed25519 seed, kept apart from the job key so rotating one never
    # breaks the other. Make one with `python -m app.cli gen-evidence-key`. Empty = packs can be viewed but not downloaded.
    evidence_signing_key: str = ""

    # Tickets (9b): base64 of 32 random bytes that encrypts the GitHub / Jira tokens saved for "create the ticket for me".
    # Make one with `python -m app.cli gen-secrets-key`. Empty = those two options are switched off (503).
    secrets_key: str = ""

    # Risk score: cvss*w_cvss + epss*w_epss + (exploit ? w_exploit : 0), capped at 100
    w_cvss: float = 7.0
    w_epss: float = 200.0
    w_exploit: float = 10.0
    sev_critical: float = 80.0
    sev_high: float = 60.0
    sev_medium: float = 30.0

    # Alerts
    # E-mail can leave through plain SMTP (Gmail, Brevo, Zoho...) or through Resend's API.
    # SMTP wins when SMTP_HOST is set. Without either, nothing is sent (alerts are still recorded).
    smtp_host: str = ""
    smtp_port: int = 587  # 587 = STARTTLS, 465 = implicit TLS
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""  # e.g. "VRAS <vras.notifications@gmail.com>"; defaults to the SMTP user
    resend_api_key: str = ""
    alert_from_email: str = "VRAS Alerts <onboarding@resend.dev>"

    # Billing (Paddle). Leave PADDLE_API_KEY empty to run without billing: plans are then set by hand in the owner console.
    paddle_env: str = "sandbox"  # "sandbox" for testing with fake cards, "live" for real money
    paddle_api_key: str = ""  # server-side key (pdl_...): never goes to the browser
    paddle_webhook_secret: str = ""  # per-destination secret (pdl_ntfset_...), verifies webhook signatures
    paddle_client_token: str = ""  # public client-side token (test_... / live_...) used by Paddle.js
    paddle_price_pro_monthly: str = ""  # price ids (pri_...) created in the Paddle dashboard
    paddle_price_pro_yearly: str = ""
    webhook_tolerance_seconds: int = 300
    plan_free_machines: int = 5
    plan_pro_machines: int = 50

    # Background jobs
    celery_enabled: bool = False
    redis_url: str = "redis://localhost:6379/0"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def kev_url_list(self) -> list[str]:
        return [u.strip() for u in self.kev_urls.split(",") if u.strip()]

    @property
    def epss_url_list(self) -> list[str]:
        return [u.strip() for u in self.epss_urls.split(",") if u.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
