"""Request and response shapes (the contract in docs/api.yaml)."""

from datetime import date, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field, IPvAnyAddress, StringConstraints, field_validator, model_validator

Text255 = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RiskStatus = Literal["open", "acknowledged", "resolved", "false_positive"]
InstallSource = Literal["dpkg", "rpm", "pip", "npm", "wmi", "registry", "manual", "brew", "app"]


# ---- agents ----


class AgentRegisterRequest(BaseModel):
    org_token: str = Field(min_length=10, max_length=200)
    hostname: Text255
    os_type: Literal["linux", "windows", "macos"]
    os_version: str | None = Field(default=None, max_length=255)
    ip_address: IPvAnyAddress | None = None


class AgentRegisterResponse(BaseModel):
    agent_id: UUID
    agent_token: str
    registered_at: datetime


class PackageIn(BaseModel):
    name: Text255
    version: Text255
    vendor: str | None = Field(default=None, max_length=255)
    source_package: str | None = Field(default=None, max_length=255)
    source_version: str | None = Field(default=None, max_length=255)
    install_source: InstallSource = "manual"


class ProjectItemIn(BaseModel):
    ecosystem: Literal["PyPI", "npm", "Go", "Maven", "crates.io"]
    name: str = Field(min_length=1, max_length=214, pattern=r"^@?[A-Za-z0-9][A-Za-z0-9._@/:+~-]*$")
    version: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._+!~-]*$")
    folder: str = Field(default="", max_length=300)


class ProjectsIn(BaseModel):
    """What the agent read from the project folders its owner chose (agent 0.13.0). An empty list is a real answer."""

    items: list[ProjectItemIn] = Field(default_factory=list, max_length=3000)
    files: int = Field(default=0, ge=0, le=1_000_000)
    truncated: bool = False
    skipped: int = Field(default=0, ge=0, le=1_000_000)


class ConfigCheckIn(BaseModel):
    """One configuration check verdict from the agent (0.14.0). The wording lives on the server; only the id travels."""

    id: str = Field(pattern=r"^(lin|win|mac)\.[a-z0-9_]{2,40}$")
    status: Literal["pass", "fail", "unknown", "na"]
    detail: str = Field(default="", max_length=200)


class ConfigIn(BaseModel):
    checks: list[ConfigCheckIn] = Field(default_factory=list, max_length=60)


class InventorySubmitRequest(BaseModel):
    packages: list[PackageIn] = Field(min_length=1, max_length=10000)
    collected_at: datetime | None = None
    system: "SystemInfoIn | None" = None  # hardware and OS details; agents before 0.3.0 do not send it
    updates: "UpdatesIn | None" = None  # waiting updates; agents before 0.4.0 do not send it
    jobs_enabled: bool | None = None  # the machine owner opted in to update-now jobs; agents before 0.6.0 do not send it
    job_level: int | None = Field(default=None, ge=1, le=9)  # 2 = understands windows, restarts and retries (0.8.0)
    reboot_enabled: bool | None = None  # the owner allowed update jobs to restart the machine (0.8.0)
    projects: ProjectsIn | None = None  # libraries in chosen project folders; agents before 0.13.0 do not send it
    config: ConfigIn | None = None  # read-only configuration checks; agents before 0.14.0 do not send it


class InventorySubmitResponse(BaseModel):
    snapshot_id: UUID
    packages_received: int
    message: str


# ---- dashboard ----


class RiskScoreOut(BaseModel):
    id: UUID
    cve_id: str
    cve_description: str
    package_name: str
    package_version: str
    agent_id: UUID
    hostname: str
    cvss_score: float | None
    epss_score: float | None
    has_exploit: bool
    final_score: float
    severity_label: Severity
    status: RiskStatus
    resolved_at: datetime | None
    computed_at: datetime
    # How to fix it. All optional: older findings fill in on the next processing run.
    fixed_version: str | None = None  # first version that is not affected, when we know it
    fix_source: Literal["distro", "upstream"] | None = None  # distro = your release's exact package version
    fix_command: str | None = None  # a copy-paste hint for this OS and package type
    advisory_url: str | None = None  # the most useful NVD reference (vendor advisory or patch first)


class RisksListResponse(BaseModel):
    items: list[RiskScoreOut]
    total: int
    page: int
    page_size: int


class SoftwareItem(BaseModel):
    """One installed program in one version, across the organization's machines."""

    name: str
    version: str
    install_source: InstallSource
    vendor: str | None
    machine_count: int
    open_findings: int
    worst_severity: Severity | None  # of the open findings on this program, if any


class SoftwareListResponse(BaseModel):
    items: list[SoftwareItem]
    total: int
    page: int
    page_size: int


class SoftwareMachine(BaseModel):
    agent_id: UUID
    hostname: str
    os_type: str
    open_findings: int


class SoftwareMachinesResponse(BaseModel):
    machines: list[SoftwareMachine]


class SoftwareExportRow(BaseModel):
    hostname: str
    os_type: str
    name: str
    version: str
    vendor: str | None
    install_source: InstallSource
    source_package: str | None


class SoftwareExport(BaseModel):
    items: list[SoftwareExportRow]
    truncated: bool  # more rows matched than the limit


class ActionMachine(BaseModel):
    agent_id: UUID
    hostname: str


class ActionOut(BaseModel):
    """One update that clears a group of findings: a package in one version, on N machines."""

    key: str
    package_name: str
    installed_version: str
    install_source: str  # dpkg, rpm, pip, npm, brew, app, registry, wmi, manual
    os_type: str | None = None
    target_version: str | None  # None = nothing to update to yet (listed under "no fix")
    fix_source: Literal["distro", "upstream"] | None
    fix_command: str | None
    machine_count: int
    machines: list[ActionMachine]  # at most 25; machine_count is exact
    findings_cleared: int
    findings_remaining: int  # in the same package, but with no known fix (or only an upstream one)
    worst_severity: Severity
    top_score: float
    kev_count: int  # CVEs on CISA's known-exploited list that this action clears
    kev_due: date | None  # earliest CISA due date among them
    ransomware: bool
    risk_removed_pct: float
    cve_ids: list[str]


class GuideStep(BaseModel):
    text: str
    command: str | None = None  # built only from names that pass strict patterns; safe to copy


class GuideOut(BaseModel):
    """Plain-language help for one update, from VRAS's own rules (no AI service)."""

    headline: str
    risk: Literal["low", "medium", "high"]
    restart: Literal["none", "app", "service", "reboot"]
    restart_text: str
    family: str | None = None  # "Web server or proxy", "Operating system kernel" ... when the package is a known kind
    before: list[str]
    steps: list[GuideStep]
    could_break: list[str]
    verify: list[GuideStep]
    rollback: list[str]
    notes: list[str]


class ActionsResponse(BaseModel):
    actions: list[ActionOut]
    no_fix: list[ActionOut]
    open_findings: int
    top_actions_pct: float  # risk removed by doing the first top_actions_count actions
    top_actions_count: int


class RiskStatusUpdate(BaseModel):
    status: RiskStatus


class RiskSummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


GroupName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=40)]


class GroupRef(BaseModel):
    id: UUID
    name: str


class GroupOut(BaseModel):
    id: UUID
    name: str
    machine_count: int


class GroupCreate(BaseModel):
    name: GroupName


class GroupMembers(BaseModel):
    agent_ids: list[UUID] = Field(max_length=2000)


class MachineOut(BaseModel):
    agent_id: UUID
    hostname: str  # as reported by the machine
    display_name: str | None = None  # the admin's own name for it, if set
    os_families: list[str] = []  # e.g. ["linux", "debian_based", "kali"]: what the OS filter matches
    os_type: str
    os_version: str | None
    ip_address: str | None
    last_seen_at: datetime | None
    is_active: bool
    stale: bool = False  # not heard from for STALE_AFTER_HOURS: findings may be out of date
    groups: list[GroupRef] = []
    lifecycle: "Lifecycle | None" = None  # is the operating system still supported (None = cannot tell)
    updates: "UpdateSummary | None" = None  # waiting updates (None = this agent has not reported them)
    jobs_enabled: bool = False  # the machine owner opted in to "update now" jobs from the dashboard
    reboot_enabled: bool = False  # ... and allowed those jobs to restart it afterwards
    scripts_enabled: bool = False  # ... and separately allowed saved scripts to run on it (agent 0.10.0)
    risk_summary: RiskSummary


class MachineRename(BaseModel):
    display_name: str | None = Field(default=None, max_length=60)  # empty or null clears it


class MachinesResponse(BaseModel):
    items: list[MachineOut]
    total: int


class TopCve(BaseModel):
    cve_id: str
    description: str
    affected_machines: int
    final_score: float
    severity_label: Severity


class TrendPoint(BaseModel):
    date: date
    critical: int
    high: int


class DashboardSummary(BaseModel):
    total_machines: int
    active_machines: int
    stale_machines: int = 0
    open_risks: RiskSummary
    top_cves: list[TopCve]
    risk_trend: list[TrendPoint]


# ---- alerts ----


class AlertRuleCreate(BaseModel):
    name: Text255
    severity_threshold: Severity
    notify_email: list[EmailStr] = Field(min_length=1, max_length=20)


class AlertRuleOut(BaseModel):
    id: UUID
    name: str
    severity_threshold: Severity
    notify_email: list[str]
    is_active: bool
    created_at: datetime


class AlertRuleCreated(BaseModel):
    id: UUID
    message: str = "Alert rule created successfully"


class AlertEventOut(BaseModel):
    id: UUID
    cve_id: str
    hostname: str | None
    rule_name: str
    sent_at: datetime
    channels: list[str]


# ---- webhooks ----

WebhookName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)]
WebhookKind = Literal["slack", "teams", "discord", "generic"]


class WebhookCreate(BaseModel):
    name: WebhookName
    kind: WebhookKind
    url: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
    on_new_finding: bool = True
    severity_threshold: Severity = "CRITICAL"
    on_new_kev: bool = False
    on_machine_stale: bool = False
    on_exploit_watch: bool = False


class WebhookUpdate(BaseModel):
    is_active: bool


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    expires_in_days: Literal[30, 90, 180, 365] | None = None  # None = never expires

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        cleaned = _printable(v)
        if not cleaned:
            raise ValueError("a key needs a name")
        return cleaned


class ApiKeyOut(BaseModel):
    id: UUID
    name: str
    key_prefix: str  # the start of the key, to recognise it in the list; never enough to use it
    status: Literal["active", "expired", "revoked"]
    created_at: datetime
    created_by_email: str | None
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None


class ApiKeyCreated(ApiKeyOut):
    key: str  # the whole key: shown once, here, and never again


class WebhookOut(BaseModel):
    id: UUID
    name: str
    kind: WebhookKind
    url_masked: str  # the full address is a secret and is never sent back
    on_new_finding: bool
    severity_threshold: Severity
    on_new_kev: bool
    on_machine_stale: bool
    on_exploit_watch: bool
    is_active: bool
    created_at: datetime
    last_attempt_at: datetime | None = None
    last_ok_at: datetime | None = None
    last_error: str | None = None
    failures: int = 0


# ---- tickets (9b) ----

TicketKind = Literal["github_link", "webhook", "github_api", "jira_api"]


class TicketDestinationCreate(BaseModel):
    name: WebhookName
    kind: TicketKind
    repo: Annotated[str, StringConstraints(strip_whitespace=True, max_length=140)] | None = None  # github_link, github_api: owner/name
    url: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] | None = None  # webhook
    site: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] | None = None  # jira_api: your-team.atlassian.net
    project_key: Annotated[str, StringConstraints(strip_whitespace=True, max_length=20)] | None = None  # jira_api: e.g. SEC
    issue_type: Annotated[str, StringConstraints(strip_whitespace=True, max_length=40)] | None = None  # jira_api, default Task
    email: Annotated[str, StringConstraints(strip_whitespace=True, max_length=254)] | None = None  # jira_api: the account that owns the token
    token: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] | None = None  # github_api, jira_api; never returned


class TicketDestinationOut(BaseModel):
    id: UUID
    name: str
    kind: TicketKind
    target_label: str  # repository, masked webhook address, or Jira site and project
    created_at: datetime
    last_used_at: datetime | None = None
    last_ok_at: datetime | None = None
    last_error: str | None = None


class TicketDestinationsOut(BaseModel):
    destinations: list[TicketDestinationOut]
    tokens_available: bool  # False until the server has a SECRETS_KEY: github_api and jira_api cannot be added


class TicketTextOut(BaseModel):
    title: str
    body: str  # Markdown
    email_body: str  # plain text, short enough for a mailto: link


class TicketSend(BaseModel):
    destination_id: UUID
    group_id: UUID | None = None  # the machine group the Actions page was filtered to, so the ticket lists the same machines


class TicketResult(BaseModel):
    ok: bool
    detail: str
    open_url: str | None = None  # github_link: open this to finish the ticket on GitHub
    ticket_url: str | None = None  # github_api, jira_api: the new ticket
    ticket_ref: str | None = None  # "#123" or "SEC-45"


class ExploitWatchItem(BaseModel):
    cve_id: str
    kind: Literal["kev", "epss"]
    created_at: datetime
    epss_before: float | None = None
    epss_after: float | None = None
    due_date: date | None = None
    machines: int  # machines in your organization that have it open now
    package: str | None = None


class WebhookTestResult(BaseModel):
    ok: bool
    detail: str


# ---- organizations ----


class OrgCreate(BaseModel):
    name: Text255


class OrgOut(BaseModel):
    id: UUID
    name: str
    slug: str
    plan: str
    role: str
    via_partner: bool = False  # reached as staff of the MSP partner that manages it, not as a direct member
    partner_name: str | None = None  # the MSP partner that manages this organization, if any (its plan is theirs)


class PartnerRef(BaseModel):
    id: UUID
    name: str
    role: str
    machine_pool: int
    machines_used: int


class PendingInvite(BaseModel):
    id: UUID
    org_name: str
    role: str
    invited_by: str | None = None
    expires_at: datetime


class MeResponse(BaseModel):
    user_id: UUID
    email: str | None
    orgs: list[OrgOut]
    pending_invites: list[PendingInvite] = []
    is_platform_admin: bool = False
    partner: PartnerRef | None = None  # set when this person is staff of an MSP partner


# ---- team, organization settings, audit ----

Role = Literal["viewer", "analyst", "admin"]


class OrgDetail(BaseModel):
    id: UUID
    name: str
    slug: str
    plan: str
    max_agents: int
    machine_count: int
    member_count: int
    weekly_digest: bool
    created_at: datetime


class OrgUpdate(BaseModel):
    name: Text255 | None = None
    weekly_digest: bool | None = None


class MemberOut(BaseModel):
    user_id: UUID
    email: str | None
    role: Role
    joined_at: datetime
    is_you: bool = False


class MemberRoleUpdate(BaseModel):
    role: Role


class InviteCreate(BaseModel):
    email: EmailStr
    role: Role = "analyst"


class InviteOut(BaseModel):
    id: UUID
    email: str
    role: Role
    created_at: datetime
    expires_at: datetime
    email_sent: bool = False


class AuditEntry(BaseModel):
    id: int
    actor_email: str | None
    action: str
    target: str | None
    detail: dict | None
    created_at: datetime


class AuditResponse(BaseModel):
    items: list[AuditEntry]
    next_before: int | None = None


class OrgDelete(BaseModel):
    confirm_name: str


# ---- billing ----


class BillingPrice(BaseModel):
    interval: Literal["month", "year"]
    amount: str | None = None  # "29.00", read from Paddle so it can never drift from what checkout charges
    currency: str | None = None


class BillingOut(BaseModel):
    plan: str
    max_agents: int
    machine_count: int
    free_machines: int
    pro_machines: int
    status: str | None  # Paddle subscription status, null when never subscribed
    interval: str | None
    period_end: datetime | None
    cancel_at: datetime | None
    billing_enabled: bool  # checkout is available
    can_manage: bool  # the caller is an admin
    has_subscription: bool
    managed_by_owner: bool  # enterprise / hand-managed / partner client: no self-service checkout
    partner_name: str | None = None  # set when an MSP partner manages this organization
    partner_machines: int | None = None  # machines used across the partner's whole pool (max_agents is the pool size)
    environment: str
    client_token: str | None
    prices: list[BillingPrice]


class CheckoutRequest(BaseModel):
    interval: Literal["month", "year"] = "month"


class CheckoutOut(BaseModel):
    transaction_id: str
    environment: str
    client_token: str


class PortalOut(BaseModel):
    url: str


# ---- owner console ----


class AdminOrg(BaseModel):
    id: UUID
    name: str
    plan: str
    max_agents: int
    machine_count: int
    member_count: int
    open_critical: int
    admin_emails: list[str]
    last_seen_at: datetime | None
    created_at: datetime
    suspended: bool
    billing_status: str | None = None
    partner_id: UUID | None = None
    partner_name: str | None = None


class AdminOrgUpdate(BaseModel):
    plan: Literal["free", "pro", "enterprise"] | None = None
    max_agents: int | None = Field(default=None, ge=1, le=100000)
    suspended: bool | None = None


class AdminStats(BaseModel):
    orgs: int
    users: int
    machines: int
    open_critical: int
    suspended_orgs: int
    orgs_last_7_days: int


class OrgTokenCreated(BaseModel):
    org_token: str
    expires_at: datetime


# ---- Remediation deadlines (SLAs) and the evidence report ----

SlaDays = Annotated[int, Field(ge=1, le=730)]


class SlaPolicyIn(BaseModel):
    critical_days: SlaDays
    high_days: SlaDays
    medium_days: SlaDays
    low_days: SlaDays
    kev_days: SlaDays


class SlaPolicyOut(SlaPolicyIn):
    is_default: bool  # True while the organization has not set its own


class SlaCoverage(BaseModel):
    machines: int
    reporting: int  # sent a report in the last 48 hours
    silent: int


class SlaOpenSeverity(BaseModel):
    severity: str
    open: int
    breached: int
    oldest_days: float | None
    deadline_days: int


class SlaWorstFinding(BaseModel):
    cve_id: str
    hostname: str
    package: str
    severity: str
    kev: bool
    first_seen_at: datetime
    first_seen_estimated: bool
    due_at: datetime
    days_open: float | None
    deadline_days: int
    days_overdue: float | None


class SlaOpen(BaseModel):
    total: int
    breached: int
    already_open_at_start: int  # open findings whose first-seen time is only a lower bound
    by_severity: list[SlaOpenSeverity]
    worst: list[SlaWorstFinding]


class SlaClosedStats(BaseModel):
    total: int
    fixed: int
    resolved: int
    false_positive: int
    other: int  # no longer matches, or the machine was removed
    measured: int  # fixed or resolved with a known first-seen time
    within_deadline: int
    median_days: float | None
    p90_days: float | None


class SlaClosedSeverity(SlaClosedStats):
    severity: str


class SlaClosed(SlaClosedStats):
    by_severity: list[SlaClosedSeverity]


class SlaWeek(BaseModel):
    week: date
    opened: int
    closed: int


class RemediationReport(BaseModel):
    period_days: int
    policy: SlaPolicyOut
    coverage: SlaCoverage
    open: SlaOpen
    closed: SlaClosed
    weekly: list[SlaWeek]
    tracking_since: datetime | None


class RemediationExportRow(BaseModel):
    cve_id: str
    hostname: str
    package: str
    version: str | None
    severity: str
    kev: bool
    first_seen_at: datetime
    first_seen_estimated: bool
    closed_at: datetime | None
    closed_reason: str | None
    days_open: float | None
    deadline_days: int
    due_at: datetime
    verdict: str  # "on time" or "late"


class RemediationExport(BaseModel):
    items: list[RemediationExportRow]
    truncated: bool


# ---- Saved and scheduled reports ----

ReportType = Literal["vulnerabilities", "machines", "software", "remediation", "hardware", "updates"]
ReportFrequency = Literal["none", "daily", "weekly", "monthly"]


class SavedReportIn(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    report_type: ReportType
    group_id: UUID | None = None
    period_days: Annotated[int, Field(ge=7, le=400)] = 90  # used by the remediation report only
    frequency: ReportFrequency = "none"
    weekday: Annotated[int, Field(ge=0, le=6)] | None = None  # 0 = Monday
    day_of_month: Annotated[int, Field(ge=1, le=28)] | None = None
    recipients: list[EmailStr] = Field(default_factory=list, max_length=10)
    is_active: bool = True

    @model_validator(mode="after")
    def _consistent(self) -> "SavedReportIn":
        if (self.frequency == "weekly") != (self.weekday is not None):
            raise ValueError("Choose a weekday for a weekly report, and only for a weekly report")
        if (self.frequency == "monthly") != (self.day_of_month is not None):
            raise ValueError("Choose a day of the month for a monthly report, and only for a monthly report")
        if self.frequency != "none" and not self.recipients:
            raise ValueError("Add at least one recipient to e-mail a report on a schedule")
        return self


class SavedReportOut(BaseModel):
    id: UUID
    name: str
    report_type: ReportType
    group_id: UUID | None
    group_name: str | None
    period_days: int
    frequency: ReportFrequency
    weekday: int | None
    day_of_month: int | None
    recipients: list[str]
    is_active: bool
    created_at: datetime
    last_sent_on: date | None
    last_attempt_at: datetime | None
    last_error: str | None


class SavedReportSendResult(BaseModel):
    ok: bool
    detail: str


# ---- System and hardware details (agent 0.3.0 and later) ----

_MAC = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"


def _printable(v: str | None) -> str | None:
    """Text from a machine is untrusted: drop control characters, trim, and treat empty as missing."""
    if v is None:
        return None
    cleaned = "".join(ch for ch in v if ch.isprintable()).strip()
    return cleaned or None


class DiskIn(BaseModel):
    name: Annotated[str, StringConstraints(max_length=80)]
    total_gb: Annotated[float, Field(ge=0, le=100_000_000)]
    free_gb: Annotated[float, Field(ge=0, le=100_000_000)]

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _printable(v) or "?"


class SystemInfoIn(BaseModel):
    os_name: str | None = Field(default=None, max_length=120)
    os_build: str | None = Field(default=None, max_length=60)
    os_edition: str | None = Field(default=None, max_length=60)
    manufacturer: str | None = Field(default=None, max_length=120)
    model: str | None = Field(default=None, max_length=120)
    serial_number: str | None = Field(default=None, max_length=80)
    cpu_model: str | None = Field(default=None, max_length=160)
    cpu_cores: int | None = Field(default=None, ge=1, le=4096)
    ram_mb: int | None = Field(default=None, ge=1, le=16_000_000)
    disks: list[DiskIn] | None = Field(default=None, max_length=32)
    mac_addresses: list[Annotated[str, StringConstraints(pattern=_MAC)]] | None = Field(default=None, max_length=16)
    uptime_seconds: int | None = Field(default=None, ge=0, le=315_360_000)
    reboot_required: bool | None = None

    @field_validator("os_name", "os_build", "os_edition", "manufacturer", "model", "serial_number", "cpu_model")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return _printable(v)


class PendingUpdateIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    arch: str | None = Field(default=None, max_length=30)
    installed_version: str | None = Field(default=None, max_length=200)
    available_version: str = Field(min_length=1, max_length=200)
    security: bool = False
    repo: str | None = Field(default=None, max_length=120)
    # Windows Update only (manager "wua"): the update's title, Microsoft's severity label, the CVEs Microsoft says
    # it fixes, and whether it needs a restart.
    title: str | None = Field(default=None, max_length=300)
    severity: Literal["Critical", "Important", "Moderate", "Low"] | None = None
    cve_ids: list[Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,7}$")]] = Field(default_factory=list, max_length=50)
    reboot: bool | None = None

    @field_validator("name", "arch", "installed_version", "available_version", "repo", "title")
    @classmethod
    def _clean(cls, v: str | None) -> str | None:
        return _printable(v)

    @model_validator(mode="after")
    def _not_empty(self) -> "PendingUpdateIn":
        if not self.name or not self.available_version:
            raise ValueError("an update needs a name and a version")
        return self


class UpdatesIn(BaseModel):
    """What the package manager says is waiting. An empty list is a real answer: "checked, nothing pending"."""

    manager: Literal["apt", "dnf", "yum", "wua", "softwareupdate"]
    items: list[PendingUpdateIn] = Field(default_factory=list, max_length=1000)
    total: int | None = Field(default=None, ge=0, le=1_000_000)  # when the agent had to cut the list
    security_total: int | None = Field(default=None, ge=0, le=1_000_000)
    security_known: bool = True  # False: the package manager could not tell which updates are security fixes


class PendingFinding(BaseModel):
    cve_id: str
    severity: str
    score: float


class PendingUpdateOut(BaseModel):
    name: str
    arch: str | None
    installed_version: str | None
    available_version: str
    security: bool
    repo: str | None
    title: str | None = None  # Windows: what the update is called
    severity: str | None = None  # Windows: Microsoft's label (Critical, Important, Moderate, Low)
    cve_ids: list[str] = Field(default_factory=list)  # Windows: CVEs Microsoft says the update fixes
    reboot_required: bool | None = None
    clears: list[PendingFinding]  # open findings this update is known to fix (the vendor's fixed version is reached)
    related: int  # other open findings on the same package that the update may or may not fix


class MachineUpdatesOut(BaseModel):
    agent_id: UUID
    manager: str
    checked_at: datetime
    total: int
    security_total: int
    security_known: bool
    truncated: bool  # more updates exist than are listed
    items: list[PendingUpdateOut]


class UpdateSummary(BaseModel):
    total: int
    security: int
    security_known: bool
    checked_at: datetime
    manager: str


class DiskOut(BaseModel):
    name: str
    total_gb: float
    free_gb: float


class HardwareOut(BaseModel):
    agent_id: UUID
    updated_at: datetime
    os_name: str | None
    os_build: str | None
    os_edition: str | None
    manufacturer: str | None
    model: str | None
    serial_number: str | None
    cpu_model: str | None
    cpu_cores: int | None
    ram_mb: int | None
    disks: list[DiskOut] | None
    mac_addresses: list[str] | None
    uptime_seconds: int | None
    reboot_required: bool | None


class Lifecycle(BaseModel):
    name: str  # "Ubuntu 22.04 LTS"
    ends_on: date | None  # None = ended long ago, date unknown
    status: Literal["supported", "ending_soon", "ended"]


# ---- jobs (update now) ----

JobStatus = Literal["pending_approval", "approved", "running", "succeeded", "failed", "rejected", "cancelled", "expired"]
PACKAGE_NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9+._\-]{0,99}$"
MAX_JOB_PACKAGES = 20


UpdateJobKind = Literal[
    "upgrade_packages", "install_windows_updates", "winget_upgrade", "brew_upgrade", "install_apple_updates"
]  # what POST /jobs accepts
JobKind = Literal[
    "upgrade_packages", "install_windows_updates", "winget_upgrade", "install_software", "remove_software", "run_script",
    "brew_upgrade", "install_apple_updates",
]
KB_NAME_RE = r"^KB\d{4,9}$"
BREW_NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9+._@\-]{0,99}$"  # Homebrew names: openssl@3, python@3.12, gcc@13
# Apple Software Update labels, passed to `softwareupdate -i` as one argument: "macOS Sequoia 15.2-24C101",
# "Safari18.2SequoiaAuto-18.2", "Command Line Tools for Xcode-16.1". Spaces and brackets are allowed, a leading dash is not.
APPLE_LABEL_RE = r"^[A-Za-z0-9][A-Za-z0-9 ._+()@\-]{0,99}$"
_ANY_JOB_NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9 +._@()\-]{0,99}$"


class JobCreate(BaseModel):
    agent_id: UUID
    # What to act on: package names (Linux), KB numbers (Windows updates) or winget package ids (Windows apps).
    packages: list[Annotated[str, StringConstraints(pattern=_ANY_JOB_NAME_RE)]] = Field(min_length=1, max_length=MAX_JOB_PACKAGES)
    dry_run: bool = False  # preview only: the machine works out what it would do and changes nothing
    kind: UpdateJobKind = "upgrade_packages"
    reboot: Literal["never", "if_needed"] = "never"  # restart (after a 10 minute warning) when the update says it must
    ignore_window: bool = False  # an admin chose to run now even if a maintenance window is closed
    max_attempts: int = Field(default=1, ge=1, le=3)  # 1 = no automatic retry; temporary failures only

    @field_validator("packages")
    @classmethod
    def _unique(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(v))

    @model_validator(mode="after")
    def _names_fit_the_kind(self) -> "JobCreate":
        import re

        if self.kind == "install_windows_updates":
            bad = [p for p in self.packages if not re.match(KB_NAME_RE, p)]
            if bad:
                raise ValueError("Windows updates are named by KB number, for example KB5037771")
        elif self.kind == "brew_upgrade":
            if [p for p in self.packages if not re.match(BREW_NAME_RE, p)]:
                raise ValueError("Homebrew packages are named like wget or openssl@3")
        elif self.kind == "install_apple_updates":
            if [p for p in self.packages if not re.match(APPLE_LABEL_RE, p)]:
                raise ValueError("Apple updates are named by their Software Update label")
        elif [p for p in self.packages if not re.match(PACKAGE_NAME_RE, p)]:
            raise ValueError("Package names may contain only letters, digits and + . _ -")
        return self


class JobPackageResult(BaseModel):
    name: str = Field(max_length=100)
    before: str | None = Field(default=None, max_length=255)
    after: str | None = Field(default=None, max_length=255)


class JobResultIn(BaseModel):
    status: Literal["succeeded", "failed"]
    summary: str = Field(default="", max_length=500)
    packages: list[JobPackageResult] = Field(default=[], max_length=MAX_JOB_PACKAGES)
    output: str = Field(default="", max_length=20000)  # the server keeps only the last 4000 characters
    reboot_required: bool | None = None
    retryable: bool = False  # the failure looks temporary (package manager busy, download failed, no network)


class JobClaimIn(BaseModel):
    enabled: bool = True  # the agent says it is opted in (it would not ask otherwise)
    job_level: int = Field(default=1, ge=1, le=9)
    reboot_enabled: bool = False
    scripts_enabled: bool = False  # the owner also switched on script runs (allow-jobs --allow-scripts)


class JobForAgent(BaseModel):
    id: UUID
    payload: str  # the signed text
    signature: str  # base64 Ed25519


class JobClaimOut(BaseModel):
    job: JobForAgent | None = None


class JobKeyOut(BaseModel):
    public_key: str  # base64 Ed25519 public key; the agent pins it when its owner opts in


class JobOut(BaseModel):
    id: UUID
    agent_id: UUID
    hostname: str
    kind: JobKind
    packages: list[str]
    dry_run: bool
    status: JobStatus
    requested_by_email: str | None
    approved_by_email: str | None
    created_at: datetime
    approved_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    expires_at: datetime | None
    can_approve: bool = False  # the caller may approve it right now (a second admin is needed when the org has two)
    result: dict | None = None
    reboot: Literal["never", "if_needed"] = "never"
    ignore_window: bool = False
    attempt: int = 1
    max_attempts: int = 1
    not_before: datetime | None = None  # a retry waits until then
    waiting_for_window: bool = False  # approved, but this machine's maintenance window is closed
    window_opens_at: datetime | None = None
    policy_name: str | None = None  # set when an update policy asked for it
    ring: int | None = None
    batch_id: UUID | None = None  # set when the request was one of many made together (deploy to a group)
    catalog_item: str | None = None  # the catalog program an install or removal is about
    script_name: str | None = None  # the saved script a script run is about
    can_stop_waiting: bool = False  # running longer than the agent's own limit: an admin may stop waiting for it


# ---- software catalog and deployment (item 17) ----

PackageId = Annotated[str, StringConstraints(pattern=PACKAGE_NAME_RE)]
MAX_CATALOG_ITEMS = 100
MAX_DEPLOY_MACHINES = 100


class CatalogIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    apt_name: PackageId | None = None  # Debian, Ubuntu and relatives
    dnf_name: PackageId | None = None  # Red Hat, Rocky, Alma, Fedora (dnf or yum)
    winget_id: PackageId | None = None  # Windows, for example Mozilla.Firefox
    notes: str | None = Field(default=None, max_length=300)

    @field_validator("name")
    @classmethod
    def _trim(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("A program needs a name")
        return v

    @model_validator(mode="after")
    def _one_id(self) -> "CatalogIn":
        if not (self.apt_name or self.dnf_name or self.winget_id):
            raise ValueError("Give at least one package name (apt, dnf or winget)")
        return self


class CatalogOut(BaseModel):
    id: UUID
    name: str
    apt_name: str | None
    dnf_name: str | None
    winget_id: str | None
    notes: str | None
    created_by_email: str | None
    created_at: datetime


class DeployIn(BaseModel):
    catalog_id: UUID
    action: Literal["install", "remove"] = "install"
    agent_ids: list[UUID] = Field(default=[], max_length=MAX_DEPLOY_MACHINES)
    group_id: UUID | None = None  # every active machine in the group
    dry_run: bool = False
    reboot: Literal["never", "if_needed"] = "never"
    ignore_window: bool = False
    max_attempts: int = Field(default=1, ge=1, le=3)

    @model_validator(mode="after")
    def _one_target(self) -> "DeployIn":
        if bool(self.agent_ids) == (self.group_id is not None):
            raise ValueError("Choose either machines or one group")
        self.agent_ids = list(dict.fromkeys(self.agent_ids))
        return self


class DeploySkipped(BaseModel):
    agent_id: UUID
    hostname: str
    code: str
    reason: str


class DeployOut(BaseModel):
    batch_id: UUID | None = None
    created: list[JobOut]
    skipped: list[DeploySkipped]


class BatchApproveOut(BaseModel):
    approved: int
    skipped: int  # waiting for a second admin, or no longer waiting


# ---- saved scripts (item 18) ----

MAX_SCRIPTS = 50
MAX_SCRIPT_CHARS = 8000
ScriptShell = Literal["bash", "powershell"]


class ScriptIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    shell: ScriptShell
    description: str | None = Field(default=None, max_length=200)
    body: str = Field(min_length=1, max_length=MAX_SCRIPT_CHARS)

    @field_validator("name")
    @classmethod
    def _trim(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("A script needs a name")
        return v

    @field_validator("body")
    @classmethod
    def _body(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("A script cannot contain a NUL character")
        v = v.replace("\r\n", "\n").replace("\r", "\n")
        if not v.strip():
            raise ValueError("The script is empty")
        return v


class ScriptOut(BaseModel):
    id: UUID
    name: str
    shell: ScriptShell
    description: str | None
    body: str
    sha256: str
    version: int
    author_email: str | None
    approved: bool  # the current version has been approved
    approved_version: int | None
    approved_by_email: str | None
    approved_at: datetime | None
    can_approve: bool  # the caller may approve it right now (not its last editor when the org has two or more admins)
    created_at: datetime
    updated_at: datetime


class ScriptRunIn(BaseModel):
    agent_ids: list[UUID] = Field(default=[], max_length=MAX_DEPLOY_MACHINES)
    group_id: UUID | None = None
    dry_run: bool = False  # a preview only checks the script's syntax on the machine and runs nothing
    ignore_window: bool = False
    timeout_seconds: int = Field(default=300, ge=10, le=900)

    @model_validator(mode="after")
    def _one_target(self) -> "ScriptRunIn":
        if bool(self.agent_ids) == (self.group_id is not None):
            raise ValueError("Choose either machines or one group")
        self.agent_ids = list(dict.fromkeys(self.agent_ids))
        return self


class JobsResponse(BaseModel):
    items: list[JobOut]
    jobs_configured: bool


# Models that refer to ones defined further down.
InventorySubmitRequest.model_rebuild()
MachineOut.model_rebuild()


# ---- maintenance windows ----

Weekday = Annotated[int, Field(ge=0, le=6)]  # 0 = Monday ... 6 = Sunday


class MaintenanceWindowIn(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)]
    group_id: UUID | None = None  # None = every machine in the organization
    days: list[Weekday] = Field(min_length=1, max_length=7)
    start_time: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")  # local wall-clock time, HH:MM
    duration_minutes: int = Field(ge=15, le=1440)
    timezone: str = Field(min_length=1, max_length=64)  # an IANA name such as "Asia/Karachi"
    is_active: bool = True

    @field_validator("days")
    @classmethod
    def _days(cls, v: list[int]) -> list[int]:
        return sorted(set(v))


class MaintenanceWindowOut(BaseModel):
    id: UUID
    name: str
    group_id: UUID | None
    group_name: str | None
    days: list[int]
    start_time: str
    duration_minutes: int
    timezone: str
    is_active: bool
    summary: str  # for example "Sun 02:00-04:00 (Asia/Karachi)"
    machine_count: int  # machines this window applies to
    next_start: datetime | None  # when it next opens (UTC); None when inactive


class MaintenanceMachineOut(BaseModel):
    """What the windows mean for one machine right now."""

    restricted: bool  # at least one active window applies, so real jobs wait for one to open
    open_now: bool
    opens_at: datetime | None
    closes_at: datetime | None
    windows: list[str]


# ---- update policies and rings (item 16) ----

PolicyName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)]
EXCLUDE_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9+._\-]{0,99}\*?$"  # a package name, or a prefix ending in *


class PolicyIn(BaseModel):
    name: PolicyName
    is_active: bool = True
    scope: Literal["security", "all"] = "security"
    auto_approve: bool = False  # only for security updates; a second admin must confirm when there are two or more
    reboot: bool = False  # restart afterwards if the update needs it (only machines whose owner allowed restarts)
    max_attempts: int = Field(default=1, ge=1, le=3)
    exclude: list[Annotated[str, StringConstraints(pattern=EXCLUDE_PATTERN)]] = Field(default=[], max_length=30)
    soak_days: int = Field(default=2, ge=0, le=30)
    min_success_pct: int = Field(default=90, ge=50, le=100)
    rings: list[UUID] = Field(min_length=1, max_length=5)  # machine group ids, first ring first

    @field_validator("exclude")
    @classmethod
    def _exclude(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(x.lower() for x in v))

    @field_validator("rings")
    @classmethod
    def _rings(cls, v: list[UUID]) -> list[UUID]:
        if len(set(v)) != len(v):
            raise ValueError("A group can only be in one ring of a policy")
        return v


class PolicyRingOut(BaseModel):
    position: int
    group_id: UUID
    group_name: str
    machine_count: int


class PolicyOut(BaseModel):
    id: UUID
    name: str
    is_active: bool
    scope: Literal["security", "all"]
    auto_approve: bool
    auto_approve_active: bool  # asked for and confirmed, so requests really are approved without a person
    needs_confirmation: bool  # asked for, waiting for a second admin
    can_confirm: bool  # the caller may confirm it
    confirmed_by: str | None
    reboot: bool
    max_attempts: int
    exclude: list[str]
    soak_days: int
    min_success_pct: int
    rings: list[PolicyRingOut]
    updated_by_email: str | None
    created_at: datetime
    updated_at: datetime


class PolicyRingStatus(BaseModel):
    position: int
    group_name: str
    machines: int
    ready: int  # active, opted in to update-now and seen in the last 2 days
    updates_waiting: int  # distinct update versions the policy would still ask this ring for
    open: int  # of those: may be asked for now
    held: int  # of those: held back by the previous ring
    succeeded: int  # requests from this policy in the last 30 days
    failed: int
    in_progress: int


class PolicyHeldItem(BaseModel):
    ring: int
    name: str
    version: str
    state: Literal["waiting", "soaking", "paused"]
    detail: str


class PolicyStatus(BaseModel):
    rings: list[PolicyRingStatus]
    held: list[PolicyHeldItem]
    jobs_configured: bool


# ------------------------------------------------------------------ language packages (OSV) and SBOM


class PackageAdvisory(BaseModel):
    id: str
    summary: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    aliases: list[str]
    fixed_version: str | None = None
    known_exploited: bool
    url: str


class PackageMachine(BaseModel):
    agent_id: UUID
    hostname: str


class PackageProject(BaseModel):
    agent_id: UUID
    hostname: str
    folder: str


class PackageItem(BaseModel):
    ecosystem: Literal["PyPI", "npm", "Go", "Maven", "crates.io"]
    origins: list[Literal["installed", "project"]]  # installed on the machine, and/or found in a project folder
    projects: list[PackageProject] = []  # where project copies were found (the first few)
    name: str
    version: str
    checked: bool
    machine_count: int
    machines: list[PackageMachine]  # the first few; machine_count is the full number
    advisories: list[PackageAdvisory]
    top_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] | None = None
    known_exploited: bool
    fix_version: str | None = None  # one version that clears every advisory, when each has a fix


class PackagesSummary(BaseModel):
    packages: int
    checked: int
    unchecked: int
    vulnerable: int
    advisories: int
    exploited: int
    machines_affected: int
    by_severity: dict[str, int]  # packages by their worst advisory
    last_checked_at: datetime | None = None
    project_machines: int = 0  # machines that report project folders
    project_truncated: int = 0  # ... of which the agent had to cut the list


class PackagesOut(BaseModel):
    summary: PackagesSummary
    total: int
    items: list[PackageItem]


class PackagesCheckOut(BaseModel):
    asked: int
    recorded: int
    skipped: int
    advisories_found: int
    more_to_check: bool
    notes: list[str]


# ---- compliance packs ----


class ComplianceFramework(BaseModel):
    key: str
    name: str
    version: str
    controls: int


class ComplianceCheck(BaseModel):
    status: Literal["ok", "attention", "info"]
    text: str


class ComplianceControl(BaseModel):
    id: str
    title: str
    asks: str
    coverage: Literal["evidenced", "partly", "not_covered"]
    note: str
    result: Literal["ok", "attention", "no_data", "not_assessed"]
    checks: list[ComplianceCheck]


class ComplianceSummary(BaseModel):
    controls: int
    evidenced: int
    partly: int
    not_covered: int
    attention: int
    ok: int


class CompliancePack(BaseModel):
    framework: dict[str, str]
    organization: str
    scope: dict[str, str | None]
    period_days: int
    generated_at: str
    summary: ComplianceSummary
    controls: list[ComplianceControl]
    facts: dict[str, Any]
    disclaimer: str
    fingerprint: str


# ---- insurer evidence pack ----


class InsurerAnswer(BaseModel):
    id: str
    topic: str
    question: str
    answer: Literal["yes", "partly", "no", "not_evidenced"]
    detail: str


class InsurerHeadline(BaseModel):
    machines: int
    reporting: int
    unsupported_systems: int
    open_findings: int
    critical_high_past_deadline: int
    open_known_exploited: int
    median_days_to_fix: float | None = None


class InsurerPack(BaseModel):
    type: str
    version: int
    organization: str
    scope: dict[str, str | None]
    period_days: int
    generated_at: str
    valid_until: str
    headline: InsurerHeadline
    answers: list[InsurerAnswer]
    not_evidenced: list[InsurerAnswer]
    statement: str
    fingerprint: str


class InsurerPackView(BaseModel):
    pack: InsurerPack
    signing_configured: bool
    key_id: str | None = None


class EvidenceKey(BaseModel):
    algorithm: str
    key_id: str
    public_key: str


class EvidenceVerifyResult(BaseModel):
    valid: bool
    reason: str
    organization: str | None = None
    generated_at: str | None = None
    valid_until: str | None = None
    expired: bool | None = None
    key_id: str | None = None


# ---- configuration checks (9h) ----

ConfigStatus = Literal["pass", "fail", "unknown", "na"]
ConfigSeverity = Literal["high", "medium", "low"]


class ConfigCheckRow(BaseModel):
    id: str
    os: str
    topic: str
    topic_label: str
    severity: ConfigSeverity
    title: str
    passed: int
    failed: int
    unknown: int
    na: int


class ConfigMachineRow(BaseModel):
    agent_id: UUID
    hostname: str
    os_type: str
    reporting: bool
    passed: int
    failed: int
    unknown: int
    worst_severity: ConfigSeverity | None = None
    checked_at: datetime | None = None


class ConfigSummary(BaseModel):
    machines: int
    reporting: int
    failed_checks: int
    machines_with_failures: int
    high_failures: int
    last_checked_at: datetime | None = None


class ConfigOverviewOut(BaseModel):
    summary: ConfigSummary
    checks: list[ConfigCheckRow]
    machines: list[ConfigMachineRow]
    note: str


class ConfigCheckInfo(BaseModel):
    id: str
    os: str
    topic: str
    topic_label: str
    severity: ConfigSeverity
    title: str
    why: str
    fix: str
    cis: str | None = None


class ConfigCheckMachine(BaseModel):
    agent_id: UUID
    hostname: str
    os_type: str
    status: ConfigStatus
    detail: str
    checked_at: datetime


class ConfigCheckDetailOut(BaseModel):
    check: ConfigCheckInfo
    machines: list[ConfigCheckMachine]
    note: str


class ConfigMachineResult(ConfigCheckInfo):
    status: ConfigStatus
    detail: str
    checked_at: datetime


class ConfigChangeOut(BaseModel):
    check_id: str
    title: str
    from_status: Literal["pass", "fail"]
    to_status: Literal["pass", "fail"]
    changed_at: datetime


class ConfigMachineOut(BaseModel):
    agent_id: UUID
    hostname: str
    os_type: str
    results: list[ConfigMachineResult]
    changes: list[ConfigChangeOut]
    note: str


# ---- MSP partners (Phase 2 item 3) ----


class PartnerClient(BaseModel):
    id: UUID
    name: str
    machine_count: int
    open_critical: int
    open_high: int
    open_total: int
    last_seen_at: datetime | None
    created_at: datetime
    suspended: bool


class PartnerOverview(BaseModel):
    partner: PartnerRef
    clients: list[PartnerClient]


class PartnerClientCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)


class PartnerStaff(BaseModel):
    user_id: UUID
    email: str | None
    role: Literal["admin", "analyst", "viewer"]
    added_at: datetime


class PartnerStaffAdd(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: Literal["admin", "analyst", "viewer"] = "viewer"


class PartnerStaffUpdate(BaseModel):
    role: Literal["admin", "analyst", "viewer"]


class PartnerBranding(BaseModel):
    brand_name: str | None
    brand_color: str | None
    hide_vras_credit: bool
    logo_data_url: str | None  # data:image/png;base64,... (a small image, kept inline so no extra request is needed)


class PartnerBrandingUpdate(BaseModel):
    """All three fields are required: this call replaces the whole look, so a body that leaves one out (or is empty)
    is refused instead of silently clearing it. Send null (or "") to clear a field on purpose."""

    brand_name: str | None = Field(max_length=60)
    brand_color: str | None = Field(max_length=7)
    hide_vras_credit: bool


class PartnerLogItem(BaseModel):
    id: int
    actor_email: str | None
    action: str
    detail: dict
    created_at: datetime


class OrgBranding(BaseModel):
    """What an organization's own documents carry. Empty when no partner manages it or the partner set nothing."""

    managed_by: str | None
    brand_name: str | None
    brand_color: str | None
    hide_vras_credit: bool
    logo_data_url: str | None


class AdminPartner(BaseModel):
    id: UUID
    name: str
    machine_pool: int
    machines_used: int
    client_count: int
    staff_count: int
    admin_emails: list[str]
    created_at: datetime


class AdminPartnerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    machine_pool: int = Field(default=25, ge=0, le=1_000_000)
    admin_email: str = Field(min_length=3, max_length=254)


class AdminPartnerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    machine_pool: int | None = Field(default=None, ge=0, le=1_000_000)


class AdminPartnerAttach(BaseModel):
    org_id: UUID
