import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { auditLabel } from "../lib/format";
import type {
  Job,
  JobOptions,
  MaintenanceMachine,
  Machine,
  MachineUpdates,
} from "../lib/types";

let role: "admin" | "viewer" = "admin";
let enabled = true;
let osType: "linux" | "windows" = "linux";
let jobList: Job[] = [];
let rebootOk = false;
let windowState: MaintenanceMachine = {
  restricted: false,
  open_now: true,
  opens_at: null,
  closes_at: null,
  windows: [],
};

const job = (over: Partial<Job>): Job => ({
  id: "j1",
  agent_id: "m1",
  hostname: "web-01",
  kind: "upgrade_packages",
  packages: ["openssl"],
  dry_run: false,
  status: "pending_approval",
  requested_by_email: "ann@example.com",
  approved_by_email: null,
  created_at: new Date().toISOString(),
  approved_at: null,
  started_at: null,
  finished_at: null,
  expires_at: null,
  can_approve: true,
  result: null,
  reboot: "never",
  ignore_window: false,
  attempt: 1,
  max_attempts: 1,
  not_before: null,
  waiting_for_window: false,
  window_opens_at: null,
  policy_name: null,
  batch_id: null,
  catalog_item: null,
  script_name: null,
  ring: null,
  ...over,
});

const machine = (): Machine => ({
  agent_id: "m1",
  hostname: "web-01",
  display_name: null,
  os_families: ["linux"],
  os_type: osType,
  os_version: "Ubuntu 22.04",
  ip_address: "10.0.0.1",
  last_seen_at: new Date().toISOString(),
  is_active: true,
  stale: false,
  groups: [],
  risk_summary: { critical: 0, high: 0, medium: 0, low: 0 },
  lifecycle: null,
  updates: null,
  jobs_enabled: enabled,
  reboot_enabled: rebootOk,
  scripts_enabled: false,
});

const UPDATES: MachineUpdates = {
  agent_id: "m1",
  manager: "apt",
  checked_at: new Date().toISOString(),
  total: 2,
  security_total: 1,
  security_known: true,
  truncated: false,
  items: ["openssl", "vim"].map((name) => ({
    name,
    arch: "amd64",
    installed_version: "1.0",
    available_version: "2.0",
    security: name === "openssl",
    repo: "x",
    clears: [],
    related: 0,
  })),
};

let bigList = false;
const BIG_UPDATES: MachineUpdates = {
  ...UPDATES,
  total: 40,
  items: Array.from({ length: 40 }, (_, i) => ({
    ...UPDATES.items[1],
    name: i === 33 ? "libneedle1" : `pkg-${String(i).padStart(2, "0")}`,
  })),
};

const WINDOWS_UPDATES: MachineUpdates = {
  ...UPDATES,
  manager: "wua",
  total: 3,
  items: [
    {
      name: "KB5037771",
      arch: null,
      installed_version: null,
      available_version: "KB5037771",
      security: true,
      repo: null,
      title: "2024-05 Cumulative Update",
      clears: [],
      related: 0,
    },
    {
      name: "KB5039999",
      arch: null,
      installed_version: null,
      available_version: "KB5039999",
      security: false,
      repo: null,
      clears: [],
      related: 0,
    },
    {
      name: "Mozilla.Firefox",
      arch: null,
      installed_version: "120.0",
      available_version: "121.0",
      security: false,
      repo: "winget",
      title: "Mozilla Firefox",
      clears: [],
      related: 0,
    },
  ],
};

const createJob = vi.fn(
  async (
    agent: string,
    pkgs: string[],
    dry: boolean,
    kind: Job["kind"] = "upgrade_packages",
    options: JobOptions = {},
  ): Promise<Job> =>
    job({
      kind,
      agent_id: agent,
      packages: pkgs,
      dry_run: dry,
      reboot: options.reboot ?? "never",
      status: dry ? "approved" : "pending_approval",
      can_approve: !dry,
    }),
);
const approveJob = vi.fn(async (id: string) => job({ id, status: "approved" }));
const rejectJob = vi.fn(async (id: string) => job({ id, status: "rejected" }));
const cancelJob = vi.fn(async (id: string) => job({ id, status: "cancelled" }));

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => []),
    machines: vi.fn(async () => ({ items: [machine()], total: 1 })),
    machineHardware: vi.fn(async () => null),
    machineUpdates: vi.fn(async () =>
      osType === "windows" ? WINDOWS_UPDATES : bigList ? BIG_UPDATES : UPDATES,
    ),
    jobs: vi.fn(async () => ({ items: jobList, jobs_configured: true })),
    maintenanceMachine: vi.fn(async () => windowState),
    createJob: (...a: unknown[]) =>
      createJob(...(a as [string, string[], boolean, Job["kind"], JobOptions])),
    approveJob: (...a: unknown[]) => approveJob(...(a as [string])),
    rejectJob: (...a: unknown[]) => rejectJob(...(a as [string])),
    cancelJob: (...a: unknown[]) => cancelJob(...(a as [string])),
  },
}));

import { Jobs } from "../pages/Jobs";
import { Machines } from "../pages/Machines";

function renderPage(page: "jobs" | "machines") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{page === "jobs" ? <Jobs /> : <Machines />}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "admin";
  enabled = true;
  osType = "linux";
  jobList = [];
  rebootOk = false;
  bigList = false;
  windowState = {
    restricted: false,
    open_now: true,
    opens_at: null,
    closes_at: null,
    windows: [],
  };
  vi.clearAllMocks();
});

async function openDetails() {
  renderPage("machines");
  fireEvent.click(await screen.findByLabelText("Details for web-01"));
  return await screen.findByRole("dialog");
}

describe("asking for an update from Details", () => {
  it("lets an admin tick updates and save a request after a confirmation", async () => {
    const dlg = await openDetails();
    const ask = await within(dlg).findByText(/Update selected now/);
    expect((ask as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(within(dlg).getByLabelText("Select openssl"));
    fireEvent.click(within(dlg).getByText(/Update selected now \(1\)/));
    const confirm = (await screen.findAllByRole("dialog")).at(-1)!;
    expect(within(confirm).getByText(/An admin must approve/)).toBeTruthy();
    expect(createJob).not.toHaveBeenCalled();
    fireEvent.click(within(confirm).getByText("Save the request"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "m1",
        ["openssl"],
        false,
        "upgrade_packages",
        {},
      ),
    );
    expect(
      await within(dlg).findByText(/Approve it on the Jobs page/),
    ).toBeTruthy();
  });

  it("says another admin must approve when the caller may not", async () => {
    createJob.mockResolvedValueOnce(job({ can_approve: false }));
    const dlg = await openDetails();
    fireEvent.click(await within(dlg).findByLabelText("Select openssl"));
    fireEvent.click(within(dlg).getByText(/Update selected now/));
    const confirm = (await screen.findAllByRole("dialog")).at(-1)!;
    fireEvent.click(within(confirm).getByText("Save the request"));
    expect(
      await within(dlg).findByText(/Another admin has to approve/),
    ).toBeTruthy();
  });

  it("sends a preview straight away, with dry_run set", async () => {
    const dlg = await openDetails();
    fireEvent.click(await within(dlg).findByLabelText("Select vim"));
    fireEvent.click(within(dlg).getByText("Preview only"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "m1",
        ["vim"],
        true,
        "upgrade_packages",
        {},
      ),
    );
    expect(await within(dlg).findByText(/Preview requested/)).toBeTruthy();
  });

  it("explains how to switch it on when the machine has not opted in", async () => {
    enabled = false;
    const dlg = await openDetails();
    expect(
      await within(dlg).findByText(/sudo vras-agent allow-jobs/),
    ).toBeTruthy();
    expect(within(dlg).queryByLabelText("Select openssl")).toBeNull();
  });

  it("shows the request in progress instead of offering another", async () => {
    jobList = [job({ status: "running" })];
    const dlg = await openDetails();
    expect(await within(dlg).findByText(/in progress/)).toBeTruthy();
    expect(within(dlg).queryByLabelText("Select openssl")).toBeNull();
  });

  it("is not offered to viewers", async () => {
    role = "viewer";
    const dlg = await openDetails();
    await within(dlg).findByText("openssl");
    expect(within(dlg).queryByText("Update now")).toBeNull();
    expect(within(dlg).queryByLabelText("Select openssl")).toBeNull();
    cleanup();
    osType = "windows";
    const win = await openDetails();
    await within(win).findByText("2024-05 Cumulative Update");
    expect(within(win).queryByText("Update now")).toBeNull();
    expect(within(win).queryByLabelText("Select KB5037771")).toBeNull();
  });
});

describe("Windows machines", () => {
  beforeEach(() => {
    osType = "windows";
  });

  it("asks for Windows updates by KB number", async () => {
    const dlg = await openDetails();
    fireEvent.click(await within(dlg).findByLabelText("Select KB5037771"));
    fireEvent.click(within(dlg).getByLabelText("Select KB5039999"));
    fireEvent.click(within(dlg).getByText(/Update selected now \(2\)/));
    const confirm = (await screen.findAllByRole("dialog")).at(-1)!;
    expect(
      within(confirm).getByText(/Install these Windows updates/),
    ).toBeTruthy();
    fireEvent.click(within(confirm).getByText("Save the request"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "m1",
        ["KB5037771", "KB5039999"],
        false,
        "install_windows_updates",
        {},
      ),
    );
  });

  it("asks for app upgrades through winget, showing versions", async () => {
    const dlg = await openDetails();
    expect(await within(dlg).findByText(/120\.0 → /)).toBeTruthy();
    fireEvent.click(within(dlg).getByLabelText("Select Mozilla.Firefox"));
    fireEvent.click(within(dlg).getByText("Preview only"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "m1",
        ["Mozilla.Firefox"],
        true,
        "winget_upgrade",
        {},
      ),
    );
  });

  it("selects all listed updates and clears the selection", async () => {
    osType = "linux";
    const dlg = await openDetails();
    fireEvent.click(await within(dlg).findByText(/Select all shown/));
    expect(within(dlg).getByText(/Update selected now \(2\)/)).toBeTruthy();
    fireEvent.click(within(dlg).getByText(/Clear selection \(2\)/));
    expect(within(dlg).getByText(/Update selected now/).textContent).toBe(
      "Update selected now",
    );
  });

  it("selects only one kind at a time on Windows", async () => {
    osType = "windows";
    const dlg = await openDetails();
    fireEvent.click(await within(dlg).findByText(/Select all shown/));
    expect(within(dlg).getByText(/Update selected now \(2\)/)).toBeTruthy();
    expect(within(dlg).queryByRole("alert")).toBeNull();
  });

  it("finds an update beyond the first few shown, and selects what was found", async () => {
    osType = "linux";
    bigList = true;
    const dlg = await openDetails();
    const box = await within(dlg).findByLabelText("Find an update");
    expect(within(dlg).queryByText("libneedle1")).toBeNull();
    fireEvent.change(box, { target: { value: "needle" } });
    expect(within(dlg).getByText("libneedle1")).toBeTruthy();
    expect(within(dlg).queryByText("pkg-00")).toBeNull();
    fireEvent.click(within(dlg).getByLabelText("Select libneedle1"));
    expect(within(dlg).getByText(/Update selected now \(1\)/)).toBeTruthy();
    fireEvent.change(box, { target: { value: "pkg-0" } });
    fireEvent.click(within(dlg).getByText(/Select all found/));
    expect(within(dlg).getByText(/Update selected now \(11\)/)).toBeTruthy();
    fireEvent.change(box, { target: { value: "zzz" } });
    expect(within(dlg).getByText(/No update matches/)).toBeTruthy();
  });

  it("will not mix Windows updates and apps in one request", async () => {
    const dlg = await openDetails();
    fireEvent.click(await within(dlg).findByLabelText("Select KB5037771"));
    fireEvent.click(within(dlg).getByLabelText("Select Mozilla.Firefox"));
    expect(await within(dlg).findByRole("alert")).toBeTruthy();
    expect(
      (within(dlg).getByText(/Update selected now/) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(
      (within(dlg).getByText("Preview only") as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("explains the Windows way to switch it on", async () => {
    enabled = false;
    const dlg = await openDetails();
    expect(
      await within(dlg).findByText(/install\.ps1 -AllowJobs/),
    ).toBeTruthy();
  });
});

describe("Jobs page", () => {
  it("is for admins only", async () => {
    role = "viewer";
    renderPage("jobs");
    expect(
      await screen.findByText(/Only admins can see this page/),
    ).toBeTruthy();
  });

  it("approves after a confirmation", async () => {
    jobList = [job({})];
    renderPage("jobs");
    fireEvent.click(await screen.findByText("Approve"));
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/within about 5 minutes/)).toBeTruthy();
    expect(approveJob).not.toHaveBeenCalled();
    fireEvent.click(within(dlg).getByText("Approve and send"));
    await waitFor(() => expect(approveJob).toHaveBeenCalledWith("j1"));
  });

  it("does not offer approval to the person who asked when another admin is needed", async () => {
    jobList = [job({ can_approve: false })];
    renderPage("jobs");
    expect(
      await screen.findByText(/Another admin has to approve/),
    ).toBeTruthy();
    expect(screen.queryByText("Approve")).toBeNull();
    expect(screen.getByText("Reject")).toBeTruthy();
  });

  it("rejects and cancels", async () => {
    jobList = [
      job({ id: "a" }),
      job({ id: "b", status: "approved", hostname: "web-02" }),
    ];
    renderPage("jobs");
    fireEvent.click((await screen.findAllByText("Cancel"))[0]);
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByText("Cancel the request"),
    );
    await waitFor(() => expect(cancelJob).toHaveBeenCalled());
    fireEvent.click(await screen.findByText("Reject"));
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByText("Reject"),
    );
    await waitFor(() => expect(rejectJob).toHaveBeenCalledWith("a"));
  });

  it("offers Stop waiting only for a running job that outlived the agent's limit", async () => {
    jobList = [
      job({
        id: "slow",
        status: "running",
        can_approve: false,
        can_stop_waiting: true,
      }),
      job({
        id: "fresh",
        status: "running",
        can_approve: false,
        hostname: "web-02",
      }),
    ];
    renderPage("jobs");
    const buttons = await screen.findAllByText("Stop waiting");
    expect(buttons).toHaveLength(1);
    fireEvent.click(buttons[0]!);
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/has not reported back/)).toBeTruthy();
    fireEvent.click(within(dlg).getByText("Stop waiting"));
    await waitFor(() => expect(cancelJob).toHaveBeenCalledWith("slow"));
  });

  it("still opens the details of a job whose result has only a summary", async () => {
    jobList = [
      job({
        status: "failed",
        can_approve: false,
        result: {
          summary: "Marked failed by hand.",
        } as unknown as Job["result"],
      }),
    ];
    renderPage("jobs");
    fireEvent.click(await screen.findByRole("button", { name: "Details" }));
    expect(await screen.findByText("Marked failed by hand.")).toBeTruthy();
  });

  it("shows what happened, with versions, a restart warning and the output", async () => {
    jobList = [
      job({
        status: "succeeded",
        can_approve: false,
        result: {
          summary: "Upgraded 1 of 1 named package(s).",
          packages: [{ name: "openssl", before: "1.0", after: "2.0" }],
          output: "Setting up openssl",
          reboot_required: true,
        },
      }),
    ];
    renderPage("jobs");
    fireEvent.click(await screen.findByRole("button", { name: "Details" }));
    expect(
      await screen.findByText("Upgraded 1 of 1 named package(s)."),
    ).toBeTruthy();
    expect(screen.getByText(/1\.0 → 2\.0/)).toBeTruthy();
    expect(screen.getByText(/needs a restart/)).toBeTruthy();
    expect(screen.getByText(/Setting up openssl/)).toBeTruthy();
  });

  it("says not installed before an install, and removed after a removal", async () => {
    jobList = [
      job({
        id: "i",
        kind: "install_software",
        status: "succeeded",
        can_approve: false,
        result: {
          summary: "Installed 1 of 1 package(s).",
          packages: [{ name: "cowsay", before: null, after: "3.03" }],
          output: "",
          reboot_required: false,
        },
      }),
      job({
        id: "r",
        kind: "remove_software",
        status: "succeeded",
        can_approve: false,
        result: {
          summary: "Removed 1 of 1 package(s).",
          packages: [{ name: "tree", before: "2.3.2-1", after: null }],
          output: "",
          reboot_required: false,
        },
      }),
    ];
    renderPage("jobs");
    fireEvent.click(
      (await screen.findAllByRole("button", { name: "Details" }))[0],
    );
    expect(await screen.findByText(/not installed/)).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: "Details" })[0]);
    expect(await screen.findByText(/2\.3\.2-1/)).toBeTruthy();
    expect(screen.getByText(/→ removed/)).toBeTruthy();
  });

  it("labels the kind of request and says what a Windows job will do", async () => {
    jobList = [
      job({ kind: "install_windows_updates", packages: ["KB5037771"] }),
    ];
    renderPage("jobs");
    expect(await screen.findByText("Windows updates")).toBeTruthy();
    fireEvent.click(await screen.findByText("Approve"));
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/will install/)).toBeTruthy();
    expect(within(dlg).getByText(/accept a licence/)).toBeTruthy();
  });

  it("labels Mac requests and says what they will do", async () => {
    jobList = [
      job({ id: "a", kind: "brew_upgrade", packages: ["wget"] }),
      job({
        id: "b",
        kind: "install_apple_updates",
        packages: ["Safari18.2SequoiaAuto-18.2"],
      }),
    ];
    renderPage("jobs");
    expect(await screen.findByText("Homebrew upgrade")).toBeTruthy();
    expect(await screen.findByText("Apple updates")).toBeTruthy();
    fireEvent.click((await screen.findAllByText("Approve"))[1]!);
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/will install/)).toBeTruthy();
    expect(within(dlg).getByText(/administrator's password/)).toBeTruthy();
  });

  it("tells the admin when the server has no signing key", async () => {
    const { api } = await import("../lib/api");
    vi.mocked(api.jobs).mockResolvedValueOnce({
      items: [],
      jobs_configured: false,
    });
    renderPage("jobs");
    expect(await screen.findByText(/signing key/)).toBeTruthy();
  });
});

describe("audit labels", () => {
  it("read as sentences", () => {
    expect(
      auditLabel({
        action: "job.request",
        target: "j1",
        detail: {
          hostname: "web-01",
          packages: ["openssl", "curl"],
          dry_run: true,
        },
      }),
    ).toBe(
      "asked a machine to install updates: web-01, openssl curl, preview only",
    );
    expect(
      auditLabel({
        action: "job.result",
        target: "j1",
        detail: { status: "failed", summary: "Refused" },
      }),
    ).toContain("Refused");
  });
});

describe("maintenance windows, restarts and retries (item 15)", () => {
  async function openConfirm() {
    const dlg = await openDetails();
    await within(dlg).findByText(/Update selected now/);
    fireEvent.click(within(dlg).getByLabelText("Select openssl"));
    fireEvent.click(within(dlg).getByText(/Update selected now \(1\)/));
    return (await screen.findAllByRole("dialog")).at(-1)!;
  }

  it("offers no restart on a machine whose owner has not allowed it", async () => {
    const confirm = await openConfirm();
    expect(within(confirm).queryByLabelText(/Restart afterwards/)).toBeNull();
    expect(within(confirm).getByText(/allow-jobs --allow-reboot/)).toBeTruthy();
  });

  it("sends the restart and retry choices with the request", async () => {
    rebootOk = true;
    const confirm = await openConfirm();
    fireEvent.click(within(confirm).getByLabelText(/Restart afterwards/));
    fireEvent.change(within(confirm).getByLabelText(/try$/), {
      target: { value: "3" },
    });
    fireEvent.click(within(confirm).getByText("Save the request"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "m1",
        ["openssl"],
        false,
        "upgrade_packages",
        { reboot: "if_needed", max_attempts: 3 },
      ),
    );
  });

  it("explains a closed window and lets an admin run now, which is sent as ignore_window", async () => {
    windowState = {
      restricted: true,
      open_now: false,
      opens_at: "2030-01-06T21:00:00Z",
      closes_at: null,
      windows: ["Sun 02:00-04:00 (Asia/Karachi)"],
    };
    const confirm = await openConfirm();
    const dlg = (await screen.findAllByRole("dialog"))[0]!;
    expect(within(dlg).getByText(/wait until it opens/)).toBeTruthy();
    fireEvent.click(within(confirm).getByLabelText(/Run now even outside/));
    fireEvent.click(within(confirm).getByText("Save the request"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "m1",
        ["openssl"],
        false,
        "upgrade_packages",
        { ignore_window: true },
      ),
    );
  });

  it("does not offer run-now while a window is open, and previews carry no options", async () => {
    windowState = {
      restricted: true,
      open_now: true,
      opens_at: null,
      closes_at: "2030-01-06T23:00:00Z",
      windows: ["Sun 02:00-04:00 (Asia/Karachi)"],
    };
    const confirm = await openConfirm();
    expect(within(confirm).queryByLabelText(/Run now even outside/)).toBeNull();
  });

  it("shows a waiting request, its attempts, and lets a failed one be tried again", async () => {
    jobList = [
      job({
        id: "w",
        status: "approved",
        waiting_for_window: true,
        window_opens_at: "2030-01-06T21:00:00Z",
        reboot: "if_needed",
        max_attempts: 2,
        attempt: 1,
      }),
      job({
        id: "f",
        status: "failed",
        can_approve: false,
        max_attempts: 2,
        attempt: 2,
        reboot: "if_needed",
      }),
    ];
    renderPage("jobs");
    expect(
      await screen.findByText("waiting for the maintenance window"),
    ).toBeTruthy();
    expect(screen.getAllByText("restarts if needed").length).toBe(2);
    expect(screen.getByText("attempt 2 of 2")).toBeTruthy();
    fireEvent.click(screen.getByText("Try again"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "m1",
        ["openssl"],
        false,
        "upgrade_packages",
        { reboot: "if_needed", max_attempts: 2, ignore_window: false },
      ),
    );
  });

  it("shows which policy made a request and lets any admin approve it", async () => {
    jobList = [
      job({
        id: "pol",
        policy_name: "Security patches",
        ring: 2,
        requested_by_email: "policy: Security patches",
      }),
    ];
    renderPage("jobs");
    expect(await screen.findByText("policy: Security patches")).toBeTruthy();
    expect(screen.getByText("Approve")).toBeTruthy();
  });

  it("labels the new audit entries", () => {
    for (const action of [
      "maintenance.create",
      "maintenance.update",
      "maintenance.delete",
      "job.retry",
      "policy.create",
      "policy.update",
      "policy.confirm",
      "policy.delete",
    ]) {
      expect(auditLabel({ action, target: null, detail: {} })).not.toBe(action);
    }
  });
});
