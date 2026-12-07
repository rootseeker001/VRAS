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
import type { Job, Machine, MachineUpdates } from "../lib/types";

let role: "admin" | "viewer" = "admin";
let enabled = true;
let osType: "linux" | "windows" = "linux";
let jobList: Job[] = [];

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
  ): Promise<Job> =>
    job({
      kind,
      agent_id: agent,
      packages: pkgs,
      dry_run: dry,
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
      osType === "windows" ? WINDOWS_UPDATES : UPDATES,
    ),
    jobs: vi.fn(async () => ({ items: jobList, jobs_configured: true })),
    createJob: (...a: unknown[]) =>
      createJob(...(a as [string, string[], boolean, Job["kind"]])),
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
      ),
    );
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
