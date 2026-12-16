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
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { auditLabel } from "../lib/format";
import type {
  CatalogInput,
  CatalogItem,
  DeployInput,
  DeployResult,
  Job,
} from "../lib/types";

let role: "admin" | "viewer" = "admin";
let items: CatalogItem[] = [];
let jobList: Job[] = [];
let deployResult: DeployResult = { batch_id: null, created: [], skipped: [] };

const item = (over: Partial<CatalogItem> = {}): CatalogItem => ({
  id: "c1",
  name: "Firefox",
  apt_name: "firefox-esr",
  dnf_name: "firefox",
  winget_id: "Mozilla.Firefox",
  notes: "Browser",
  created_by_email: "ann@example.com",
  created_at: "2030-01-01T00:00:00Z",
  ...over,
});

const job = (over: Partial<Job> = {}): Job => ({
  id: "j1",
  agent_id: "m1",
  hostname: "web-01",
  kind: "install_software",
  packages: ["firefox-esr"],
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
  ring: null,
  batch_id: null,
  catalog_item: "Firefox",
  script_name: null,
  ...over,
});

const add = vi.fn(async (b: CatalogInput) => item({ ...b }));
const update = vi.fn(async (id: string, b: CatalogInput) => item({ id, ...b }));
const del = vi.fn<(id: string) => Promise<void>>().mockResolvedValue();
const deploy = vi
  .fn<(b: DeployInput) => Promise<DeployResult>>()
  .mockImplementation(async () => deployResult);
const approveBatch = vi
  .fn<(id: string) => Promise<{ approved: number; skipped: number }>>()
  .mockResolvedValue({ approved: 2, skipped: 0 });
const approveJob = vi.fn(async (id: string) => job({ id, status: "approved" }));

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => [
      { id: "g1", name: "Production", machine_count: 2 },
    ]),
    machines: vi.fn(async () => ({
      items: [
        {
          agent_id: "m1",
          hostname: "web-01",
          display_name: null,
          os_type: "linux",
          os_version: "Ubuntu 22.04",
          is_active: true,
          jobs_enabled: true,
        },
        {
          agent_id: "m2",
          hostname: "not-set-up",
          display_name: null,
          os_type: "linux",
          os_version: "Ubuntu 22.04",
          is_active: true,
          jobs_enabled: false,
        },
      ],
      total: 2,
    })),
    catalog: vi.fn(async () => items),
    addCatalogItem: (b: CatalogInput) => add(b),
    updateCatalogItem: (id: string, b: CatalogInput) => update(id, b),
    deleteCatalogItem: (id: string) => del(id),
    deploy: (b: DeployInput) => deploy(b),
    approveBatch: (id: string) => approveBatch(id),
    approveJob: (id: string) => approveJob(id),
    jobs: vi.fn(async () => ({ items: jobList, jobs_configured: true })),
  },
}));

import { Catalog } from "../pages/Catalog";
import { Jobs } from "../pages/Jobs";

function show(page: "catalog" | "jobs" = "catalog") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{page === "catalog" ? <Catalog /> : <Jobs />}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "admin";
  items = [];
  jobList = [];
  deployResult = { batch_id: null, created: [], skipped: [] };
  vi.clearAllMocks();
});
afterEach(cleanup);

describe("the software catalog", () => {
  it("explains the empty catalog and lets an admin add a program", async () => {
    show();
    expect(await screen.findByText("The catalog is empty")).toBeTruthy();
    fireEvent.click(screen.getByText("Add a program"));
    const dlg = await screen.findByRole("dialog");
    const save = within(dlg).getByText("Save") as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.change(within(dlg).getByLabelText("Name"), {
      target: { value: "  Firefox " },
    });
    expect(save.disabled).toBe(true); // a name alone is not enough
    fireEvent.change(within(dlg).getByLabelText(/Windows/), {
      target: { value: "Mozilla.Firefox" },
    });
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() =>
      expect(add).toHaveBeenCalledWith({
        name: "Firefox",
        apt_name: null,
        dnf_name: null,
        winget_id: "Mozilla.Firefox",
        notes: null,
      }),
    );
  });

  it("lists programs with their package names and lets an admin change or delete them", async () => {
    items = [item()];
    show();
    expect(await screen.findByText("Firefox")).toBeTruthy();
    expect(screen.getByText(/apt: firefox-esr/)).toBeTruthy();
    expect(screen.getByText(/winget: Mozilla.Firefox/)).toBeTruthy();
    fireEvent.click(screen.getByText("Change"));
    const dlg = await screen.findByRole("dialog");
    fireEvent.change(within(dlg).getByLabelText(/Debian/), {
      target: { value: "firefox" },
    });
    fireEvent.click(within(dlg).getByText("Save"));
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith(
        "c1",
        expect.objectContaining({ apt_name: "firefox", name: "Firefox" }),
      ),
    );
    fireEvent.click(screen.getByText("Delete"));
    const confirm = await screen.findByRole("dialog");
    expect(within(confirm).getByText(/Nothing is uninstalled/)).toBeTruthy();
    fireEvent.click(within(confirm).getByText("Delete"));
    await waitFor(() => expect(del).toHaveBeenCalledWith("c1"));
  });

  it("is read-only for people who are not admins", async () => {
    role = "viewer";
    items = [item()];
    show();
    expect(await screen.findByText("Firefox")).toBeTruthy();
    for (const name of ["Add a program", "Install…", "Remove…", "Change"])
      expect(screen.queryByText(name)).toBeNull();
  });

  it("installs on chosen machines that are set up, with the options asked for", async () => {
    items = [item()];
    deployResult = {
      batch_id: null,
      created: [job()],
      skipped: [],
    };
    show();
    fireEvent.click(await screen.findByText("Install…"));
    const dlg = await screen.findByRole("dialog");
    expect(await within(dlg).findByText("web-01")).toBeTruthy();
    expect(within(dlg).queryByText("not-set-up")).toBeNull(); // not opted in
    const ask = within(dlg).getByText("Ask to install") as HTMLButtonElement;
    expect(ask.disabled).toBe(true);
    fireEvent.click(within(dlg).getByLabelText(/web-01/));
    fireEvent.click(within(dlg).getByLabelText(/Restart afterwards/));
    fireEvent.click(within(dlg).getByLabelText(/Run now even outside/));
    fireEvent.change(within(dlg).getByLabelText(/temporary reason/), {
      target: { value: "2" },
    });
    fireEvent.click(ask);
    await waitFor(() =>
      expect(deploy).toHaveBeenCalledWith({
        catalog_id: "c1",
        action: "install",
        agent_ids: ["m1"],
        group_id: null,
        dry_run: false,
        reboot: "if_needed",
        ignore_window: true,
        max_attempts: 2,
      }),
    );
    expect(await screen.findByText(/1 request was made/)).toBeTruthy();
  });

  it("removes on a whole group, a preview never asks for a restart, and skipped machines are explained", async () => {
    items = [item()];
    deployResult = {
      batch_id: "b1",
      created: [
        job({ id: "a", batch_id: "b1" }),
        job({ id: "b", batch_id: "b1" }),
      ],
      skipped: [
        {
          agent_id: "m9",
          hostname: "old-box",
          code: "AGENT_TOO_OLD",
          reason: "needs agent 0.9.0",
        },
      ],
    };
    show();
    fireEvent.click(await screen.findByText("Remove…"));
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/and nothing else/)).toBeTruthy();
    fireEvent.click(within(dlg).getByLabelText("A whole group"));
    fireEvent.change(await within(dlg).findByLabelText("Group"), {
      target: { value: "g1" },
    });
    fireEvent.click(within(dlg).getByLabelText(/Restart afterwards/));
    fireEvent.click(within(dlg).getByLabelText(/Preview only/));
    fireEvent.click(within(dlg).getByText("Preview"));
    await waitFor(() =>
      expect(deploy).toHaveBeenCalledWith(
        expect.objectContaining({
          action: "remove",
          agent_ids: [],
          group_id: "g1",
          dry_run: true,
          reboot: "never",
        }),
      ),
    );
    expect(await screen.findByText(/2 requests were made/)).toBeTruthy();
    expect(screen.getByText("old-box")).toBeTruthy();
    expect(screen.getByText(/needs agent 0.9.0/)).toBeTruthy();
    fireEvent.click(screen.getByText("Approve all"));
    await waitFor(() => expect(approveBatch).toHaveBeenCalledWith("b1"));
    expect(await screen.findByText(/Approved 2/)).toBeTruthy();
  });

  it("shows an error from the server", async () => {
    items = [item()];
    deploy.mockRejectedValueOnce(new Error("Group not found"));
    show();
    fireEvent.click(await screen.findByText("Install…"));
    const dlg = await screen.findByRole("dialog");
    fireEvent.click(within(dlg).getByLabelText("A whole group"));
    fireEvent.change(await within(dlg).findByLabelText("Group"), {
      target: { value: "g1" },
    });
    fireEvent.click(within(dlg).getByText("Ask to install"));
    expect(await screen.findByText(/Group not found/)).toBeTruthy();
  });
});

describe("software requests on the Jobs page", () => {
  it("names the program, counts the batch and approves all of it at once", async () => {
    jobList = [
      job({ id: "a", batch_id: "b1", hostname: "web-01" }),
      job({ id: "b", batch_id: "b1", hostname: "web-02" }),
    ];
    show("jobs");
    expect((await screen.findAllByText("Firefox")).length).toBe(2);
    expect(screen.getAllByText("2 machines in this request").length).toBe(2);
    expect(screen.getAllByText("Install software").length).toBe(2);
    fireEvent.click(screen.getAllByText("Approve all in this request")[0]);
    await waitFor(() => expect(approveBatch).toHaveBeenCalledWith("b1"));
    expect(await screen.findByText(/Approved 2/)).toBeTruthy();
  });

  it("offers no approve-all for a single request or one that needs another admin", async () => {
    jobList = [job({ id: "a", batch_id: "b1" })];
    show("jobs");
    await screen.findByText("web-01");
    expect(screen.queryByText("Approve all in this request")).toBeNull();
    cleanup();
    jobList = [
      job({ id: "a", batch_id: "b1", can_approve: false }),
      job({ id: "b", batch_id: "b1", can_approve: false }),
    ];
    show("jobs");
    await screen.findAllByText("Firefox");
    expect(screen.queryByText("Approve all in this request")).toBeNull();
  });

  it("describes what an install or a removal will do in the approval box, and has no 'try again'", async () => {
    jobList = [
      job({ id: "i" }),
      job({
        id: "f",
        status: "failed",
        can_approve: false,
        kind: "remove_software",
      }),
    ];
    show("jobs");
    const approve = await screen.findByText("Approve");
    expect(screen.queryByText("Try again")).toBeNull();
    fireEvent.click(approve);
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/will install/)).toBeTruthy();
    expect(
      within(dlg).getByText(/already installed is left alone/),
    ).toBeTruthy();
  });

  it("labels the audit entries", () => {
    for (const action of ["catalog.create", "catalog.update", "catalog.delete"])
      expect(auditLabel({ action, target: null, detail: {} })).not.toBe(action);
    expect(
      auditLabel({
        action: "job.request",
        target: null,
        detail: {
          kind: "remove_software",
          catalog_item: "Firefox",
          hostname: "web-01",
        },
      }),
    ).toContain("remove software");
  });
});
