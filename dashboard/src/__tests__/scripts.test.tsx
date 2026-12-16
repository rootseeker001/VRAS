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
import {
  JOB_KIND_LABEL,
  isNoRetryKind,
  type DeployResult,
  type Job,
  type Script,
  type ScriptInput,
  type ScriptRunInput,
} from "../lib/types";

let role: "admin" | "viewer" = "admin";
let scripts: Script[] = [];
let runResult: DeployResult = { batch_id: null, created: [], skipped: [] };

const script = (over: Partial<Script> = {}): Script => ({
  id: "s1",
  name: "Clear temp",
  shell: "bash",
  description: "Empty /tmp/old",
  body: "rm -rf /tmp/old\n",
  sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  version: 1,
  author_email: "ann@example.com",
  approved: false,
  approved_version: null,
  approved_by_email: null,
  approved_at: null,
  can_approve: true,
  created_at: "2030-01-01T00:00:00Z",
  updated_at: "2030-01-01T00:00:00Z",
  ...over,
});

const add = vi
  .fn<(b: ScriptInput) => Promise<Script>>()
  .mockImplementation(async (b) => script({ ...b }));
const update = vi
  .fn<(id: string, b: ScriptInput) => Promise<Script>>()
  .mockImplementation(async (id, b) => script({ id, ...b }));
const del = vi.fn<(id: string) => Promise<void>>().mockResolvedValue(undefined);
const approve = vi
  .fn<(id: string) => Promise<Script>>()
  .mockImplementation(async (id) => script({ id, approved: true }));
const run = vi
  .fn<(id: string, b: ScriptRunInput) => Promise<DeployResult>>()
  .mockImplementation(async () => runResult);
const approveBatch = vi
  .fn<(id: string) => Promise<{ approved: number; skipped: number }>>()
  .mockResolvedValue({ approved: 2, skipped: 0 });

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
          scripts_enabled: true,
        },
        {
          agent_id: "m2",
          hostname: "web-02",
          display_name: null,
          os_type: "linux",
          os_version: "Ubuntu 22.04",
          is_active: true,
          jobs_enabled: true,
          scripts_enabled: false,
        },
        {
          agent_id: "w1",
          hostname: "desk-01",
          display_name: null,
          os_type: "windows",
          os_version: "Windows 11",
          is_active: true,
          jobs_enabled: true,
          scripts_enabled: true,
        },
      ],
      total: 3,
    })),
    scripts: vi.fn(async () => scripts),
    addScript: (b: ScriptInput) => add(b),
    updateScript: (id: string, b: ScriptInput) => update(id, b),
    deleteScript: (id: string) => del(id),
    approveScript: (id: string) => approve(id),
    runScript: (id: string, b: ScriptRunInput) => run(id, b),
    approveBatch: (id: string) => approveBatch(id),
  },
}));

import { Scripts } from "../pages/Scripts";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Scripts />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "admin";
  scripts = [];
  runResult = { batch_id: null, created: [], skipped: [] };
  vi.clearAllMocks();
});
afterEach(cleanup);

describe("the scripts page", () => {
  it("is for admins only", () => {
    role = "viewer";
    show();
    expect(screen.getByText(/Only admins can see/)).toBeTruthy();
    expect(screen.queryByText("Add a script")).toBeNull();
  });

  it("explains the empty library and saves a trimmed script with its warning visible", async () => {
    show();
    expect(await screen.findByText("No scripts yet")).toBeTruthy();
    fireEvent.click(screen.getByText("Add a script"));
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByRole("note").textContent).toMatch(
      /Never put passwords/,
    );
    const save = within(dlg).getByText("Save") as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.change(within(dlg).getByLabelText("Name"), {
      target: { value: "  Flush DNS " },
    });
    expect(save.disabled).toBe(true); // a name alone is not enough
    fireEvent.change(within(dlg).getByLabelText("Runs on"), {
      target: { value: "powershell" },
    });
    fireEvent.change(within(dlg).getByLabelText("Script"), {
      target: { value: "Clear-DnsClientCache\n" },
    });
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() =>
      expect(add).toHaveBeenCalledWith({
        name: "Flush DNS",
        shell: "powershell",
        description: "",
        body: "Clear-DnsClientCache\n",
      }),
    );
  });

  it("shows whether each script is approved and who approved it", async () => {
    scripts = [
      script(),
      script({
        id: "s2",
        name: "Flush DNS",
        shell: "powershell",
        approved: true,
        approved_version: 1,
        approved_by_email: "bob@example.com",
        approved_at: "2030-01-02T00:00:00Z",
      }),
    ];
    show();
    expect(await screen.findByText("Clear temp")).toBeTruthy();
    expect(screen.getByText("needs approval")).toBeTruthy();
    expect(screen.getByText("approved")).toBeTruthy();
    expect(screen.getByText(/approved by bob@example.com/)).toBeTruthy();
    expect(screen.getByText("Preview…")).toBeTruthy(); // unapproved: preview only
    expect(screen.getByText("Run…")).toBeTruthy();
  });

  it("lets someone other than the last editor approve, and disables it for the editor", async () => {
    scripts = [
      script({ can_approve: false }),
      script({ id: "s2", name: "Other", can_approve: true }),
    ];
    show();
    await screen.findByText("Clear temp");
    const buttons = screen.getAllByText("Approve") as HTMLButtonElement[];
    expect(buttons[0].disabled).toBe(true);
    expect(buttons[0].title).toMatch(/Another admin/);
    expect(buttons[1].disabled).toBe(false);
    fireEvent.click(buttons[1]);
    await waitFor(() => expect(approve).toHaveBeenCalledWith("s2"));
  });

  it("warns when a change to the text will need approving again", async () => {
    scripts = [script({ approved: true, approved_version: 1 })];
    show();
    await screen.findByText("Clear temp");
    fireEvent.click(screen.getByText("Change"));
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).queryByRole("status")).toBeNull();
    fireEvent.change(within(dlg).getByLabelText("Script"), {
      target: { value: "echo hi\n" },
    });
    expect(within(dlg).getByRole("status").textContent).toMatch(
      /approved again/,
    );
    fireEvent.click(within(dlg).getByText("Save"));
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith(
        "s1",
        expect.objectContaining({ body: "echo hi\n" }),
      ),
    );
  });

  it("only offers a preview for an unapproved script and only machines of the right kind", async () => {
    scripts = [script()];
    show();
    fireEvent.click(await screen.findByText("Preview…"));
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/has not been approved yet/)).toBeTruthy();
    const preview = within(dlg).getByLabelText(
      /Preview only/,
    ) as HTMLInputElement;
    expect(preview.checked && preview.disabled).toBe(true);
    expect(await within(dlg).findByText(/web-01/)).toBeTruthy();
    expect(within(dlg).queryByText(/desk-01/)).toBeNull(); // a Windows machine cannot run bash
    expect(within(dlg).getByText(/scripts not switched on here/)).toBeTruthy();
    fireEvent.click(within(dlg).getByLabelText(/web-01/));
    runResult = { batch_id: null, created: [], skipped: [] };
    fireEvent.click(within(dlg).getByText("Preview"));
    await waitFor(() =>
      expect(run).toHaveBeenCalledWith("s1", {
        agent_ids: ["m1"],
        group_id: null,
        dry_run: true,
        ignore_window: false,
        timeout_seconds: 300,
      }),
    );
  });

  it("runs an approved script on a group, reports what was skipped and can approve the batch", async () => {
    scripts = [script({ approved: true, approved_version: 1 })];
    runResult = {
      batch_id: "b1",
      created: [
        {
          id: "j1",
          status: "pending_approval",
          can_approve: true,
        } as unknown as Job,
        {
          id: "j2",
          status: "pending_approval",
          can_approve: true,
        } as unknown as Job,
      ],
      skipped: [
        {
          agent_id: "w1",
          hostname: "desk-01",
          code: "WRONG_SHELL",
          reason: "This is a bash script; it only runs on Linux machines.",
        },
      ],
    };
    show();
    fireEvent.click(await screen.findByText("Run…"));
    const dlg = await screen.findByRole("dialog");
    fireEvent.click(within(dlg).getByLabelText("A whole group"));
    fireEvent.change(await within(dlg).findByLabelText("Group"), {
      target: { value: "g1" },
    });
    fireEvent.change(within(dlg).getByLabelText("Stop it after"), {
      target: { value: "120" },
    });
    fireEvent.click(within(dlg).getByLabelText(/Run now even outside/));
    fireEvent.click(within(dlg).getByText("Ask to run"));
    await waitFor(() =>
      expect(run).toHaveBeenCalledWith("s1", {
        agent_ids: [],
        group_id: "g1",
        dry_run: false,
        ignore_window: true,
        timeout_seconds: 120,
      }),
    );
    expect(await within(dlg).findByText(/2 requests were made/)).toBeTruthy();
    expect(within(dlg).getByText(/only runs on Linux/)).toBeTruthy();
    fireEvent.click(within(dlg).getByText("Approve all"));
    await waitFor(() => expect(approveBatch).toHaveBeenCalledWith("b1"));
    expect(await within(dlg).findByText(/Approved 2/)).toBeTruthy();
  });

  it("asks before deleting and then deletes", async () => {
    scripts = [script()];
    show();
    await screen.findByText("Clear temp");
    fireEvent.click(screen.getByText("Delete"));
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/Nothing changes on any/)).toBeTruthy();
    expect(del).not.toHaveBeenCalled();
    fireEvent.click(within(dlg).getByText("Delete"));
    await waitFor(() => expect(del).toHaveBeenCalledWith("s1"));
  });
});

describe("script requests elsewhere", () => {
  it("are labelled and never offered 'Try again'", () => {
    expect(JOB_KIND_LABEL.run_script).toBe("Run script");
    expect(isNoRetryKind("run_script")).toBe(true);
    expect(isNoRetryKind("install_software")).toBe(true);
    expect(isNoRetryKind("upgrade_packages")).toBe(false);
  });

  it("read well in the audit log without showing any script text", () => {
    expect(
      auditLabel({
        action: "job.request",
        target: "x",
        detail: {
          kind: "run_script",
          hostname: "web-01",
          script: "Clear temp",
          packages: [],
        },
      }),
    ).toBe("asked a machine to run a script: Clear temp, web-01");
    expect(
      auditLabel({
        action: "script.approve",
        target: "s1",
        detail: { name: "Clear temp", version: 2 },
      }),
    ).toBe("approved a script: Clear temp");
  });
});
