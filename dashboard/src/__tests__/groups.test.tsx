import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Group, Machine } from "../lib/types";

let role = "admin";
let groups: Group[];
const machine = (id: string, hostname: string, ids: string[]): Machine => ({
  agent_id: id,
  hostname,
  display_name: null,
  os_families: ["linux"],
  os_type: "linux",
  os_version: "Ubuntu 22.04",
  ip_address: "10.0.0.1",
  last_seen_at: new Date().toISOString(),
  is_active: true,
  stale: false,
  groups: groups.filter((g) => ids.includes(g.id)),
  risk_summary: { critical: 0, high: 0, medium: 0, low: 0 },
  lifecycle: null,
  updates: null,
  jobs_enabled: false,
  reboot_enabled: false,
  scripts_enabled: false,
});

const createGroup = vi.fn(async (name: string) => ({
  id: "g9",
  name,
  machine_count: 0,
}));
const renameGroup = vi.fn(async (id: string, name: string) => ({
  id,
  name,
  machine_count: 1,
}));
const deleteGroup = vi.fn(async () => undefined);
const setGroupMachines = vi.fn(async (id: string) => ({
  id,
  name: "Prod",
  machine_count: 2,
}));
const actions = vi.fn(async () => ({
  actions: [],
  no_fix: [],
  open_findings: 0,
  top_actions_pct: 0,
  top_actions_count: 0,
}));

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => groups),
    machines: vi.fn(async () => ({
      items: [machine("m1", "web-01", ["g1"]), machine("m2", "web-02", [])],
      total: 2,
    })),
    createGroup: (...a: unknown[]) => createGroup(...(a as [string])),
    renameGroup: (...a: unknown[]) => renameGroup(...(a as [string, string])),
    deleteGroup: (...a: unknown[]) => deleteGroup(...(a as [])),
    setGroupMachines: (...a: unknown[]) => setGroupMachines(...(a as [string])),
    actions: (...a: unknown[]) => actions(...(a as [])),
  },
}));

import { Groups } from "../pages/Groups";
import { Actions } from "../pages/Actions";
import { Machines } from "../pages/Machines";

function show(ui: React.ReactElement, url = "/groups") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  role = "admin";
  groups = [
    { id: "g1", name: "Prod", machine_count: 1 },
    { id: "g2", name: "Lab", machine_count: 0 },
  ];
});

describe("Groups page", () => {
  it("lists groups with counts and links to the filtered pages", async () => {
    show(<Groups />);
    expect(await screen.findByText("Prod")).toBeInTheDocument();
    expect(screen.getByText("Lab")).toBeInTheDocument();
    const links = screen.getAllByRole("link", { name: "Risks" });
    expect(links[0]).toHaveAttribute("href", "/risks?group=g1");
  });

  it("lets an admin create a group", async () => {
    show(<Groups />);
    await screen.findByText("Prod");
    fireEvent.change(screen.getByLabelText("New group"), {
      target: { value: "  Finance " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create group" }));
    await waitFor(() => expect(createGroup).toHaveBeenCalledWith("Finance"));
  });

  it("saves the machines ticked in the picker, starting from the current members", async () => {
    show(<Groups />);
    await screen.findByText("Prod");
    fireEvent.click(screen.getAllByText("Choose machines")[0]);
    const web1 = await screen.findByRole("checkbox", { name: /web-01/ });
    const web2 = screen.getByRole("checkbox", { name: /web-02/ });
    expect(web1).toBeChecked();
    expect(web2).not.toBeChecked();
    fireEvent.click(web2);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(setGroupMachines).toHaveBeenCalled());
    expect(setGroupMachines.mock.calls[0]).toEqual(["g1", ["m1", "m2"]]);
  });

  it("renames and deletes after confirmation", async () => {
    show(<Groups />);
    await screen.findByText("Prod");
    fireEvent.click(screen.getAllByText("Rename")[0]);
    const input = await screen.findByLabelText("Group name");
    fireEvent.change(input, { target: { value: "Production" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(renameGroup).toHaveBeenCalledWith("g1", "Production"),
    );
    fireEvent.click(screen.getAllByText("Delete")[1]);
    expect(
      await screen.findByText(/stay\s+exactly as they are/),
    ).toBeInTheDocument();
    expect(deleteGroup).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Delete group" }));
    await waitFor(() => expect(deleteGroup).toHaveBeenCalled());
  });

  it("is read-only for viewers", async () => {
    role = "viewer";
    show(<Groups />);
    await screen.findByText("Prod");
    expect(screen.queryByLabelText("New group")).toBeNull();
    expect(screen.queryByText("Rename")).toBeNull();
    expect(screen.queryByText("Delete")).toBeNull();
  });
});

describe("Group filter on other pages", () => {
  it("Actions sends the group from the address to the server", async () => {
    show(<Actions />, "/actions?group=g1");
    await waitFor(() => expect(actions).toHaveBeenCalledWith(undefined, "g1"));
    expect(await screen.findByLabelText("Group")).toHaveValue("g1");
  });

  it("clears a group that no longer exists instead of showing an error", async () => {
    show(<Actions />, "/actions?group=gone");
    await waitFor(() =>
      expect(actions).toHaveBeenLastCalledWith(undefined, ""),
    );
  });

  it("Machines shows each machine's groups and filters by group", async () => {
    show(<Machines />, "/machines?group=g1");
    expect(await screen.findByText("web-01")).toBeInTheDocument();
    expect(screen.queryByText("web-02")).toBeNull();
    expect(screen.getAllByText("Prod").length).toBeGreaterThan(0);
    fireEvent.change(await screen.findByLabelText("Group"), {
      target: { value: "" },
    });
    expect(await screen.findByText("web-02")).toBeInTheDocument();
  });
});
