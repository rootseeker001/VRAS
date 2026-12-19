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
import type { Policy, PolicyInput, PolicyStatus } from "../lib/types";

let role: "admin" | "viewer" = "admin";
let policies: Policy[] = [];

const policy = (over: Partial<Policy> = {}): Policy => ({
  id: "p1",
  name: "Security patches",
  is_active: true,
  scope: "security",
  auto_approve: false,
  auto_approve_active: false,
  needs_confirmation: false,
  can_confirm: false,
  confirmed_by: null,
  reboot: false,
  max_attempts: 1,
  exclude: ["kernel*"],
  soak_days: 2,
  min_success_pct: 90,
  rings: [
    { position: 1, group_id: "g1", group_name: "Canary", machine_count: 1 },
    { position: 2, group_id: "g2", group_name: "Everyone", machine_count: 9 },
  ],
  updated_by_email: "a@example.com",
  created_at: "2030-01-01T00:00:00Z",
  updated_at: "2030-01-01T00:00:00Z",
  ...over,
});

const status: PolicyStatus = {
  jobs_configured: true,
  rings: [
    {
      position: 1,
      group_name: "Canary",
      machines: 1,
      ready: 1,
      updates_waiting: 2,
      open: 2,
      held: 0,
      succeeded: 3,
      failed: 1,
      in_progress: 0,
    },
    {
      position: 2,
      group_name: "Everyone",
      machines: 9,
      ready: 8,
      updates_waiting: 2,
      open: 0,
      held: 2,
      succeeded: 0,
      failed: 0,
      in_progress: 0,
    },
  ],
  held: [
    {
      ring: 2,
      name: "openssl",
      version: "3.0.2-0ubuntu1.15",
      state: "paused",
      detail: "0 of 1 succeeded in the previous ring (needs 90%)",
    },
  ],
};

const create = vi.fn(async (b: PolicyInput) => policy({ name: b.name }));
const update = vi.fn(async (id: string, b: PolicyInput) =>
  policy({ id, name: b.name }),
);
const del = vi.fn<(id: string) => Promise<void>>().mockResolvedValue();
const confirmP = vi.fn(async (id: string) => policy({ id }));

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => [
      { id: "g1", name: "Canary", machine_count: 1 },
      { id: "g2", name: "Everyone", machine_count: 9 },
      { id: "g3", name: "Servers", machine_count: 4 },
    ]),
    policies: vi.fn(async () => policies),
    createPolicy: (b: PolicyInput) => create(b),
    updatePolicy: (id: string, b: PolicyInput) => update(id, b),
    deletePolicy: (id: string) => del(id),
    confirmPolicy: (id: string) => confirmP(id),
    policyStatus: vi.fn(async () => status),
  },
}));

import { Policies } from "../pages/Policies";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Policies />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "admin";
  policies = [];
  vi.clearAllMocks();
});
afterEach(cleanup);

describe("Update policies page", () => {
  it("says what happens with no policy", async () => {
    show();
    expect(await screen.findByText("No update policies")).toBeTruthy();
  });

  it("builds a two-ring policy and sends the rings in order", async () => {
    show();
    fireEvent.click(await screen.findByText("New policy"));
    const dlg = await screen.findByRole("dialog");
    const save = within(dlg).getByText("Save") as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.change(within(dlg).getByLabelText("Name"), {
      target: { value: "Patch Tuesday" },
    });
    const add = () => within(dlg).getByLabelText("Add a ring");
    await waitFor(() => expect(add()).toBeTruthy());
    fireEvent.change(add(), { target: { value: "g2" } });
    fireEvent.change(add(), { target: { value: "g1" } });
    fireEvent.click(within(dlg).getByLabelText("Move Canary earlier"));
    fireEvent.click(
      within(dlg).getByLabelText(/Approve requests automatically/),
    );
    fireEvent.change(
      within(dlg).getByLabelText("Wait after each ring (days)"),
      {
        target: { value: "5" },
      },
    );
    fireEvent.change(within(dlg).getByLabelText("Machines that must succeed"), {
      target: { value: "80" },
    });
    fireEvent.change(within(dlg).getByLabelText("Never touch these packages"), {
      target: { value: "mysql-server, kernel*" },
    });
    fireEvent.click(save);
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create.mock.calls[0]![0]).toMatchObject({
      name: "Patch Tuesday",
      rings: ["g1", "g2"],
      scope: "security",
      auto_approve: true,
      soak_days: 5,
      min_success_pct: 80,
      exclude: ["mysql-server", "kernel*"],
    });
  });

  it("will not approve all updates by itself", async () => {
    show();
    fireEvent.click(await screen.findByText("New policy"));
    const dlg = await screen.findByRole("dialog");
    const auto = within(dlg).getByLabelText(
      /Approve requests automatically/,
    ) as HTMLInputElement;
    fireEvent.click(auto);
    expect(auto.checked).toBe(true);
    fireEvent.click(within(dlg).getByLabelText("All waiting updates"));
    expect(auto.checked).toBe(false);
    expect(auto.disabled).toBe(true);
  });

  it("shows a policy, its state and its roll-out status", async () => {
    policies = [policy({ auto_approve_active: true, auto_approve: true })];
    show();
    expect(await screen.findByText("Security patches")).toBeTruthy();
    expect(screen.getByText("approves by itself")).toBeTruthy();
    expect(screen.getByText(/Canary → Everyone/)).toBeTruthy();
    fireEvent.click(screen.getByText("Status"));
    expect(await screen.findByText(/0 of 1 succeeded/)).toBeTruthy();
    expect(screen.getByText("3 / 1 / 0")).toBeTruthy();
  });

  it("lets the second admin confirm, and only then", async () => {
    policies = [
      policy({
        auto_approve: true,
        needs_confirmation: true,
        can_confirm: true,
      }),
    ];
    show();
    expect(
      await screen.findByText("waiting for a second admin to confirm"),
    ).toBeTruthy();
    fireEvent.click(screen.getByText("Confirm automatic approval"));
    await waitFor(() => expect(confirmP).toHaveBeenCalledWith("p1"));
  });

  it("does not offer confirm to the person who set it up", async () => {
    policies = [policy({ auto_approve: true, needs_confirmation: true })];
    show();
    await screen.findByText("waiting for a second admin to confirm");
    expect(screen.queryByText("Confirm automatic approval")).toBeNull();
  });

  it("edits and deletes after asking", async () => {
    policies = [policy()];
    show();
    fireEvent.click(await screen.findByText("Change"));
    const dlg = await screen.findByRole("dialog");
    fireEvent.click(within(dlg).getByText("Save"));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0]![1].rings).toEqual(["g1", "g2"]);
    fireEvent.click(screen.getByText("Delete"));
    const ask = await screen.findByRole("dialog");
    expect(del).not.toHaveBeenCalled();
    fireEvent.click(within(ask).getByText("Delete policy"));
    await waitFor(() => expect(del).toHaveBeenCalledWith("p1"));
  });

  it("pauses and resumes from the card without opening the form", async () => {
    policies = [policy()];
    const { unmount } = show();
    fireEvent.click(await screen.findByText("Pause"));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0]![1].is_active).toBe(false);
    expect(update.mock.calls[0]![1].rings).toEqual(["g1", "g2"]);
    unmount();
    cleanup();
    policies = [policy({ is_active: false })];
    show();
    fireEvent.click(await screen.findByText("Resume"));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(2));
    expect(update.mock.calls[1]![1].is_active).toBe(true);
  });

  it("is read-only for viewers", async () => {
    role = "viewer";
    policies = [policy({ is_active: false })];
    show();
    expect(await screen.findByText("Security patches")).toBeTruthy();
    expect(screen.getByText("paused")).toBeTruthy();
    expect(screen.queryByText("Pause")).toBeNull();
    expect(screen.queryByText("Resume")).toBeNull();
    expect(screen.queryByText("New policy")).toBeNull();
    expect(screen.queryByText("Change")).toBeNull();
    expect(screen.queryByText("Delete")).toBeNull();
    expect(screen.getByText("Status")).toBeTruthy();
  });
});
