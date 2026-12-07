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
import type { MaintenanceWindow, MaintenanceWindowInput } from "../lib/types";

let role: "admin" | "viewer" = "admin";
let windows: MaintenanceWindow[] = [];

const win = (over: Partial<MaintenanceWindow> = {}): MaintenanceWindow => ({
  id: "w1",
  name: "Sunday night",
  group_id: null,
  group_name: null,
  days: [6],
  start_time: "02:00:00",
  duration_minutes: 120,
  timezone: "Asia/Karachi",
  is_active: true,
  summary: "Sun 02:00-04:00 (Asia/Karachi)",
  machine_count: 5,
  next_start: "2030-01-05T21:00:00Z",
  ...over,
});

const create = vi.fn(async (b: MaintenanceWindowInput) => win({ ...b }));
const update = vi.fn(async (id: string, b: MaintenanceWindowInput) =>
  win({ id, ...b }),
);
const del = vi.fn<(id: string) => Promise<void>>().mockResolvedValue();

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => [
      { id: "g1", name: "Production", machine_count: 2 },
    ]),
    maintenanceWindows: vi.fn(async () => windows),
    createMaintenanceWindow: (b: MaintenanceWindowInput) => create(b),
    updateMaintenanceWindow: (id: string, b: MaintenanceWindowInput) =>
      update(id, b),
    deleteMaintenanceWindow: (id: string) => del(id),
  },
}));

import { Maintenance } from "../pages/Maintenance";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Maintenance />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "admin";
  windows = [];
  vi.clearAllMocks();
});
afterEach(cleanup);

describe("Maintenance windows page", () => {
  it("explains what happens with no windows", async () => {
    show();
    expect(await screen.findByText("No maintenance windows")).toBeTruthy();
  });

  it("creates a window from the form", async () => {
    show();
    fireEvent.click(await screen.findByText("New window"));
    const dlg = await screen.findByRole("dialog");
    const save = within(dlg).getByText("Save") as HTMLButtonElement;
    expect(save.disabled).toBe(true); // a name is needed
    fireEvent.change(within(dlg).getByLabelText("Name"), {
      target: { value: "Patch night" },
    });
    fireEvent.click(within(dlg).getByLabelText("Mon"));
    fireEvent.change(within(dlg).getByLabelText("Starts at"), {
      target: { value: "03:30" },
    });
    fireEvent.change(within(dlg).getByLabelText("Stays open for"), {
      target: { value: "240" },
    });
    fireEvent.change(within(dlg).getByLabelText("Applies to"), {
      target: { value: "g1" },
    });
    fireEvent.click(save);
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    const body = create.mock.calls[0]![0];
    expect(body).toMatchObject({
      name: "Patch night",
      group_id: "g1",
      days: [0, 6],
      start_time: "03:30",
      duration_minutes: 240,
      is_active: true,
    });
    expect(body.timezone.length).toBeGreaterThan(0);
  });

  it("will not save with no day ticked", async () => {
    show();
    fireEvent.click(await screen.findByText("New window"));
    const dlg = await screen.findByRole("dialog");
    fireEvent.change(within(dlg).getByLabelText("Name"), {
      target: { value: "x" },
    });
    fireEvent.click(within(dlg).getByLabelText("Sun")); // the default day
    expect((within(dlg).getByText("Save") as HTMLButtonElement).disabled).toBe(
      true,
    );
  });

  it("lists windows and edits one, trimming the seconds off the start time", async () => {
    windows = [win()];
    show();
    expect(await screen.findByText("Sunday night")).toBeTruthy();
    expect(screen.getByText("Sun 02:00-04:00 (Asia/Karachi)")).toBeTruthy();
    expect(screen.getByText(/5 machines/)).toBeTruthy();
    fireEvent.click(screen.getByText("Change"));
    const dlg = await screen.findByRole("dialog");
    expect(
      (within(dlg).getByLabelText("Starts at") as HTMLInputElement).value,
    ).toBe("02:00");
    fireEvent.click(within(dlg).getByText("Save"));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0]![0]).toBe("w1");
    expect(update.mock.calls[0]![1].start_time).toBe("02:00");
  });

  it("asks before deleting", async () => {
    windows = [win()];
    show();
    fireEvent.click(await screen.findByText("Delete"));
    const dlg = await screen.findByRole("dialog");
    expect(del).not.toHaveBeenCalled();
    fireEvent.click(within(dlg).getByText("Delete window"));
    await waitFor(() => expect(del).toHaveBeenCalledWith("w1"));
  });

  it("is read-only for viewers", async () => {
    role = "viewer";
    windows = [win({ is_active: false })];
    show();
    expect(await screen.findByText("Sunday night")).toBeTruthy();
    expect(screen.getByText("not in use")).toBeTruthy();
    expect(screen.queryByText("New window")).toBeNull();
    expect(screen.queryByText("Change")).toBeNull();
    expect(screen.queryByText("Delete")).toBeNull();
  });
});
