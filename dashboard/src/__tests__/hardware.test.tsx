import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  formatGb,
  formatRam,
  formatUptime,
  lifecycleBadge,
} from "../lib/format";
import { REPORT_TYPES, REPORT_TYPE_LABELS } from "../lib/types";
import type {
  Hardware,
  Lifecycle,
  Machine,
  MachineUpdates,
} from "../lib/types";

let role = "admin";
let hardware: Hardware | null = null;
let hardwareError: Error | null = null;

const machine = (
  id: string,
  hostname: string,
  lifecycle: Lifecycle | null,
): Machine => ({
  agent_id: id,
  hostname,
  display_name: null,
  os_families: ["linux"],
  os_type: "linux",
  os_version: "Ubuntu 18.04.6 LTS",
  ip_address: "10.0.0.1",
  last_seen_at: new Date().toISOString(),
  is_active: true,
  stale: false,
  groups: [],
  risk_summary: { critical: 0, high: 0, medium: 0, low: 0 },
  lifecycle,
  updates: null,
  jobs_enabled: false,
  reboot_enabled: false,
  scripts_enabled: false,
});

const updates: MachineUpdates | null = null;
const machineUpdates = vi.fn(async (id: string) => {
  void id;
  return updates;
});
const machineHardware = vi.fn(async (id: string) => {
  void id;
  if (hardwareError) throw hardwareError;
  return hardware;
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => []),
    machines: vi.fn(async () => ({
      items: [
        machine("m1", "old-box", {
          name: "Ubuntu 18.04 LTS",
          ends_on: "2023-05-31",
          status: "ended",
        }),
        machine("m2", "soon-box", {
          name: "Ubuntu 22.04 LTS",
          ends_on: "2027-06-01",
          status: "ending_soon",
        }),
        machine("m3", "fine-box", {
          name: "Ubuntu 24.04 LTS",
          ends_on: "2029-05-31",
          status: "supported",
        }),
        machine("m4", "unknown-box", null),
      ],
      total: 4,
    })),
    machineHardware: (...a: unknown[]) => machineHardware(...(a as [string])),
    machineUpdates: (...a: unknown[]) => machineUpdates(...(a as [string])),
  },
}));

import { Machines } from "../pages/Machines";

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Machines />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const FULL: Hardware = {
  agent_id: "m1",
  updated_at: new Date().toISOString(),
  os_name: "Ubuntu 18.04.6 LTS",
  os_build: "5.4.0-170-generic",
  os_edition: null,
  manufacturer: "Dell Inc.",
  model: "Latitude 7420",
  serial_number: "ABC123",
  cpu_model: "Intel Core i7-1185G7",
  cpu_cores: 8,
  ram_mb: 16290,
  disks: [{ name: "/", total_gb: 476.5, free_gb: 120.2 }],
  mac_addresses: ["aa:bb:cc:dd:ee:ff"],
  uptime_seconds: 3 * 86400 + 4 * 3600,
  reboot_required: true,
};

beforeEach(() => {
  role = "admin";
  hardware = FULL;
  hardwareError = null;
  machineHardware.mockClear();
});

describe("end-of-support labels", () => {
  it("flags ended and ending-soon systems and leaves the rest alone", async () => {
    renderPage();
    expect(await screen.findByText("Support ended 2023-05-31")).toBeTruthy();
    expect(screen.getByText("Support ends 2027-06-01")).toBeTruthy();
    expect(screen.queryByText(/2029-05-31/)).toBeNull();
    expect(screen.getAllByText(/Support (ended|ends)/)).toHaveLength(2);
  });

  it("badge text covers every case", () => {
    const l = (status: Lifecycle["status"], ends_on: string | null) => ({
      name: "X",
      status,
      ends_on,
    });
    expect(lifecycleBadge(null)).toBeNull();
    expect(lifecycleBadge(l("supported", "2030-01-01"))).toBeNull();
    expect(lifecycleBadge(l("ending_soon", null))).toBe("Support ending soon");
    expect(lifecycleBadge(l("ended", null))).toBe("Support ended");
  });
});

describe("machine details", () => {
  it("shows the reported hardware", async () => {
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for old-box"));
    const dlg = await screen.findByRole("dialog");
    expect(await within(dlg).findByText("Latitude 7420")).toBeTruthy();
    expect(within(dlg).getByText("Dell Inc.")).toBeTruthy();
    expect(within(dlg).getByText("ABC123")).toBeTruthy();
    expect(within(dlg).getByText("aa:bb:cc:dd:ee:ff")).toBeTruthy();
    expect(within(dlg).getByText(/120 GB free of 477 GB/)).toBeTruthy();
    expect(within(dlg).getByText("3 days 4 h")).toBeTruthy();
    expect(within(dlg).getByText(/waiting for a restart/)).toBeTruthy();
    expect(
      within(dlg).getByText(/ended 2023-05-31: no more security/),
    ).toBeTruthy();
    expect(machineHardware).toHaveBeenCalledWith("m1");
  });

  it("explains that old agents have not reported hardware yet", async () => {
    hardware = null;
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for fine-box"));
    const dlg = await screen.findByRole("dialog");
    expect(await within(dlg).findByText(/agent version 0\.3\.0/)).toBeTruthy();
    expect(
      within(dlg).getByText(/supported|security updates until 2029-05-31/),
    ).toBeTruthy();
  });

  it("says plainly when the support date is not known", async () => {
    hardware = null;
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for unknown-box"));
    expect(
      await screen.findByText(/not known for this operating system/),
    ).toBeTruthy();
  });

  it("shows missing fields as not reported and an unknown restart state as cannot tell", async () => {
    hardware = {
      ...FULL,
      serial_number: null,
      disks: [],
      mac_addresses: null,
      reboot_required: null,
    };
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for old-box"));
    const dlg = await screen.findByRole("dialog");
    expect(await within(dlg).findByText("cannot tell")).toBeTruthy();
    expect(
      within(dlg).getAllByText("not reported").length,
    ).toBeGreaterThanOrEqual(3);
  });

  it("shows an error with a retry instead of an empty dialog", async () => {
    hardwareError = new Error("boom");
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for old-box"));
    expect(await screen.findByText(/boom/)).toBeTruthy();
  });

  it("is available to viewers, who cannot rename or remove", async () => {
    role = "viewer";
    renderPage();
    expect(await screen.findByLabelText("Details for old-box")).toBeTruthy();
    expect(screen.queryByText("Rename")).toBeNull();
    expect(screen.queryByText("Remove")).toBeNull();
  });

  it("closes", async () => {
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for old-box"));
    const dlg = await screen.findByRole("dialog");
    fireEvent.click(
      within(dlg).getAllByRole("button", { name: "Close" }).at(-1)!,
    );
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("formatting", () => {
  it("formats uptime, memory and disks", () => {
    expect(formatUptime(null)).toBe("–");
    expect(formatUptime(90)).toBe("1 min");
    expect(formatUptime(5 * 3600)).toBe("5 h");
    expect(formatUptime(86400)).toBe("1 day 0 h");
    expect(formatRam(512)).toBe("512 MB");
    expect(formatRam(8192)).toBe("8.0 GB");
    expect(formatRam(16290)).toBe("16 GB");
    expect(formatGb(250.4)).toBe("250 GB");
    expect(formatGb(2048)).toBe("2.0 TB");
  });
});

describe("hardware report type", () => {
  it("is offered with a readable label", () => {
    expect(REPORT_TYPES).toContain("hardware");
    expect(REPORT_TYPE_LABELS.hardware).toBe("Hardware and end-of-support");
  });
});
