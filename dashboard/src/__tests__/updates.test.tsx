import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { updatesText } from "../lib/format";
import { REPORT_TYPES, REPORT_TYPE_LABELS } from "../lib/types";
import type { Machine, MachineUpdates, UpdateSummary } from "../lib/types";

let updates: MachineUpdates | null = null;

const summary = (
  total: number,
  security: number,
  known = true,
): UpdateSummary => ({
  total,
  security,
  security_known: known,
  checked_at: new Date().toISOString(),
  manager: "apt",
});

const machine = (
  id: string,
  hostname: string,
  u: UpdateSummary | null,
): Machine => ({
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
  groups: [],
  risk_summary: { critical: 0, high: 0, medium: 0, low: 0 },
  lifecycle: null,
  updates: u,
  jobs_enabled: false,
  reboot_enabled: false,
  scripts_enabled: false,
});

const machineUpdates = vi.fn(async (id: string) => {
  void id;
  return updates;
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role: "viewer" } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => []),
    machines: vi.fn(async () => ({
      items: [
        machine("m1", "busy-box", summary(12, 3)),
        machine("m2", "clean-box", summary(0, 0)),
        machine("m3", "old-agent", null),
        machine("m4", "plain-box", summary(4, 0)),
      ],
      total: 4,
    })),
    machineHardware: vi.fn(async () => null),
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

const LIST: MachineUpdates = {
  agent_id: "m1",
  manager: "apt",
  checked_at: new Date().toISOString(),
  total: 12,
  security_total: 3,
  security_known: true,
  truncated: false,
  items: [
    {
      name: "openssl",
      arch: "amd64",
      installed_version: "3.0.2-0ubuntu1.12",
      available_version: "3.0.2-0ubuntu1.19",
      security: true,
      repo: "jammy-security",
      clears: [
        { cve_id: "CVE-2099-0001", severity: "CRITICAL", score: 95 },
        { cve_id: "CVE-2099-0002", severity: "HIGH", score: 80 },
        { cve_id: "CVE-2099-0003", severity: "HIGH", score: 70 },
        { cve_id: "CVE-2099-0004", severity: "MEDIUM", score: 40 },
      ],
      related: 2,
    },
    {
      name: "vim",
      arch: "amd64",
      installed_version: null,
      available_version: "2:8.2.3995-1ubuntu2.20",
      security: false,
      repo: "jammy-updates",
      clears: [],
      related: 0,
    },
  ],
};

beforeEach(() => {
  updates = LIST;
  machineUpdates.mockClear();
});

describe("Updates column", () => {
  it("summarises what is waiting on each machine", async () => {
    renderPage();
    expect(await screen.findByText("12 waiting (3 security)")).toBeTruthy();
    expect(screen.getByText("Up to date")).toBeTruthy();
    expect(screen.getByText("4 waiting")).toBeTruthy();
    expect(screen.getAllByText("–").length).toBeGreaterThanOrEqual(1); // the agent that does not report
  });

  it("text covers every case", () => {
    expect(updatesText(null)).toBe("–");
    expect(updatesText(summary(0, 0))).toBe("Up to date");
    expect(updatesText(summary(5, 2))).toBe("5 waiting (2 security)");
    expect(updatesText(summary(5, 0, false))).toBe("5 waiting");
  });
});

describe("waiting updates in Details", () => {
  it("lists security updates with the findings they clear", async () => {
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for busy-box"));
    const dlg = await screen.findByRole("dialog");
    expect(await within(dlg).findByText("openssl")).toBeTruthy();
    expect(within(dlg).getByText("security")).toBeTruthy();
    expect(within(dlg).getByText(/3.0.2-0ubuntu1.12 →/)).toBeTruthy();
    expect(
      within(dlg).getByText(
        /Clears 4 open findings: CVE-2099-0001 \(CRITICAL\)/,
      ),
    ).toBeTruthy();
    expect(within(dlg).getByText(/and 1 more/)).toBeTruthy();
    expect(
      within(dlg).getByText(/2 other open findings on this package/),
    ).toBeTruthy();
    expect(
      within(dlg).getByText(/12 waiting, 3 of them security/),
    ).toBeTruthy();
    expect(machineUpdates).toHaveBeenCalledWith("m1");
  });

  it("says when nothing is waiting", async () => {
    updates = { ...LIST, total: 0, security_total: 0, items: [] };
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for clean-box"));
    expect(await screen.findByText(/Nothing is waiting/)).toBeTruthy();
  });

  it("explains that an agent without the feature has not reported", async () => {
    updates = null;
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for old-agent"));
    expect(await screen.findByText(/agent version 0\.4\.0/)).toBeTruthy();
  });

  it("does not claim zero security updates when the system cannot say", async () => {
    updates = { ...LIST, security_known: false, security_total: 0 };
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for plain-box"));
    expect(
      await screen.findByText(/cannot say which are security updates/),
    ).toBeTruthy();
  });

  it("shows only the first 25 until asked, and says when the list was cut", async () => {
    const many = Array.from({ length: 30 }, (_, i) => ({
      ...LIST.items[1],
      name: `pkg-${String(i).padStart(2, "0")}`,
    }));
    updates = { ...LIST, total: 3000, items: many, truncated: true };
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for busy-box"));
    const dlg = await screen.findByRole("dialog");
    expect(await within(dlg).findByText("pkg-00")).toBeTruthy();
    expect(within(dlg).queryByText("pkg-29")).toBeNull();
    expect(within(dlg).getByText(/Only the first 30 of 3000/)).toBeTruthy();
    fireEvent.click(within(dlg).getByText("Show all 30"));
    expect(within(dlg).getByText("pkg-29")).toBeTruthy();
  });
});

describe("missing updates report type", () => {
  it("is offered with a readable label", () => {
    expect(REPORT_TYPES).toContain("updates");
    expect(REPORT_TYPE_LABELS.updates).toBe("Missing updates");
  });
});

describe("waiting Windows updates in Details", () => {
  const WIN: MachineUpdates = {
    agent_id: "m1",
    manager: "wua",
    checked_at: new Date().toISOString(),
    total: 2,
    security_total: 1,
    security_known: true,
    truncated: false,
    items: [
      {
        name: "KB5037771",
        arch: null,
        installed_version: null,
        available_version: "KB5037771",
        security: true,
        repo: null,
        title: "2024-05 Cumulative Update for Windows 11 (KB5037771)",
        severity: "Critical",
        cve_ids: [
          "CVE-2024-30040",
          "CVE-2024-30051",
          "CVE-2024-30056",
          "CVE-2024-30058",
        ],
        reboot_required: true,
        clears: [{ cve_id: "CVE-2024-30051", severity: "HIGH", score: 75 }],
        related: 0,
      },
      {
        name: "KB890830",
        arch: null,
        installed_version: null,
        available_version: "KB890830",
        security: false,
        repo: null,
        title: "Windows Malicious Software Removal Tool",
        severity: null,
        cve_ids: [],
        reboot_required: false,
        clears: [],
        related: 0,
      },
    ],
  };

  it("shows the title, Microsoft's label, restart and the CVEs Microsoft lists", async () => {
    updates = WIN;
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for busy-box"));
    const dlg = await screen.findByRole("dialog");
    expect(
      await within(dlg).findByText(/Cumulative Update for Windows 11/),
    ).toBeTruthy();
    expect(within(dlg).getByText("Microsoft: Critical")).toBeTruthy();
    expect(within(dlg).getByText("restart needed")).toBeTruthy();
    expect(within(dlg).getByText("KB5037771")).toBeTruthy();
    expect(
      within(dlg).getByText(/Microsoft lists 4 CVEs: CVE-2024-30040/),
    ).toBeTruthy();
    expect(
      within(dlg).getByText(/Clears 1 open finding: CVE-2024-30051 \(HIGH\)/),
    ).toBeTruthy();
    expect(within(dlg).getByText(/with Windows Update/)).toBeTruthy();
    expect(within(dlg).getByText(/2 waiting, 1 of them security/)).toBeTruthy();
  });

  it("does not print a package version for a Windows update", async () => {
    updates = WIN;
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for busy-box"));
    const dlg = await screen.findByRole("dialog");
    await within(dlg).findByText(/Cumulative Update for Windows 11/);
    expect(within(dlg).queryByText(/^to /)).toBeNull();
  });
});
