import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { INSTALL_SOURCES, INSTALL_SOURCE_LABELS } from "../lib/types";
import type { Machine, MachineUpdates } from "../lib/types";

const mac: Machine = {
  agent_id: "mac1",
  hostname: "nadias-macbook",
  display_name: null,
  os_families: ["macos"],
  os_type: "macos",
  os_version: "macOS 15.1",
  ip_address: "10.0.0.9",
  last_seen_at: new Date().toISOString(),
  is_active: true,
  stale: false,
  groups: [],
  risk_summary: { critical: 0, high: 0, medium: 0, low: 0 },
  lifecycle: {
    name: "macOS 15",
    ends_on: "2027-09-15",
    status: "supported",
  },
  updates: {
    total: 2,
    security: 0,
    security_known: false,
    checked_at: new Date().toISOString(),
    manager: "softwareupdate",
  },
  jobs_enabled: false,
  reboot_enabled: false,
  scripts_enabled: false,
};

const UPDATES: MachineUpdates = {
  agent_id: "mac1",
  manager: "softwareupdate",
  checked_at: new Date().toISOString(),
  total: 2,
  security_total: 0,
  security_known: false,
  truncated: false,
  items: [
    {
      name: "macOS Sequoia 15.2-24C101",
      arch: null,
      installed_version: "15.1",
      available_version: "15.2",
      security: false,
      repo: "softwareupdate",
      title: "macOS Sequoia 15.2",
      reboot_required: true,
      clears: [],
      related: 0,
    },
    {
      name: "wget",
      arch: null,
      installed_version: "1.24.4",
      available_version: "1.24.5",
      security: false,
      repo: "brew",
      clears: [],
      related: 0,
    },
  ],
};

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role: "admin" } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => []),
    machines: vi.fn(async () => ({ items: [mac], total: 1 })),
    machineHardware: vi.fn(async () => null),
    machineUpdates: vi.fn(async () => UPDATES),
    createOrgToken: vi.fn(async () => ({
      org_token: "vras_org_abc123",
      expires_at: new Date(Date.now() + 86400000).toISOString(),
    })),
  },
}));

import { Machines } from "../pages/Machines";

function renderPage(path = "/") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <Machines />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("Mac sources", () => {
  it("are known to the Software filters", () => {
    expect(INSTALL_SOURCES).toContain("brew");
    expect(INSTALL_SOURCES).toContain("app");
    expect(INSTALL_SOURCE_LABELS.brew).toBe("Mac (Homebrew)");
    expect(INSTALL_SOURCE_LABELS.app).toBe("Mac (applications)");
  });
});

describe("Add machine: Mac", () => {
  it("offers a Terminal command with the token that downloads install-macos.sh", async () => {
    renderPage("/?add=1");
    fireEvent.click(await screen.findByText("Create token"));
    const tab = await screen.findByRole("tab", { name: "Mac (Terminal)" });
    fireEvent.click(tab);
    const text = document.body.textContent ?? "";
    expect(text).toContain("install-macos.sh");
    expect(text).toContain("VRAS_ORG_TOKEN=vras_org_abc123");
    expect(text).toContain("sudo VRAS_SERVER=");
    expect(text).toMatch(/Apple silicon and Intel/);
  });
});

describe("waiting Mac updates in Details", () => {
  it("shows Apple's update and Homebrew's separately, and says security is unknown", async () => {
    renderPage();
    fireEvent.click(await screen.findByLabelText("Details for nadias-macbook"));
    const dlg = await screen.findByRole("dialog");
    expect(await within(dlg).findByText("macOS Sequoia 15.2")).toBeTruthy();
    expect(within(dlg).getByText("restart needed")).toBeTruthy();
    expect(within(dlg).getAllByText(/Apple Software Update/).length).toBe(2);
    expect(within(dlg).getByText("wget")).toBeTruthy();
    expect(within(dlg).getByText(/1\.24\.4 → /)).toBeTruthy();
    expect(within(dlg).getByText(/· Homebrew/)).toBeTruthy();
    expect(
      within(dlg).getByText(/this system cannot say which are security/),
    ).toBeTruthy();
    expect(within(dlg).getByText(/last "brew update"/)).toBeTruthy();
    // update-now is not offered for Macs yet
    expect(within(dlg).queryByLabelText("Select wget")).toBeNull();
  });
});
