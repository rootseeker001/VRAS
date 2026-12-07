import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { INSTALL_SOURCES, INSTALL_SOURCE_LABELS } from "../lib/types";
import type { Machine, MachineUpdates } from "../lib/types";

let jobsOn = false;
let rebootOn = false;
const baseMac: Machine = {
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
const machineNow = (): Machine => ({
  ...baseMac,
  jobs_enabled: jobsOn,
  reboot_enabled: rebootOn,
});

const UPDATES: MachineUpdates = {
  agent_id: "mac1",
  manager: "softwareupdate",
  checked_at: new Date().toISOString(),
  total: 3,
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
      name: "Safari18.2SequoiaAuto-18.2",
      arch: null,
      installed_version: null,
      available_version: "18.2",
      security: false,
      repo: "softwareupdate",
      title: "Safari",
      reboot_required: false,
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
const createJob = vi.fn(async () => ({
  id: "j1",
  dry_run: true,
  can_approve: false,
}));
vi.mock("../lib/api", () => ({
  api: {
    groups: vi.fn(async () => []),
    machines: vi.fn(async () => ({ items: [machineNow()], total: 1 })),
    jobs: vi.fn(async () => ({ items: [], jobs_configured: true })),
    maintenanceMachine: vi.fn(async () => ({
      restricted: false,
      open_now: true,
      opens_at: null,
      closes_at: null,
      windows: [],
    })),
    createJob: (...a: unknown[]) =>
      (createJob as (...x: unknown[]) => unknown)(...a),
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
  jobsOn = false;
  rebootOn = false;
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
    expect(within(dlg).getAllByText(/Apple Software Update/).length).toBe(3);
    expect(within(dlg).getByText("wget")).toBeTruthy();
    expect(within(dlg).getByText(/1\.24\.4 → /)).toBeTruthy();
    expect(within(dlg).getByText(/· Homebrew/)).toBeTruthy();
    expect(
      within(dlg).getByText(/this system cannot say which are security/),
    ).toBeTruthy();
    expect(within(dlg).getByText(/last "brew update"/)).toBeTruthy();
    // update-now is off until the Mac's owner opts in, and the Mac way to do that is shown
    expect(within(dlg).queryByLabelText("Select wget")).toBeNull();
    expect(
      within(dlg).getByText("sudo /usr/local/bin/vras-agent allow-jobs"),
    ).toBeTruthy();
  });
});

async function openMacDetails() {
  renderPage();
  fireEvent.click(await screen.findByLabelText("Details for nadias-macbook"));
  const dlg = await screen.findByRole("dialog");
  await within(dlg).findByText("macOS Sequoia 15.2");
  return dlg;
}

describe("Update now for Macs", () => {
  beforeEach(() => {
    jobsOn = true;
  });

  it("asks for a Homebrew upgrade by package name", async () => {
    const dlg = await openMacDetails();
    fireEvent.click(await within(dlg).findByLabelText("Select wget"));
    fireEvent.click(within(dlg).getByText("Preview only"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "mac1",
        ["wget"],
        true,
        "brew_upgrade",
        {},
      ),
    );
  });

  it("asks for Apple updates by label", async () => {
    const dlg = await openMacDetails();
    fireEvent.click(
      await within(dlg).findByLabelText("Select Safari18.2SequoiaAuto-18.2"),
    );
    fireEvent.click(within(dlg).getByText(/Update selected now \(1\)/));
    const confirm = (await screen.findAllByRole("dialog")).at(-1)!;
    expect(
      within(confirm).getByText(/Install these Apple updates/),
    ).toBeTruthy();
    expect(within(confirm).getByText(/allow-jobs --allow-reboot/)).toBeTruthy();
    fireEvent.click(within(confirm).getByText("Save the request"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "mac1",
        ["Safari18.2SequoiaAuto-18.2"],
        false,
        "install_apple_updates",
        {},
      ),
    );
  });

  it("offers a restart only when the owner allowed it", async () => {
    rebootOn = true;
    const dlg = await openMacDetails();
    fireEvent.click(
      await within(dlg).findByLabelText("Select macOS Sequoia 15.2-24C101"),
    );
    fireEvent.click(within(dlg).getByText(/Update selected now \(1\)/));
    const confirm = (await screen.findAllByRole("dialog")).at(-1)!;
    fireEvent.click(within(confirm).getByLabelText(/Restart afterwards/));
    fireEvent.click(within(confirm).getByText("Save the request"));
    await waitFor(() =>
      expect(createJob).toHaveBeenCalledWith(
        "mac1",
        ["macOS Sequoia 15.2-24C101"],
        false,
        "install_apple_updates",
        { reboot: "if_needed" },
      ),
    );
  });

  it("will not mix Homebrew packages and Apple updates in one request", async () => {
    const dlg = await openMacDetails();
    fireEvent.click(await within(dlg).findByLabelText("Select wget"));
    fireEvent.click(
      within(dlg).getByLabelText("Select Safari18.2SequoiaAuto-18.2"),
    );
    expect(await within(dlg).findByRole("alert")).toBeTruthy();
    expect(
      (within(dlg).getByText("Preview only") as HTMLButtonElement).disabled,
    ).toBe(true);
  });
});
