import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  ConfigFilters,
  ConfigMachineDetail,
  ConfigOverview,
} from "../lib/types";

let role = "admin";
let overview: ConfigOverview;

const make = (
  over: Partial<ConfigOverview["summary"]> = {},
): ConfigOverview => ({
  summary: {
    machines: 3,
    reporting: 2,
    failed_checks: 3,
    machines_with_failures: 2,
    high_failures: 2,
    last_checked_at: new Date().toISOString(),
    ...over,
  },
  checks: [
    {
      id: "lin.ssh_root_login",
      os: "linux",
      topic: "remote_access",
      topic_label: "Remote access",
      severity: "high",
      title: "SSH does not allow direct root login",
      passed: 0,
      failed: 1,
      unknown: 0,
      na: 0,
    },
    {
      id: "lin.aslr",
      os: "linux",
      topic: "hardening",
      topic_label: "System hardening",
      severity: "low",
      title: "Address space randomisation is fully on",
      passed: 1,
      failed: 0,
      unknown: 1,
      na: 0,
    },
  ],
  machines: [
    {
      agent_id: "m1",
      hostname: "web-01",
      os_type: "linux",
      reporting: true,
      passed: 1,
      failed: 2,
      unknown: 0,
      worst_severity: "high",
      checked_at: new Date().toISOString(),
    },
    {
      agent_id: "m3",
      hostname: "mac-01",
      os_type: "macos",
      reporting: false,
      passed: 0,
      failed: 0,
      unknown: 0,
      worst_severity: null,
      checked_at: null,
    },
  ],
  note: "These are VRAS's own plain-language checks, not the CIS Benchmarks.",
});

const info = {
  id: "lin.ssh_root_login",
  os: "linux" as const,
  topic: "remote_access",
  topic_label: "Remote access",
  severity: "high" as const,
  title: "SSH does not allow direct root login",
  why: "Attackers guess the root password first.",
  fix: "Set 'PermitRootLogin no' in sshd_config and reload SSH.",
  cis: "CIS Controls v8, safeguard 4.6",
};

const configOverview = vi.fn(async (f: ConfigFilters) => {
  void f;
  return overview;
});
const configCheck = vi.fn(async () => ({
  check: info,
  machines: [
    {
      agent_id: "m1",
      hostname: "web-01",
      os_type: "linux" as const,
      status: "fail" as const,
      detail: "PermitRootLogin yes",
      checked_at: new Date().toISOString(),
    },
  ],
  note: "",
}));
const configMachine = vi.fn(async (): Promise<ConfigMachineDetail> => ({
  agent_id: "m1",
  hostname: "web-01",
  os_type: "linux",
  results: [
    {
      ...info,
      status: "fail",
      detail: "PermitRootLogin yes",
      checked_at: new Date().toISOString(),
    },
  ],
  changes: [
    {
      check_id: "lin.firewall",
      title: "A host firewall is active",
      from_status: "fail",
      to_status: "pass",
      changed_at: new Date().toISOString(),
    },
  ],
  note: "",
}));
const configCsv = vi.fn(async (f: ConfigFilters) => {
  void f;
  return { blob: new Blob(["x"]), filename: "vras-configuration-checks.csv" };
});
const saveBlob = vi.fn();

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    configOverview: (f: ConfigFilters) => configOverview(f),
    configCheck: () => configCheck(),
    configMachine: () => configMachine(),
    configCsv: (f: ConfigFilters) => configCsv(f),
    groups: vi.fn(async () => []),
  },
}));
vi.mock("../lib/format", async (orig) => ({
  ...(await orig<typeof import("../lib/format")>()),
  saveBlob: (...a: unknown[]) => saveBlob(...a),
}));

import { Configuration } from "../pages/Configuration";

function show(url = "/configuration") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        <Configuration />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "admin";
  overview = make();
  vi.clearAllMocks();
});

describe("Configuration page", () => {
  it("shows the numbers and says which machines are not reporting", async () => {
    show();
    expect(await screen.findByText("2 of 3")).toBeInTheDocument();
    expect(
      screen.getByText("The rest need agent 0.14.0 or newer"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("SSH does not allow direct root login"),
    ).toBeInTheDocument();
    expect(screen.getByText(/not the CIS Benchmarks/)).toBeInTheDocument();
    expect(screen.getByText(/never counted as a pass/)).toBeInTheDocument();
  });

  it("opens a check to show why it matters, how to fix it and which machines fail", async () => {
    show();
    fireEvent.click(
      await screen.findByLabelText(
        "Details for SSH does not allow direct root login",
      ),
    );
    expect(
      await screen.findByText(/Attackers guess the root password first/),
    ).toBeInTheDocument();
    expect(screen.getByText(/Set 'PermitRootLogin no'/)).toBeInTheDocument();
    expect(screen.getByText("PermitRootLogin yes")).toBeInTheDocument();
    expect(
      screen.getByText(/CIS Controls v8, safeguard 4.6/),
    ).toBeInTheDocument();
  });

  it("lists machines, marks the silent one and shows results and changes for one", async () => {
    show("/configuration?view=machines");
    expect(await screen.findByText("Not reporting yet")).toBeInTheDocument();
    expect(
      screen.queryByLabelText("Results for mac-01"),
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Results for web-01"));
    expect(await screen.findByText("PermitRootLogin yes")).toBeInTheDocument();
    expect(
      screen.getByText(/A host firewall is active went from fail to pass/),
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", {
        name: "SSH does not allow direct root login",
      }),
    );
    expect(screen.getByText(/How to fix it/)).toBeInTheDocument();
  });

  it("passes the system filter to the server", async () => {
    show("/configuration?os=windows");
    await waitFor(() =>
      expect(configOverview).toHaveBeenCalledWith({
        group_id: "",
        os_type: "windows",
      }),
    );
  });

  it("explains an empty page instead of showing a clean bill", async () => {
    overview = make({
      reporting: 0,
      failed_checks: 0,
      machines_with_failures: 0,
      high_failures: 0,
      last_checked_at: null,
    });
    show();
    expect(
      await screen.findByText("No configuration results yet"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/report these settings once they run agent 0.14.0/),
    ).toBeInTheDocument();
    expect(screen.getByText("never")).toBeInTheDocument();
  });

  it("downloads the CSV for analysts and hides the button from viewers", async () => {
    show();
    fireEvent.click(
      await screen.findByRole("button", { name: "Download CSV" }),
    );
    await waitFor(() => expect(saveBlob).toHaveBeenCalled());
    expect(configCsv).toHaveBeenCalledWith({ group_id: "", os_type: "" });
  });

  it("does not offer the download to a viewer", async () => {
    role = "viewer";
    show();
    await screen.findByText("2 of 3");
    expect(
      screen.queryByRole("button", { name: "Download CSV" }),
    ).not.toBeInTheDocument();
  });
});
