import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Action, Guide } from "../lib/types";

const guide = (over: Partial<Guide> = {}): Guide => ({
  headline: "Higher risk, plan it. Plan a service restart.",
  risk: "high",
  restart: "service",
  restart_text: "Restart the services that use it (or the whole machine).",
  family: "Database",
  before: ["Back up first and check the backup restores."],
  steps: [
    { text: "Pick the time: tonight.", command: null },
    {
      text: "Update the package on the first machine:",
      command:
        "sudo apt-get update && sudo apt-get install --only-upgrade postgresql-14",
    },
  ],
  could_break: ["Restarting the database interrupts every application."],
  verify: [
    {
      text: "Check the installed version.",
      command: "dpkg-query -W postgresql-14",
    },
  ],
  rollback: ["Going back brings the vulnerability back."],
  notes: ["This affects 6 machines: update one or two first."],
  ...over,
});
const actionGuide = vi.fn(async (...args: unknown[]): Promise<Guide> => {
  void args;
  return guide();
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role: "viewer" } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    actionGuide: (...a: unknown[]) => actionGuide(...a),
    ticketDestinations: vi.fn(async () => ({
      destinations: [],
      tokens_available: true,
    })),
  },
}));

import { ActionCard } from "../components/ActionCard";

const action: Action = {
  key: "k1",
  package_name: "postgresql-14",
  installed_version: "14.1",
  install_source: "dpkg",
  os_type: "linux",
  target_version: "14.10",
  fix_source: "distro",
  fix_command:
    "sudo apt-get update && sudo apt-get install --only-upgrade postgresql-14",
  machine_count: 6,
  machines: [{ agent_id: "m1", hostname: "db-01" }],
  findings_cleared: 3,
  findings_remaining: 0,
  worst_severity: "HIGH",
  top_score: 70,
  kev_count: 0,
  kev_due: null,
  ransomware: false,
  risk_removed_pct: 10,
  cve_ids: ["CVE-1"],
};

function show(groupId?: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ul>
          <ActionCard action={action} groupId={groupId} />
        </ul>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("How to do this safely", () => {
  it("asks for the guide only when opened, for any role", async () => {
    show("g1");
    expect(actionGuide).not.toHaveBeenCalled();
    fireEvent.click(
      screen.getByRole("button", { name: "How to do this safely" }),
    );
    expect(await screen.findByText(/Higher risk, plan it/)).toBeInTheDocument();
    expect(actionGuide).toHaveBeenCalledWith("k1", "g1");
    expect(screen.getByText("(Database)")).toBeInTheDocument();
  });

  it("shows every section with the commands to copy", async () => {
    show();
    fireEvent.click(
      screen.getByRole("button", { name: "How to do this safely" }),
    );
    await screen.findByText(/Higher risk/);
    for (const heading of [
      "Before you start",
      "What to do",
      "What could break",
      "Check that it worked",
      "If it goes wrong",
      "Good to know",
    ])
      expect(
        screen.getByRole("heading", { name: heading }),
      ).toBeInTheDocument();
    expect(screen.getByText("dpkg-query -W postgresql-14")).toBeInTheDocument();
    expect(
      screen.getByText("Back up first and check the backup restores."),
    ).toBeInTheDocument();
    expect(screen.getByText(/does not know your setup/)).toBeInTheDocument();
  });

  it("leaves out sections that have nothing in them", async () => {
    actionGuide.mockResolvedValueOnce(
      guide({ before: [], notes: [], rollback: [], could_break: [] }),
    );
    show();
    fireEvent.click(
      screen.getByRole("button", { name: "How to do this safely" }),
    );
    await screen.findByText(/Higher risk/);
    expect(
      screen.queryByRole("heading", { name: "Before you start" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Good to know" }),
    ).not.toBeInTheDocument();
  });

  it("hides again and reports an error with a retry", async () => {
    actionGuide.mockRejectedValueOnce(
      new Error("This update is no longer on the list"),
    );
    show();
    fireEvent.click(
      screen.getByRole("button", { name: "How to do this safely" }),
    );
    expect(
      await screen.findByText(/no longer on the list/),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Hide the guide" }));
    await waitFor(() =>
      expect(
        screen.queryByText(/no longer on the list/),
      ).not.toBeInTheDocument(),
    );
  });
});
