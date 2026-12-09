import { render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Action, ActionsResponse } from "../lib/types";
import { dueLabel } from "../lib/format";

const curl: Action = {
  key: "a1",
  package_name: "curl",
  installed_version: "7.81.0",
  install_source: "dpkg",
  os_type: "linux",
  target_version: "7.81.0-1ubuntu1.99",
  fix_source: "distro",
  fix_command:
    "sudo apt-get update && sudo apt-get install --only-upgrade curl",
  machine_count: 30,
  machines: [
    { agent_id: "m1", hostname: "web-01" },
    { agent_id: "m2", hostname: "web-02" },
  ],
  findings_cleared: 4,
  findings_remaining: 1,
  worst_severity: "CRITICAL",
  top_score: 91,
  kev_count: 1,
  kev_due: "2099-01-01",
  ransomware: true,
  risk_removed_pct: 42.4,
  cve_ids: ["CVE-1"],
};
const nofix: Action = {
  ...curl,
  key: "a2",
  package_name: "widget",
  installed_version: "1.0",
  target_version: null,
  fix_source: null,
  fix_command: null,
  kev_count: 0,
  kev_due: null,
  ransomware: false,
  machine_count: 1,
  machines: [{ agent_id: "m1", hostname: "web-01" }],
  findings_cleared: 0,
  findings_remaining: 2,
  worst_severity: "HIGH",
};
let data: ActionsResponse;
let role = "viewer";

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: { actions: vi.fn(async () => data) },
}));

import { Actions } from "../pages/Actions";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Actions />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "viewer";
  data = {
    actions: [curl],
    no_fix: [nofix],
    open_findings: 7,
    top_actions_pct: 42.4,
    top_actions_count: 1,
  };
});

describe("Actions page", () => {
  it("shows the update, the CISA flags, the command and the share of risk removed", async () => {
    show();
    const card = await screen.findByRole("listitem", {
      name: "Update curl 7.81.0 → 7.81.0-1ubuntu1.99+",
    });
    expect(within(card).getByText(/Exploited in the wild/)).toBeTruthy();
    expect(within(card).getByText(/Used by ransomware groups/)).toBeTruthy();
    expect(
      within(card).getByText(/Clears 4 findings on 30 machines/),
    ).toBeTruthy();
    expect(within(card).getByText(/web-01, web-02 and 28 more/)).toBeTruthy();
    expect(
      within(card).getByText(/apt-get install --only-upgrade curl/),
    ).toBeTruthy();
    expect(
      within(card).getByText(/1 other finding in this package/),
    ).toBeTruthy();
    expect(
      screen.getByText(/first 1 action removes about 42% of your open risk/),
    ).toBeTruthy();
  });

  it("keeps ticket hand-off away from viewers, and offers it to analysts", async () => {
    role = "viewer";
    const { unmount } = show();
    await screen.findAllByText(/curl/);
    expect(screen.queryByText("Create ticket")).not.toBeInTheDocument();
    expect(screen.getAllByText("How to do this safely").length).toBeGreaterThan(
      0,
    );
    unmount();
    role = "analyst";
    show();
    expect(
      (await screen.findAllByText("Create ticket")).length,
    ).toBeGreaterThan(0);
    role = "viewer";
  });

  it("links to the matching findings", async () => {
    show();
    const card = await screen.findByRole("listitem", {
      name: /Update curl/,
    });
    const link = within(card).getByRole("link", { name: /See the 5 findings/ });
    expect(link.getAttribute("href")).toBe("/risks?search=curl");
  });

  it("lists packages with no fix in their own section, without a command", async () => {
    show();
    const heading = await screen.findByRole("heading", {
      name: "No fix released yet",
    });
    const section = heading.closest("section")!;
    const card = within(section).getByRole("listitem", {
      name: "widget 1.0: no fix released yet",
    });
    expect(within(card).queryByText("Copy")).toBeNull();
  });

  it("shows a friendly message when there is nothing to fix", async () => {
    data = {
      actions: [],
      no_fix: [],
      open_findings: 0,
      top_actions_pct: 0,
      top_actions_count: 0,
    };
    show();
    expect(await screen.findByText("Nothing to fix right now")).toBeTruthy();
  });
});

describe("dueLabel", () => {
  const now = new Date(2026, 11, 6, 15, 0);
  it("counts whole days", () => {
    expect(dueLabel("2026-12-10", now)).toEqual({
      text: "due in 4 days",
      overdue: false,
    });
    expect(dueLabel("2026-12-07", now).text).toBe("due in 1 day");
    expect(dueLabel("2026-12-06", now).text).toBe("due today");
  });
  it("flags overdue dates", () => {
    expect(dueLabel("2026-12-03", now)).toEqual({
      text: "overdue by 3 days",
      overdue: true,
    });
  });
});
