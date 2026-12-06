import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { RemediationReport } from "../lib/types";

let role = "admin";
let report: RemediationReport;
const closedZero = {
  total: 0,
  fixed: 0,
  resolved: 0,
  false_positive: 0,
  other: 0,
  measured: 0,
  within_deadline: 0,
  median_days: null,
  p90_days: null,
};
const makeReport = (
  over: Partial<RemediationReport> = {},
): RemediationReport => ({
  period_days: 90,
  policy: {
    critical_days: 7,
    high_days: 30,
    medium_days: 90,
    low_days: 180,
    kev_days: 14,
    is_default: true,
  },
  coverage: { machines: 4, reporting: 3, silent: 1 },
  open: {
    total: 12,
    breached: 3,
    already_open_at_start: 2,
    by_severity: [
      {
        severity: "CRITICAL",
        open: 2,
        breached: 1,
        oldest_days: 12.4,
        deadline_days: 7,
      },
      {
        severity: "HIGH",
        open: 5,
        breached: 2,
        oldest_days: 80,
        deadline_days: 30,
      },
      {
        severity: "MEDIUM",
        open: 5,
        breached: 0,
        oldest_days: 20,
        deadline_days: 90,
      },
      {
        severity: "LOW",
        open: 0,
        breached: 0,
        oldest_days: null,
        deadline_days: 180,
      },
    ],
    worst: [
      {
        cve_id: "CVE-2099-0001",
        hostname: "web-01",
        package: "openssl 3.0.2",
        severity: "HIGH",
        kev: true,
        first_seen_at: "2026-01-01T00:00:00Z",
        first_seen_estimated: true,
        due_at: "2026-01-15T00:00:00Z",
        days_open: 80,
        deadline_days: 14,
        days_overdue: 66,
      },
    ],
  },
  closed: {
    ...closedZero,
    total: 10,
    fixed: 8,
    resolved: 1,
    false_positive: 1,
    measured: 9,
    within_deadline: 6,
    median_days: 9.5,
    p90_days: 27,
    by_severity: [
      { severity: "CRITICAL", ...closedZero },
      {
        severity: "HIGH",
        ...closedZero,
        total: 9,
        fixed: 8,
        resolved: 1,
        measured: 9,
        within_deadline: 6,
        median_days: 9.5,
        p90_days: 27,
      },
      { severity: "MEDIUM", ...closedZero },
      { severity: "LOW", ...closedZero },
    ],
  },
  weekly: [{ week: "2026-03-02", opened: 4, closed: 2 }],
  tracking_since: "2026-01-01T00:00:00Z",
  ...over,
});
const remediation = vi.fn(async (...args: unknown[]) => {
  void args;
  return report;
});
const remediationExport = vi.fn(async () => ({ items: [], truncated: false }));
const saveSla = vi.fn(async (...args: unknown[]) => {
  void args;
  return report.policy;
});
const resetSla = vi.fn(async () => report.policy);

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    remediation: (...a: unknown[]) => remediation(...a),
    remediationExport: () => remediationExport(),
    saveSla: (...a: unknown[]) => saveSla(...a),
    resetSla: () => resetSla(),
  },
}));

import { Remediation } from "../components/Remediation";

function show(group?: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Remediation group={group} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  role = "admin";
  report = makeReport();
});

describe("Remediation section", () => {
  it("states how many open findings are past deadline and how fast fixes were", async () => {
    show();
    expect(await screen.findByText("3 of 12")).toBeInTheDocument();
    expect(
      screen.getByText(/the middle one took 9\.5 days/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/were fixed\s+within their deadline/).textContent,
    ).toContain("67%"); // 6 of 9 measured
    expect(
      screen.getByText(/Deadlines \(defaults\): critical 7 days/),
    ).toBeInTheDocument();
  });

  it("says plainly what is left out and what is only an estimate", async () => {
    show();
    expect(
      await screen.findByText(/2 open findings were already there/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/1 have not reported for over 2 days/),
    ).toBeInTheDocument();
    expect(screen.getByText(/1 marked false positive/)).toBeInTheDocument();
    expect(screen.getByText(/at least 80 days/)).toBeInTheDocument();
    expect(screen.getByTitle(/actively exploited/)).toBeInTheDocument();
  });

  it("shows no timing claims when nothing has been measured yet", async () => {
    report = makeReport({
      closed: {
        ...makeReport().closed,
        total: 0,
        fixed: 0,
        resolved: 0,
        measured: 0,
        median_days: null,
        p90_days: null,
      },
    });
    show();
    await screen.findByText("3 of 12");
    expect(screen.queryByText(/the middle one took/)).not.toBeInTheDocument();
  });

  it("asks for the report of the chosen period and group", async () => {
    show("g1");
    await screen.findByText("3 of 12");
    expect(remediation).toHaveBeenLastCalledWith(90, "g1");
    fireEvent.change(screen.getByLabelText("Period"), {
      target: { value: "30" },
    });
    await waitFor(() => expect(remediation).toHaveBeenLastCalledWith(30, "g1"));
  });

  it("lets an admin change the deadlines, and checks them first", async () => {
    show();
    fireEvent.click(await screen.findByText("Change deadlines"));
    const critical = screen.getByLabelText("Critical");
    fireEvent.change(critical, { target: { value: "40" } }); // slower than high (30)
    fireEvent.click(screen.getByText("Save deadlines"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /critical ≤ high ≤ medium ≤ low/,
    );
    expect(saveSla).not.toHaveBeenCalled();

    fireEvent.change(critical, { target: { value: "3" } });
    fireEvent.click(screen.getByText("Save deadlines"));
    await waitFor(() => expect(saveSla).toHaveBeenCalledTimes(1));
    expect(saveSla.mock.calls[0][0]).toEqual({
      critical_days: 3,
      high_days: 30,
      medium_days: 90,
      low_days: 180,
      kev_days: 14,
    });
  });

  it("rejects a deadline that is not a whole number of days", async () => {
    show();
    fireEvent.click(await screen.findByText("Change deadlines"));
    fireEvent.change(screen.getByLabelText("Low"), { target: { value: "0" } });
    fireEvent.click(screen.getByText("Save deadlines"));
    expect(await screen.findByRole("alert")).toHaveTextContent(/1 to 730/);
    expect(saveSla).not.toHaveBeenCalled();
  });

  it("offers going back to the defaults only when custom deadlines are set", async () => {
    report = makeReport({
      policy: { ...makeReport().policy, is_default: false },
    });
    show();
    fireEvent.click(await screen.findByText("Change deadlines"));
    const reset = screen.getByText("Back to defaults");
    expect(reset).toBeEnabled();
    fireEvent.click(reset);
    await waitFor(() => expect(resetSla).toHaveBeenCalled());
  });

  it("does not offer editing to people who are not admins", async () => {
    role = "analyst";
    show();
    await screen.findByText("3 of 12");
    expect(screen.queryByText("Change deadlines")).not.toBeInTheDocument();
  });

  it("exports the findings as a CSV request for the same period", async () => {
    const click = vi.fn();
    const create = vi.fn(() => "blob:x");
    vi.stubGlobal("URL", { createObjectURL: create, revokeObjectURL: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(click);
    show();
    fireEvent.click(await screen.findByText("Export CSV"));
    await waitFor(() => expect(remediationExport).toHaveBeenCalled());
    await waitFor(() => expect(click).toHaveBeenCalled());
    vi.unstubAllGlobals();
  });
});
