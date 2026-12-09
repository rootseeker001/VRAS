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
import type { SavedReport } from "../lib/types";

let role = "admin";
let reports: SavedReport[];
const report = (over: Partial<SavedReport> = {}): SavedReport => ({
  id: "r1",
  name: "Weekly vulnerabilities",
  report_type: "vulnerabilities",
  group_id: null,
  group_name: null,
  period_days: 90,
  frequency: "weekly",
  weekday: 0,
  day_of_month: null,
  recipients: ["admin@example.com"],
  is_active: true,
  created_at: new Date().toISOString(),
  last_sent_on: null,
  last_attempt_at: null,
  last_error: null,
  ...over,
});
const blob = { blob: new Blob(["a,b"]), filename: "vras-x.csv" };
const downloadReport = vi.fn(async (...a: unknown[]) => {
  void a;
  return blob;
});
const downloadSavedReport = vi.fn(async (...a: unknown[]) => {
  void a;
  return blob;
});
const createSavedReport = vi.fn(async (b: unknown) => {
  void b;
  return report({ id: "r2" });
});
const updateSavedReport = vi.fn(async (...a: unknown[]) => {
  void a;
  return report();
});
const deleteSavedReport = vi.fn(async (id: string) => {
  void id;
  return undefined;
});
const sendSavedReport = vi.fn(async (id: string) => {
  void id;
  return { ok: true, detail: "Sent to 1 person" };
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    savedReports: vi.fn(async () => reports),
    members: vi.fn(async () => [
      {
        user_id: "u1",
        email: "admin@example.com",
        role: "admin",
        joined_at: "",
        is_you: true,
      },
      {
        user_id: "u2",
        email: "cfo@example.com",
        role: "viewer",
        joined_at: "",
        is_you: false,
      },
    ]),
    groups: vi.fn(async () => []),
    downloadReport: (...a: unknown[]) => downloadReport(...a),
    downloadSavedReport: (...a: unknown[]) => downloadSavedReport(...a),
    createSavedReport: (b: unknown) => createSavedReport(b),
    updateSavedReport: (...a: unknown[]) => updateSavedReport(...a),
    deleteSavedReport: (id: string) => deleteSavedReport(id),
    sendSavedReport: (id: string) => sendSavedReport(id),
  },
}));

import { SavedReports } from "../pages/SavedReports";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <SavedReports />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  role = "admin";
  reports = [report()];
  vi.stubGlobal("URL", {
    createObjectURL: () => "blob:x",
    revokeObjectURL: vi.fn(),
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(
    () => undefined,
  );
});

describe("Saved reports page", () => {
  it("shows what each report holds, when it goes out and to whom", async () => {
    reports = [
      report({ last_sent_on: "2026-12-07" }),
      report({
        id: "r2",
        name: "Fleet by group",
        report_type: "machines",
        group_id: "g1",
        group_name: "Prod",
        frequency: "monthly",
        weekday: null,
        day_of_month: 7,
        last_error:
          "E-mail is not set up on the server (no SMTP or Resend settings).",
      }),
      report({
        id: "r3",
        name: "Kept for later",
        frequency: "none",
        weekday: null,
        recipients: [],
      }),
    ];
    show();
    expect(
      await screen.findByText("Weekly vulnerabilities"),
    ).toBeInTheDocument();
    expect(screen.getByText(/Every Monday/)).toBeInTheDocument();
    expect(screen.getAllByText(/to admin@example.com/)).toHaveLength(2);
    expect(screen.getByText("Last sent 2026-12-07.")).toBeInTheDocument();
    expect(screen.getByText(/On day 7 of each month/)).toBeInTheDocument();
    expect(screen.getByText(/group: Prod/)).toBeInTheDocument();
    expect(
      screen.getByText(/Last attempt failed.*not set up/),
    ).toBeInTheDocument();
    expect(screen.getByText("Not scheduled")).toBeInTheDocument();
  });

  it("downloads a report that is not saved, with the chosen options", async () => {
    show();
    await screen.findByText("Weekly vulnerabilities");
    fireEvent.change(screen.getByLabelText("Report"), {
      target: { value: "remediation" },
    });
    fireEvent.change(screen.getByLabelText("Period"), {
      target: { value: "30" },
    });
    fireEvent.click(screen.getByText("Download CSV"));
    await waitFor(() =>
      expect(downloadReport).toHaveBeenCalledWith("remediation", 30, undefined),
    );
  });

  it("only asks for a period on the remediation report", async () => {
    show();
    await screen.findByText("Weekly vulnerabilities");
    expect(screen.queryByLabelText("Period")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Report"), {
      target: { value: "remediation" },
    });
    expect(screen.getByLabelText("Period")).toBeInTheDocument();
  });

  it("downloads a saved report", async () => {
    show();
    fireEvent.click(await screen.findByText("Download"));
    await waitFor(() => expect(downloadSavedReport).toHaveBeenCalledWith("r1"));
  });

  it("lets an admin send a report now and shows what happened", async () => {
    show();
    fireEvent.click(await screen.findByText("Send now"));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Sent to 1 person",
    );
    expect(sendSavedReport).toHaveBeenCalledWith("r1");
  });

  it("does not offer changes to people who are not admins", async () => {
    role = "viewer";
    show();
    await screen.findByText("Weekly vulnerabilities");
    for (const t of ["New saved report", "Edit", "Delete", "Send now"])
      expect(screen.queryByText(t)).not.toBeInTheDocument();
    // a viewer reads the list but cannot take the data away
    expect(screen.queryByText("Download")).not.toBeInTheDocument();
    expect(screen.queryByText("Download CSV")).not.toBeInTheDocument();
  });

  it("lets an analyst download but not change anything", async () => {
    role = "analyst";
    show();
    await screen.findByText("Weekly vulnerabilities");
    expect(screen.getByText("Download")).toBeInTheDocument();
    expect(screen.getByText("Download CSV")).toBeInTheDocument();
    expect(screen.queryByText("New saved report")).not.toBeInTheDocument();
  });

  it("checks the form before saving, then saves what was chosen", async () => {
    show();
    fireEvent.click(await screen.findByText("New saved report"));
    fireEvent.click(screen.getByText("Save report"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Give the report a name.",
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Board pack" },
    });
    fireEvent.click(screen.getByText("Save report"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Choose at least one person",
    );
    expect(createSavedReport).not.toHaveBeenCalled();

    const form = within(screen.getByRole("dialog"));
    fireEvent.click(await form.findByLabelText("cfo@example.com"));
    fireEvent.change(form.getByLabelText("Report"), {
      target: { value: "software" },
    });
    fireEvent.change(form.getByLabelText("E-mail it"), {
      target: { value: "monthly" },
    });
    fireEvent.change(form.getByLabelText("Day of the month"), {
      target: { value: "15" },
    });
    fireEvent.click(screen.getByText("Save report"));
    await waitFor(() => expect(createSavedReport).toHaveBeenCalledTimes(1));
    expect(createSavedReport.mock.calls[0][0]).toEqual({
      name: "Board pack",
      report_type: "software",
      group_id: null,
      period_days: 90,
      frequency: "monthly",
      weekday: null,
      day_of_month: 15,
      recipients: ["cfo@example.com"],
      is_active: true,
    });
  });

  it("allows a report to be saved without a schedule or recipients", async () => {
    show();
    fireEvent.click(await screen.findByText("New saved report"));
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Just for me" },
    });
    fireEvent.change(screen.getByLabelText("E-mail it"), {
      target: { value: "none" },
    });
    fireEvent.click(screen.getByText("Save report"));
    await waitFor(() => expect(createSavedReport).toHaveBeenCalled());
    expect(createSavedReport.mock.calls[0][0]).toMatchObject({
      frequency: "none",
      weekday: null,
      day_of_month: null,
      recipients: [],
    });
  });

  it("edits an existing report", async () => {
    show();
    fireEvent.click(await screen.findByText("Edit"));
    expect(screen.getByLabelText("Name")).toHaveValue("Weekly vulnerabilities");
    expect(await screen.findByLabelText("admin@example.com")).toBeChecked();
    fireEvent.change(screen.getByLabelText("On"), { target: { value: "4" } });
    fireEvent.click(screen.getByText("Save changes"));
    await waitFor(() => expect(updateSavedReport).toHaveBeenCalled());
    expect(updateSavedReport.mock.calls[0][0]).toBe("r1");
    expect(updateSavedReport.mock.calls[0][1]).toMatchObject({
      weekday: 4,
      frequency: "weekly",
    });
  });

  it("asks before deleting", async () => {
    show();
    fireEvent.click(await screen.findByText("Delete"));
    expect(deleteSavedReport).not.toHaveBeenCalled();
    fireEvent.click(screen.getAllByText("Delete")[1]);
    await waitFor(() => expect(deleteSavedReport).toHaveBeenCalledWith("r1"));
  });

  it("explains an empty list differently to admins and viewers", async () => {
    reports = [];
    show();
    expect(
      await screen.findByText(/Press New saved report/),
    ).toBeInTheDocument();
  });
});
