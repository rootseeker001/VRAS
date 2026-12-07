import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CompliancePack } from "../lib/types";

const pack: CompliancePack = {
  framework: {
    key: "cyber_essentials",
    name: "Cyber Essentials",
    version: "x",
  },
  organization: "Acme",
  scope: { group: null, label: "all machines" },
  period_days: 90,
  generated_at: "2026-12-07T12:00:00Z",
  summary: {
    controls: 2,
    evidenced: 1,
    partly: 0,
    not_covered: 1,
    attention: 1,
    ok: 0,
  },
  controls: [
    {
      id: "CE-SUM",
      title: "Security update management",
      asks: "Install updates in time.",
      coverage: "evidenced",
      note: "VRAS records deadlines.",
      result: "attention",
      checks: [
        {
          status: "attention",
          text: "2 critical findings are past the deadline.",
        },
      ],
    },
    {
      id: "CE-FW",
      title: "Firewalls",
      asks: "Boundary firewalls.",
      coverage: "not_covered",
      note: "VRAS does not look at firewall rules.",
      result: "not_assessed",
      checks: [],
    },
  ],
  disclaimer: "This pack is produced by VRAS.",
  fingerprint: "a".repeat(64),
};

const compliancePack = vi.fn(async (f: string, d: number, g?: string) => {
  void f;
  void d;
  void g;
  return pack;
});
const complianceFile = vi.fn(
  async (f: string, k: string, d: number, g?: string) => {
    void f;
    void k;
    void d;
    void g;
    return { blob: new Blob(["x"]), filename: "vras-pack.pdf" };
  },
);
const saveBlob = vi.fn();

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role: "analyst" } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    compliancePack: (f: string, d: number, g?: string) =>
      compliancePack(f, d, g),
    complianceFile: (f: string, k: string, d: number, g?: string) =>
      complianceFile(f, k, d, g),
    groups: vi.fn(async () => []),
  },
}));
vi.mock("../lib/format", async (orig) => ({
  ...(await orig<typeof import("../lib/format")>()),
  saveBlob: (...a: unknown[]) => saveBlob(...a),
}));

import { Compliance } from "../pages/Compliance";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Compliance />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => vi.clearAllMocks());

describe("Compliance page", () => {
  it("shows each control with its coverage and what needs attention", async () => {
    show();
    expect(
      await screen.findByText("Security update management"),
    ).toBeInTheDocument();
    expect(screen.getAllByText("Evidenced by VRAS").length).toBeGreaterThan(0);
    expect(
      screen.getByText("Not evidenced by VRAS", { selector: "span" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Needs attention")).toBeInTheDocument();
    expect(
      screen.getByText(/2 critical findings are past the deadline/),
    ).toBeInTheDocument();
    expect(
      screen.getByText("This pack is produced by VRAS."),
    ).toBeInTheDocument();
    expect(screen.getByText(/a{64}/)).toBeInTheDocument();
    expect(compliancePack.mock.calls[0]).toEqual([
      "cyber_essentials",
      90,
      undefined,
    ]);
  });

  it("asks for another framework and period", async () => {
    show();
    await screen.findByText("Firewalls");
    fireEvent.change(screen.getByLabelText("Framework"), {
      target: { value: "pci_dss" },
    });
    await waitFor(() =>
      expect(compliancePack.mock.calls.at(-1)![0]).toBe("pci_dss"),
    );
    fireEvent.change(screen.getByLabelText("Period"), {
      target: { value: "365" },
    });
    await waitFor(() =>
      expect(compliancePack.mock.calls.at(-1)).toEqual([
        "pci_dss",
        365,
        undefined,
      ]),
    );
  });

  it("downloads the PDF and the CSV for the chosen options", async () => {
    show();
    await screen.findByText("Firewalls");
    fireEvent.click(screen.getByRole("button", { name: "Download PDF" }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledTimes(1));
    expect(complianceFile).toHaveBeenCalledWith(
      "cyber_essentials",
      "pdf",
      90,
      undefined,
    );
    fireEvent.click(screen.getByRole("button", { name: "Download CSV" }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledTimes(2));
    expect(complianceFile).toHaveBeenLastCalledWith(
      "cyber_essentials",
      "csv",
      90,
      undefined,
    );
  });

  it("says when a download fails", async () => {
    complianceFile.mockRejectedValueOnce(new Error("Cannot reach the server."));
    show();
    await screen.findByText("Firewalls");
    fireEvent.click(screen.getByRole("button", { name: "Download PDF" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Cannot reach the server.",
    );
  });
});
