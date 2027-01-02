import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { InsurerPackView } from "../lib/types";

const view: InsurerPackView = {
  signing_configured: true,
  key_id: "abcd1234abcd1234",
  pack: {
    type: "insurer_evidence",
    version: 1,
    organization: "Acme",
    scope: { group: null, label: "all machines" },
    period_days: 90,
    generated_at: "2026-12-07T12:00:00Z",
    valid_until: "2027-01-06",
    headline: {
      machines: 3,
      reporting: 3,
      unsupported_systems: 0,
      open_findings: 4,
      critical_high_past_deadline: 1,
      open_known_exploited: 0,
      median_days_to_fix: null,
    },
    answers: [
      {
        id: "patching",
        topic: "Patching",
        question:
          "Are critical and high-severity patches installed within 30 days?",
        answer: "no",
        detail: "1 critical or high finding is past the deadline set in VRAS.",
      },
      {
        id: "inventory",
        topic: "Assets",
        question: "Do you keep a current inventory?",
        answer: "yes",
        detail: "3 machines enrolled.",
      },
    ],
    not_evidenced: [
      {
        id: "mfa",
        topic: "Not visible to VRAS",
        question: "Is multi-factor authentication required?",
        answer: "not_evidenced",
        detail: "VRAS does not see this.",
      },
    ],
    statement: "These answers come from VRAS.",
    fingerprint: "b".repeat(64),
  },
};

const insurerPack = vi.fn(async (d: number, g?: string) => {
  void d;
  void g;
  return view;
});
const insurerFile = vi.fn(async (k: string, d: number, g?: string) => {
  void k;
  void d;
  void g;
  return { blob: new Blob(["x"]), filename: "vras-insurer-evidence.pdf" };
});
const verifyEvidence = vi.fn();
const saveBlob = vi.fn();

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role: "admin" } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    insurerPack: (d: number, g?: string) => insurerPack(d, g),
    insurerFile: (k: string, d: number, g?: string) => insurerFile(k, d, g),
    verifyEvidence: (e: unknown) => verifyEvidence(e),
    groups: vi.fn(async () => []),
  },
}));
vi.mock("../lib/format", async (orig) => ({
  ...(await orig<typeof import("../lib/format")>()),
  saveBlob: (...a: unknown[]) => saveBlob(...a),
}));

import { InsurerPack } from "../pages/InsurerPack";
import { VerifyEvidence } from "../pages/VerifyEvidence";

function show(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => vi.clearAllMocks());

describe("Insurer pack page", () => {
  it("shows plain answers and what VRAS cannot see", async () => {
    show(<InsurerPack />);
    expect(
      await screen.findByText(/installed within 30 days/),
    ).toBeInTheDocument();
    expect(screen.getByText("No")).toBeInTheDocument();
    expect(screen.getByText("Yes")).toBeInTheDocument();
    expect(screen.getByText("Not evidenced by VRAS")).toBeInTheDocument();
    expect(screen.getByText(/multi-factor authentication/)).toBeInTheDocument();
    expect(screen.getByText(/valid until 2027-01-06/)).toBeInTheDocument();
    expect(insurerPack.mock.calls[0]).toEqual([90, undefined]);
  });

  it("downloads the PDF and the signed file", async () => {
    show(<InsurerPack />);
    await screen.findByText(/installed within 30 days/);
    fireEvent.click(screen.getByRole("button", { name: "Download PDF" }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledTimes(1));
    expect(insurerFile).toHaveBeenCalledWith("pdf", 90, undefined);
    fireEvent.click(
      screen.getByRole("button", { name: "Download signed file" }),
    );
    await waitFor(() => expect(saveBlob).toHaveBeenCalledTimes(2));
    expect(insurerFile).toHaveBeenLastCalledWith("json", 90, undefined);
  });

  it("explains why downloads are off when signing is not set up", async () => {
    insurerPack.mockResolvedValueOnce({
      ...view,
      signing_configured: false,
      key_id: null,
    });
    show(<InsurerPack />);
    expect(await screen.findByText(/EVIDENCE_SIGNING_KEY/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download PDF" })).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Download signed file" }),
    ).toBeDisabled();
  });

  it("reports a failed download", async () => {
    insurerFile.mockRejectedValueOnce(new Error("Cannot reach the server."));
    show(<InsurerPack />);
    await screen.findByText(/installed within 30 days/);
    fireEvent.click(screen.getByRole("button", { name: "Download PDF" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Cannot reach the server.",
    );
  });
});

function upload(content: string) {
  const input = screen.getByLabelText("Signed file") as HTMLInputElement;
  const file = new File([content], "pack.json", { type: "application/json" });
  fireEvent.change(input, { target: { files: [file] } });
}

describe("Verify page", () => {
  it("shows a genuine pack", async () => {
    verifyEvidence.mockResolvedValueOnce({
      valid: true,
      reason: "The signature is valid and the content is unchanged.",
      organization: "Acme",
      generated_at: "2026-12-07T12:00:00Z",
      valid_until: "2027-01-06",
      expired: false,
      key_id: "abcd1234abcd1234",
    });
    show(<VerifyEvidence />);
    // 4.0 must reach the server as written: JSON.parse would turn it into 4 and the fingerprint would not match.
    const text = '{"pack": {"median": 4.0}, "signature": {"b": 2}}';
    upload(text);
    expect(
      await screen.findByText("Genuine and unchanged"),
    ).toBeInTheDocument();
    expect(screen.getByText(/Organization: Acme/)).toBeInTheDocument();
    expect(verifyEvidence).toHaveBeenCalledWith({ raw: text });
  });

  it("shows why a pack is refused", async () => {
    verifyEvidence.mockResolvedValueOnce({
      valid: false,
      reason:
        "The content has been changed: it no longer matches its fingerprint.",
      organization: null,
      generated_at: null,
      valid_until: null,
      expired: null,
      key_id: null,
    });
    show(<VerifyEvidence />);
    upload(JSON.stringify({ pack: { a: 1 }, signature: { b: 2 } }));
    expect(await screen.findByText("Not verified")).toBeInTheDocument();
    expect(screen.getByText(/has been changed/)).toBeInTheDocument();
  });

  it("rejects files that are not signed packs without calling the server", async () => {
    show(<VerifyEvidence />);
    upload("not json");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "not readable JSON",
    );
    upload(JSON.stringify({ hello: 1 }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        "does not look like a signed VRAS evidence pack",
      ),
    );
    expect(verifyEvidence).not.toHaveBeenCalled();
  });
});
