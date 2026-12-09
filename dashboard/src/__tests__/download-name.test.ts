import { vi } from "vitest";

vi.mock("../lib/supabase", () => ({
  supabase: {
    auth: {
      getSession: async () => ({
        data: { session: { access_token: "jwt-123" } },
      }),
    },
  },
}));

import { api } from "../lib/api";

function answer(type: string, disposition?: string) {
  const headers = new Headers({ "Content-Type": type });
  if (disposition) headers.set("Content-Disposition", disposition);
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(new Blob(["x"], { type }), { headers })),
  );
}

describe("downloaded file names", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("uses the name the server sends", async () => {
    answer("application/pdf", 'attachment; filename="pack-2026-12-09.pdf"');
    const f = await api.complianceFile("cyber_essentials", "pdf", 90);
    expect(f.filename).toBe("pack-2026-12-09.pdf");
  });

  it("keeps the right kind of file when the browser hides the name", async () => {
    // Cross-site responses hide Content-Disposition unless the server exposes it.
    answer("application/pdf");
    expect((await api.complianceFile("iso_27001", "pdf", 90)).filename).toBe(
      "vras-report.pdf",
    );
    answer("application/json");
    expect((await api.sbom()).filename).toBe("vras-report.json");
    answer("text/csv; charset=utf-8");
    expect((await api.complianceFile("pci_dss", "csv", 90)).filename).toBe(
      "vras-report.csv",
    );
  });
});
