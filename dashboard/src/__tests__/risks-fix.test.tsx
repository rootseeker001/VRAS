import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Risk, RisksPage } from "../lib/types";

const base: Risk = {
  id: "r1",
  cve_id: "CVE-2099-0001",
  cve_description: "A flaw in curl.",
  package_name: "curl",
  package_version: "7.81.0",
  agent_id: "a1",
  hostname: "web-01",
  cvss_score: 9.8,
  epss_score: 0.5,
  has_exploit: false,
  final_score: 80,
  severity_label: "CRITICAL",
  status: "open",
  resolved_at: null,
  computed_at: "2026-12-06T00:00:00Z",
  fixed_version: "7.81.0-1ubuntu1.99",
  fix_source: "distro",
  fix_command:
    "sudo apt-get update && sudo apt-get install --only-upgrade curl",
  advisory_url: "https://vendor.example/advisory/1",
};
let items: Risk[] = [base];

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role: "analyst" } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    risks: vi.fn(async (): Promise<RisksPage> => ({
      items,
      total: items.length,
      page: 1,
      page_size: 50,
    })),
    machines: vi.fn(async () => ({ items: [], total: 0 })),
    setRiskStatus: vi.fn(),
  },
}));

import { Risks } from "../pages/Risks";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Risks />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

async function open(cve: string) {
  fireEvent.click(
    await screen.findByRole("button", { name: `Details for ${cve}` }),
  );
  return screen.findByRole("region", { name: `How to fix ${cve}` });
}

beforeEach(() => {
  items = [base];
});

describe("Risks: how to fix", () => {
  it("shows the fixed version in its own column", async () => {
    show();
    expect(
      await screen.findByText(/≥ 7\.81\.0-1ubuntu1\.99/),
    ).toBeInTheDocument();
  });

  it("explains a distro fix, shows the command and a safe advisory link", async () => {
    show();
    const panel = await open("CVE-2099-0001");
    expect(within(panel).getByText("7.81.0-1ubuntu1.99")).toBeInTheDocument();
    expect(
      within(panel).getByText(/exact package version your Linux release/),
    ).toBeInTheDocument();
    expect(
      within(panel).getByText(
        "sudo apt-get update && sudo apt-get install --only-upgrade curl",
      ),
    ).toBeInTheDocument();
    const link = within(panel).getByRole("link", { name: /Advisory/ });
    expect(link).toHaveAttribute("href", "https://vendor.example/advisory/1");
    expect(link).toHaveAttribute("rel", expect.stringContaining("noopener"));
  });

  it("warns that an upstream version may differ from the vendor's", async () => {
    items = [{ ...base, fix_source: "upstream", fixed_version: "3.0.14" }];
    show();
    const panel = await open("CVE-2099-0001");
    expect(
      within(panel).getByText(/may deliver the fix under a different version/),
    ).toBeInTheDocument();
  });

  it("says plainly when no fixed version is known", async () => {
    items = [
      {
        ...base,
        fixed_version: null,
        fix_source: null,
        fix_command: null,
        advisory_url: null,
      },
    ];
    show();
    const panel = await open("CVE-2099-0001");
    expect(
      within(panel).getByText(/No fixed version is known yet/),
    ).toBeInTheDocument();
    expect(within(panel).queryByRole("link")).toBeNull();
    expect(within(panel).queryByText(/Copy/)).toBeNull();
  });

  it("works with findings from an older API that has no fix fields", async () => {
    const old: Partial<Risk> = { ...base };
    delete old.fixed_version;
    delete old.fix_source;
    delete old.fix_command;
    delete old.advisory_url;
    items = [old as Risk];
    show();
    const panel = await open("CVE-2099-0001");
    expect(
      within(panel).getByText(/No fixed version is known yet/),
    ).toBeInTheDocument();
  });
});
