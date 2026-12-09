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
import type { SoftwarePage } from "../lib/types";

let page: SoftwarePage;
const software = vi.fn(async () => page);
const softwareMachines = vi.fn(async () => ({
  machines: [
    { agent_id: "m1", hostname: "web-01", os_type: "linux", open_findings: 2 },
    { agent_id: "m2", hostname: "web-02", os_type: "linux", open_findings: 0 },
  ],
}));
const softwareExport = vi.fn(async () => ({
  items: [
    {
      hostname: "web-01",
      os_type: "linux",
      name: "=cmd",
      version: "1.0",
      vendor: null,
      install_source: "dpkg" as const,
      source_package: null,
    },
  ],
  truncated: true,
}));
const downloaded: unknown[] = [];
let role = "analyst";

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    software: (...a: unknown[]) => software(...(a as [])),
    softwareMachines: (...a: unknown[]) => softwareMachines(...(a as [])),
    softwareExport: (...a: unknown[]) => softwareExport(...(a as [])),
    machines: vi.fn(async () => ({ items: [], total: 0 })),
    groups: vi.fn(async () => []),
  },
}));
vi.mock("../lib/format", async (orig) => ({
  ...(await orig<typeof import("../lib/format")>()),
  downloadCsv: (name: string, rows: unknown[]) =>
    downloaded.push({ name, rows }),
}));

import { Software } from "../pages/Software";

function show(url = "/software") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        <Software />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "analyst";
  vi.clearAllMocks();
  downloaded.length = 0;
  page = {
    items: [
      {
        name: "openssl",
        version: "3.0.2-0ubuntu1",
        install_source: "dpkg",
        vendor: "Ubuntu",
        machine_count: 2,
        open_findings: 3,
        worst_severity: "CRITICAL",
      },
      {
        name: "7-Zip",
        version: "23.01",
        install_source: "registry",
        vendor: null,
        machine_count: 1,
        open_findings: 0,
        worst_severity: null,
      },
    ],
    total: 2,
    page: 1,
    page_size: 50,
  };
});

describe("Software page", () => {
  it("lists programs with versions, kinds, machine counts and open findings", async () => {
    show();
    const row = (await screen.findByText("openssl")).closest("tr")!;
    expect(within(row).getByText("3.0.2-0ubuntu1")).toBeTruthy();
    expect(
      within(row).getByText("Debian / Ubuntu package (dpkg)"),
    ).toBeTruthy();
    expect(within(row).getByText("CRITICAL")).toBeTruthy();
    expect(
      within(row).getByRole("link", { name: "3" }).getAttribute("href"),
    ).toBe("/risks?search=openssl");
    const zip = screen.getByText("7-Zip").closest("tr")!;
    expect(within(zip).getByText("—")).toBeTruthy();
    expect(screen.getByText("2 program versions")).toBeTruthy();
  });

  it("passes the search from the address to the server", async () => {
    show("/software?search=openssl%203.0.2&os=ubuntu");
    await screen.findByText("openssl");
    expect(software).toHaveBeenCalledWith(
      expect.objectContaining({ search: "openssl 3.0.2", os: "ubuntu" }),
    );
  });

  it("shows the machines when a row is opened", async () => {
    show();
    fireEvent.click(
      await screen.findByRole("button", { name: /Machines with openssl/ }),
    );
    const link = await screen.findByRole("link", { name: "web-01" });
    expect(link.getAttribute("href")).toBe("/risks?agent_id=m1");
    expect(screen.getByText("2 open findings")).toBeTruthy();
    expect(softwareMachines).toHaveBeenCalledWith(
      "openssl",
      "3.0.2-0ubuntu1",
      "dpkg",
      "",
    );
  });

  it("does not offer the CSV export to a viewer", async () => {
    role = "viewer";
    show();
    await screen.findByText("openssl");
    expect(
      screen.queryByRole("button", { name: "Export CSV" }),
    ).not.toBeInTheDocument();
  });

  it("exports a CSV and says when it was cut short", async () => {
    show();
    await screen.findByText("openssl"); // the button is disabled until the list has loaded
    fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(downloaded).toHaveLength(1));
    const { rows } = downloaded[0] as { rows: string[][] };
    expect(rows[0]).toContain("software");
    expect(rows[1].slice(0, 4)).toEqual(["web-01", "linux", "=cmd", "1.0"]); // toCsv guards the leading "="
    expect(await screen.findByText(/first 1 rows/)).toBeTruthy();
  });

  it("explains an empty result", async () => {
    page = { items: [], total: 0, page: 1, page_size: 50 };
    show("/software?search=zzz");
    expect(
      await screen.findByText("No software matches these filters"),
    ).toBeTruthy();
  });
});
