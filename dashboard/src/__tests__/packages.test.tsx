import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { PackageItem, PackagesFilters, PackagesPage } from "../lib/types";

let role = "admin";
let page: PackagesPage;

const item = (over: Partial<PackageItem> = {}): PackageItem => ({
  ecosystem: "PyPI",
  origins: ["installed"],
  projects: [],
  name: "PyYAML",
  version: "5.3",
  checked: true,
  machine_count: 3,
  machines: [{ agent_id: "m1", hostname: "web-01" }],
  advisories: [
    {
      id: "PYSEC-2099-1",
      summary: "PyYAML runs code when it loads a crafted file.",
      severity: "CRITICAL",
      aliases: ["CVE-2099-0001"],
      fixed_version: "5.4",
      known_exploited: true,
      url: "https://osv.dev/vulnerability/PYSEC-2099-1",
    },
  ],
  top_severity: "CRITICAL",
  known_exploited: true,
  fix_version: "5.4",
  ...over,
});
const make = (
  items: PackageItem[],
  over: Partial<PackagesPage["summary"]> = {},
) => ({
  summary: {
    packages: 5,
    checked: 4,
    unchecked: 1,
    vulnerable: 1,
    advisories: 1,
    exploited: 1,
    machines_affected: 3,
    by_severity: { CRITICAL: 1 },
    last_checked_at: new Date().toISOString(),
    project_machines: 0,
    project_truncated: 0,
    ...over,
  },
  total: items.length,
  items,
});

const packages = vi.fn(async (f: PackagesFilters) => {
  void f;
  return page;
});
const checkPackages = vi.fn(async () => ({
  asked: 2,
  recorded: 2,
  skipped: 0,
  advisories_found: 1,
  more_to_check: false,
  notes: [],
}));
const sbom = vi.fn(async (a?: string, g?: string) => {
  void a;
  void g;
  return {
    blob: new Blob(["{}"]),
    filename: "vras-sbom-all-machines.cdx.json",
  };
});
const saveBlob = vi.fn();

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    packages: (f: PackagesFilters) => packages(f),
    checkPackages: () => checkPackages(),
    sbom: (a?: string, g?: string) => sbom(a, g),
    groups: vi.fn(async () => []),
    machines: vi.fn(async () => ({
      items: [
        { agent_id: "m1", hostname: "web-01", display_name: null, groups: [] },
      ],
    })),
  },
}));
vi.mock("../lib/format", async (orig) => ({
  ...(await orig<typeof import("../lib/format")>()),
  saveBlob: (...a: unknown[]) => saveBlob(...a),
}));

import { Packages } from "../pages/Packages";

function show(url = "/packages") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        <Packages />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  role = "admin";
  page = make([item()]);
});

describe("Packages page", () => {
  it("lists packages with advisories and shows the summary", async () => {
    show();
    expect(await screen.findByText("PyYAML")).toBeInTheDocument();
    expect(screen.getByText("5.3")).toBeInTheDocument();
    expect(screen.getAllByText("CRITICAL").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Exploited").length).toBeGreaterThan(0);
    expect(screen.getByText("5.4")).toBeInTheDocument();
    expect(screen.getByText("1 advisory on 3 machines")).toBeInTheDocument();
    expect(packages.mock.calls[0][0]).toMatchObject({
      status: "vulnerable",
      page: 1,
    });
  });

  it("opens the advisories of a package and links to OSV", async () => {
    show();
    fireEvent.click(await screen.findByLabelText("Advisories for PyYAML 5.3"));
    const link = await screen.findByRole("link", { name: "PYSEC-2099-1" });
    expect(link).toHaveAttribute(
      "href",
      "https://osv.dev/vulnerability/PYSEC-2099-1",
    );
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText("CVE-2099-0001")).toBeInTheDocument();
    expect(screen.getByText("Fixed in 5.4.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "web-01" })).toHaveAttribute(
      "href",
      "/software?agent_id=m1&source=pip",
    );
    expect(screen.getByText(/and 2 more/)).toBeInTheDocument();
  });

  it("marks an advisory without a rating and a package with no single fix", async () => {
    page = make([
      item({
        advisories: [
          {
            ...item().advisories[0],
            severity: "UNKNOWN",
            known_exploited: false,
          },
        ],
        top_severity: "UNKNOWN",
        known_exploited: false,
        fix_version: null,
      }),
    ]);
    show();
    expect(await screen.findByText("UNRATED")).toBeInTheDocument();
    expect(screen.getByText("no single fix")).toBeInTheDocument();
    expect(screen.queryByTitle(/CISA/)).not.toBeInTheDocument();
  });

  it("Check now asks the server and reports what happened", async () => {
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Check now" }));
    expect(
      await screen.findByText(/Asked about 2 package versions: 2 answered\./),
    ).toBeInTheDocument();
    expect(checkPackages).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(packages.mock.calls.length).toBeGreaterThan(1)); // list refreshed
  });

  it("only admins see Check now; only analysts and up see Download SBOM", async () => {
    role = "viewer";
    show();
    await screen.findByText("PyYAML");
    expect(screen.queryByRole("button", { name: "Check now" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Download SBOM" })).toBeNull();
  });

  it("downloads the SBOM for the chosen machine", async () => {
    role = "analyst";
    show("/packages?agent_id=m1");
    await screen.findByText("PyYAML");
    expect(screen.queryByRole("button", { name: "Check now" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Download SBOM" }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledTimes(1));
    expect(sbom).toHaveBeenCalledWith("m1", undefined);
    expect(saveBlob.mock.calls[0][1]).toBe("vras-sbom-all-machines.cdx.json");
  });

  it("explains an empty result instead of showing a bare table", async () => {
    page = make([], {
      vulnerable: 0,
      unchecked: 0,
      exploited: 0,
      advisories: 0,
    });
    show();
    expect(await screen.findByText("No advisories found")).toBeInTheDocument();
  });

  it("says when no packages have been reported", async () => {
    page = make([], { packages: 0, checked: 0, unchecked: 0, vulnerable: 0 });
    show();
    expect(
      await screen.findByText("No packages reported yet"),
    ).toBeInTheDocument();
  });

  it("shows where a project library was found and filters by origin and language", async () => {
    page = make(
      [
        item({
          ecosystem: "Go",
          name: "github.com/gorilla/mux",
          version: "1.8.0",
          origins: ["project"],
          projects: [{ agent_id: "m1", hostname: "web-01", folder: "/srv/go" }],
        }),
      ],
      { project_machines: 1 },
    );
    show();
    expect(await screen.findByText("project")).toBeInTheDocument();
    fireEvent.click(
      screen.getByLabelText("Advisories for github.com/gorilla/mux 1.8.0"),
    );
    expect(await screen.findByText("web-01: /srv/go")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Found"), {
      target: { value: "project" },
    });
    await waitFor(() =>
      expect(packages.mock.calls.at(-1)![0]).toMatchObject({
        origin: "project",
      }),
    );
    fireEvent.change(screen.getByLabelText("Language"), {
      target: { value: "Go" },
    });
    await waitFor(() =>
      expect(packages.mock.calls.at(-1)![0]).toMatchObject({
        origin: "project",
        ecosystem: "Go",
      }),
    );
  });

  it("warns when an agent had to cut a machine's project list", async () => {
    page = make([item()], { project_truncated: 2 });
    show();
    expect(
      await screen.findByText(/2 machines have more libraries/),
    ).toBeInTheDocument();
  });

  it("changing the filter asks for that status", async () => {
    show();
    await screen.findByText("PyYAML");
    fireEvent.change(screen.getByLabelText("Show"), {
      target: { value: "unchecked" },
    });
    await waitFor(() =>
      expect(packages.mock.calls.at(-1)![0]).toMatchObject({
        status: "unchecked",
      }),
    );
  });
});
