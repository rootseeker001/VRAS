import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  OrgBranding,
  PartnerBranding,
  PartnerOverview,
  PartnerStaff,
} from "../lib/types";

let role = "admin";
let overview: PartnerOverview;
let branding: PartnerBranding;

const make = (): PartnerOverview => ({
  partner: {
    id: "p1",
    name: "SecureOps MSP",
    role: role as "admin",
    machine_pool: 10,
    machines_used: 4,
  },
  clients: [
    {
      id: "c1",
      name: "Alpha Law",
      machine_count: 3,
      open_critical: 2,
      open_high: 5,
      open_total: 20,
      last_seen_at: new Date().toISOString(),
      created_at: new Date().toISOString(),
      suspended: false,
    },
    {
      id: "c2",
      name: "Beta Clinic",
      machine_count: 1,
      open_critical: 0,
      open_high: 1,
      open_total: 3,
      last_seen_at: null,
      created_at: new Date().toISOString(),
      suspended: false,
    },
  ],
});

const staff: PartnerStaff[] = [
  {
    user_id: "u1",
    email: "boss@msp.example",
    role: "admin",
    added_at: new Date().toISOString(),
  },
];

const selectOrg = vi.fn();
const navigate = vi.fn();
const createClient = vi.fn(async (name: string) => ({
  ...make().clients[0],
  name,
}));
const setBranding = vi.fn(
  async (b: {
    brand_name: string | null;
    brand_color: string | null;
    hide_vras_credit: boolean;
  }) => ({ ...branding, ...b }),
);
const uploadLogo = vi.fn(async (f: Blob) => {
  void f;
  return { ...branding, logo_data_url: "data:image/png;base64,AAAA" };
});
const addStaff = vi.fn(async (email: string, r: string) => ({
  ...staff[0],
  email,
  role: r as "viewer",
}));
const csv = vi.fn(async () => ({
  blob: new Blob(["x"]),
  filename: "vras-clients.csv",
}));
const saveBlob = vi.fn();

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({
    me: { user_id: "u1", partner: { id: "p1", name: "SecureOps MSP", role } },
    org: { id: "c1", name: "Alpha Law", role },
    selectOrg: (id: string) => selectOrg(id),
  }),
}));
vi.mock("react-router-dom", async (orig) => ({
  ...(await orig<typeof import("react-router-dom")>()),
  useNavigate: () => navigate,
}));
vi.mock("../lib/api", () => ({
  api: {
    partner: vi.fn(async () => overview),
    createPartnerClient: (n: string) => createClient(n),
    partnerClientsCsv: () => csv(),
    partnerBranding: vi.fn(async () => branding),
    setPartnerBranding: (b: Parameters<typeof setBranding>[0]) =>
      setBranding(b),
    uploadPartnerLogo: (f: Blob) => uploadLogo(f),
    removePartnerLogo: vi.fn(async () => ({
      ...branding,
      logo_data_url: null,
    })),
    partnerStaff: vi.fn(async () => staff),
    addPartnerStaff: (e: string, r: string) => addStaff(e, r),
    setPartnerStaffRole: vi.fn(async () => staff[0]),
    removePartnerStaff: vi.fn(async () => undefined),
    partnerActivity: vi.fn(async () => [
      {
        id: 1,
        actor_email: "boss@msp.example",
        action: "client.create",
        detail: { client: "Alpha Law" },
        created_at: new Date().toISOString(),
      },
    ]),
  },
}));
vi.mock("../lib/format", async (orig) => ({
  ...(await orig<typeof import("../lib/format")>()),
  saveBlob: (...a: unknown[]) => saveBlob(...a),
}));

import { Clients } from "../pages/Clients";
import { Partner } from "../pages/Partner";

function show(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "admin";
  overview = make();
  branding = {
    brand_name: "Acme IT",
    brand_color: "#aa0000",
    hide_vras_credit: false,
    logo_data_url: null,
  };
  vi.clearAllMocks();
});

describe("Clients page", () => {
  it("shows the pool, the totals and every client", async () => {
    show(<Clients />);
    expect(await screen.findByText("Alpha Law")).toBeInTheDocument();
    expect(screen.getByText("Beta Clinic")).toBeInTheDocument();
    expect(screen.getByText(/of/, { selector: "p" })).toHaveTextContent(
      "4 of 10 machines used",
    );
    expect(screen.getByRole("progressbar")).toHaveAttribute(
      "aria-valuenow",
      "40",
    );
    expect(screen.getByText("never")).toBeInTheDocument(); // Beta Clinic has not reported
  });

  it("opens a client by selecting it", async () => {
    show(<Clients />);
    fireEvent.click(await screen.findByLabelText("Open Beta Clinic"));
    expect(selectOrg).toHaveBeenCalledWith("c2");
    expect(navigate).toHaveBeenCalledWith("/");
  });

  it("adds a client and downloads the CSV", async () => {
    show(<Clients />);
    fireEvent.change(await screen.findByLabelText("New client"), {
      target: { value: "  Gamma Dental " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add client" }));
    await waitFor(() =>
      expect(createClient).toHaveBeenCalledWith("Gamma Dental"),
    );
    fireEvent.click(screen.getByRole("button", { name: "Download CSV" }));
    await waitFor(() =>
      expect(saveBlob).toHaveBeenCalledWith(
        expect.any(Blob),
        "vras-clients.csv",
      ),
    );
  });

  it("warns when the pool is full and hides the add form from non-admins", async () => {
    role = "viewer";
    overview = make();
    overview.partner.machines_used = 10;
    show(<Clients />);
    expect(await screen.findByText(/The pool is full/)).toBeInTheDocument();
    expect(screen.queryByLabelText("New client")).not.toBeInTheDocument();
  });

  it("says so when there are no clients", async () => {
    overview = { ...make(), clients: [] };
    show(<Clients />);
    expect(await screen.findByText("No clients yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download CSV" })).toBeDisabled();
  });
});

describe("Partner settings", () => {
  it("previews the look and saves it", async () => {
    show(<Partner />);
    const preview = await screen.findByLabelText("Preview");
    expect(preview).toHaveTextContent("Acme IT");
    expect(preview).toHaveTextContent("Powered by VRAS");
    fireEvent.click(screen.getByLabelText(/Remove the .Powered by VRAS. line/));
    expect(screen.getByLabelText("Preview")).toHaveTextContent(
      "No credit line.",
    );
    fireEvent.click(screen.getByRole("button", { name: "Save branding" }));
    await waitFor(() =>
      expect(setBranding).toHaveBeenCalledWith({
        brand_name: "Acme IT",
        brand_color: "#aa0000",
        hide_vras_credit: true,
      }),
    );
    expect(
      await screen.findByText(/Saved\. New documents/),
    ).toBeInTheDocument();
  });

  it("will not save a colour that is not six hex digits", async () => {
    show(<Partner />);
    fireEvent.change(await screen.findByLabelText("Accent colour"), {
      target: { value: "red" },
    });
    expect(screen.getByText(/six hex digits/)).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Save branding" }),
    ).toBeDisabled();
  });

  it("uploads a logo, but refuses one over 300 KB before sending it", async () => {
    show(<Partner />);
    const input = await screen.findByLabelText("Upload logo");
    const big = new File([new Uint8Array(301 * 1024)], "big.png", {
      type: "image/png",
    });
    fireEvent.change(input, { target: { files: [big] } });
    expect(await screen.findByRole("alert")).toHaveTextContent("under 300 KB");
    expect(uploadLogo).not.toHaveBeenCalled();
    const ok = new File([new Uint8Array(10)], "logo.png", {
      type: "image/png",
    });
    fireEvent.change(input, { target: { files: [ok] } });
    await waitFor(() => expect(uploadLogo).toHaveBeenCalled());
    expect(await screen.findByText("Logo uploaded.")).toBeInTheDocument();
  });

  it("adds staff by e-mail and explains the no-invitation rule", async () => {
    show(<Partner />);
    expect(
      await screen.findByText(/no partner invitations/i),
    ).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Add a person by e-mail"), {
      target: { value: "new@msp.example" },
    });
    fireEvent.change(screen.getByLabelText("Role"), {
      target: { value: "analyst" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    await waitFor(() =>
      expect(addStaff).toHaveBeenCalledWith("new@msp.example", "analyst"),
    );
    expect(
      await screen.findByText(/Client added: Alpha Law/),
    ).toBeInTheDocument();
  });

  it("is read-only for a viewer", async () => {
    role = "viewer";
    overview = make();
    show(<Partner />);
    expect(await screen.findByLabelText("Display name")).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Save branding" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByLabelText("Add a person by e-mail"),
    ).not.toBeInTheDocument();
  });
});

describe("Report branding", () => {
  it("shows the partner's name and credit on the printable report, and drops the credit when hidden", async () => {
    const orgBranding = vi.fn(async (): Promise<OrgBranding> => ({
      managed_by: "SecureOps MSP",
      brand_name: "Acme IT",
      brand_color: "#aa0000",
      hide_vras_credit: false,
      logo_data_url: "data:image/png;base64,AAAA",
    }));
    vi.resetModules();
    vi.doMock("../lib/api", () => ({
      api: {
        summary: async () => ({
          total_machines: 1,
          active_machines: 1,
          stale_machines: 0,
          open_risks: { critical: 0, high: 0, medium: 0, low: 0 },
        }),
        risks: async () => ({ items: [], total: 0 }),
        machines: async () => ({ items: [] }),
        orgBranding: () => orgBranding(),
        groups: async () => [],
        remediation: async () => null,
      },
    }));
    vi.doMock("../components/Remediation", () => ({ Remediation: () => null }));
    const { Report } = await import("../pages/Report");
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <Report />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("Acme IT")).toBeInTheDocument();
    expect(screen.getByText("Powered by VRAS")).toBeInTheDocument();
    unmount();

    orgBranding.mockResolvedValueOnce({
      managed_by: "SecureOps MSP",
      brand_name: "Acme IT",
      brand_color: null,
      hide_vras_credit: true,
      logo_data_url: null,
    });
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <Report />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("Acme IT")).toBeInTheDocument();
    expect(screen.queryByText("Powered by VRAS")).not.toBeInTheDocument();
  });
});
