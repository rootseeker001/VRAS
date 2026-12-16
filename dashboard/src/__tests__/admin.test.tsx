import { render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import type { AdminOrg } from "../lib/types";

const org = (id: string, email: string): AdminOrg => ({
  id,
  name: "Acme IT",
  plan: "free",
  max_agents: 5,
  machine_count: 1,
  member_count: 1,
  open_critical: 0,
  admin_emails: [email],
  last_seen_at: null,
  created_at: "2026-12-05T00:00:00Z",
  suspended: false,
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ me: { is_platform_admin: true } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    adminStats: vi.fn(async () => ({
      orgs: 2,
      users: 2,
      machines: 1,
      open_critical: 0,
      suspended_orgs: 0,
      orgs_last_7_days: 0,
    })),
    adminOrgs: vi.fn(async () => [
      org("3b5df1d8-0000-0000-0000-000000000001", "one@example.com"),
      org("515860df-0000-0000-0000-000000000002", "two@example.com"),
    ]),
    adminPartners: vi.fn(async () => [
      {
        id: "p1",
        name: "Test MSP",
        machine_pool: 10,
        machines_used: 0,
        client_count: 0,
        staff_count: 1,
        admin_emails: ["msp@example.com"],
        created_at: "2026-12-01T00:00:00Z",
      },
    ]),
  },
}));

import { Admin } from "../pages/Admin";

describe("owner console", () => {
  it("tells two organizations with the same name apart", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <Admin />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const pick = await screen.findByLabelText(
      "Organization to attach to Test MSP",
    );
    const options = within(pick)
      .getAllByRole("option")
      .map((o) => o.textContent);
    expect(options).toContain("Acme IT · one@example.com · #3b5d");
    expect(options).toContain("Acme IT · two@example.com · #5158");
    expect(screen.getByText(/since .* · #3b5d/)).toBeInTheDocument();
  });
});
