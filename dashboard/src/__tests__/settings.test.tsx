import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Member } from "../lib/types";

let role: "admin" | "viewer" = "admin";
const members: Member[] = [
  {
    user_id: "u1",
    email: "me@example.com",
    role: "admin",
    joined_at: "2026-12-01T00:00:00Z",
    is_you: true,
  },
  {
    user_id: "u2",
    email: "bob@example.com",
    role: "viewer",
    joined_at: "2026-12-02T00:00:00Z",
    is_you: false,
  },
];

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({
    org: { id: "o1", name: "Acme", role, plan: "free", slug: "acme" },
    refreshMe: vi.fn(),
    me: { is_platform_admin: false, pending_invites: [] },
  }),
}));
vi.mock("../lib/api", () => ({
  api: {
    members: vi.fn(async () => members),
    invites: vi.fn(async () => []),
    org: vi.fn(),
    audit: vi.fn(),
  },
}));
vi.mock("../lib/supabase", () => ({
  supabase: {
    auth: {
      mfa: {
        listFactors: vi.fn(async () => ({ data: { totp: [] }, error: null })),
      },
    },
  },
}));

import { Settings } from "../pages/Settings";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Settings />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  role = "admin";
});

describe("Settings", () => {
  it("lets admins change roles, invite people and see the audit log", async () => {
    show();
    expect(await screen.findByText("bob@example.com")).toBeInTheDocument();
    expect(
      screen.getByLabelText("Role for bob@example.com"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /send invitation/i }),
    ).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Audit log" })).toBeInTheDocument();
  });

  it("shows members read-only, with no invite form or audit log, to non-admins", async () => {
    role = "viewer";
    show();
    expect(await screen.findByText("bob@example.com")).toBeInTheDocument();
    await waitFor(() =>
      expect(
        screen.queryByLabelText("Role for bob@example.com"),
      ).not.toBeInTheDocument(),
    );
    expect(
      screen.queryByRole("button", { name: /send invitation/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("tab", { name: "Audit log" }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Leave" })).toBeInTheDocument(); // you may always leave
  });
});
