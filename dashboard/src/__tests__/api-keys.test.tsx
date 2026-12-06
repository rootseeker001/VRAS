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
import { auditLabel } from "../lib/format";
import type { ApiKey, ApiKeyCreated } from "../lib/types";

let role: "admin" | "viewer" = "admin";
let keys: ApiKey[] = [];

const key = (over: Partial<ApiKey>): ApiKey => ({
  id: "k1",
  name: "Monthly script",
  key_prefix: "vras_key_AbCd",
  status: "active",
  created_at: "2026-12-01T00:00:00Z",
  created_by_email: "me@example.com",
  expires_at: null,
  last_used_at: null,
  revoked_at: null,
  ...over,
});

const FULL = "vras_key_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg";
const createApiKey = vi.fn(
  async (name: string, days: number | null): Promise<ApiKeyCreated> => {
    void days;
    return { ...key({ id: "k9", name }), key: FULL };
  },
);
const revokeApiKey = vi.fn(async (id: string) => {
  void id;
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({
    org: { id: "o1", name: "Acme", role, plan: "free", slug: "acme" },
    refreshMe: vi.fn(),
    me: { is_platform_admin: false, pending_invites: [] },
  }),
}));
vi.mock("../lib/api", () => ({
  api: {
    members: vi.fn(async () => []),
    invites: vi.fn(async () => []),
    org: vi.fn(),
    audit: vi.fn(),
    apiKeys: vi.fn(async () => keys),
    createApiKey: (...a: unknown[]) =>
      createApiKey(...(a as [string, number | null])),
    revokeApiKey: (...a: unknown[]) => revokeApiKey(...(a as [string])),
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

async function openTab() {
  fireEvent.click(await screen.findByRole("tab", { name: "API keys" }));
}

beforeEach(() => {
  role = "admin";
  keys = [];
  createApiKey.mockClear();
  revokeApiKey.mockClear();
});

describe("API keys tab", () => {
  it("is for admins only", async () => {
    role = "viewer";
    show();
    await screen.findByRole("tab", { name: "Team" });
    expect(screen.queryByRole("tab", { name: "API keys" })).toBeNull();
  });

  it("starts empty with an explanation", async () => {
    show();
    await openTab();
    expect(await screen.findByText("No API keys yet")).toBeTruthy();
    expect(screen.getByText(/can only read/)).toBeTruthy();
  });

  it("lists keys with their status, never a full key", async () => {
    keys = [
      key({ last_used_at: new Date().toISOString() }),
      key({
        id: "k2",
        name: "Old",
        status: "revoked",
        revoked_at: "2026-12-02T00:00:00Z",
      }),
      key({
        id: "k3",
        name: "Stale",
        status: "expired",
        expires_at: "2026-11-01T00:00:00Z",
      }),
    ];
    show();
    await openTab();
    expect(await screen.findByText("Monthly script")).toBeTruthy();
    expect(screen.getAllByText("vras_key_AbCd…")).toHaveLength(3);
    expect(screen.getByText("active")).toBeTruthy();
    expect(screen.getByText("revoked")).toBeTruthy();
    expect(screen.getByText("expired")).toBeTruthy();
    expect(screen.getByText("just now")).toBeTruthy();
    expect(screen.queryByText(/vras_key_AbCdEfGh/)).toBeNull();
    // only keys that still work can be revoked
    expect(screen.queryByLabelText("Revoke Old")).toBeNull();
    expect(screen.getByLabelText("Revoke Monthly script")).toBeTruthy();
  });

  it("creates a key, shows it once with a ready-to-run example", async () => {
    show();
    await openTab();
    fireEvent.change(await screen.findByLabelText("What is it for?"), {
      target: { value: "  CI report  " },
    });
    fireEvent.change(screen.getByLabelText("Expires"), {
      target: { value: "365" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    const dlg = await screen.findByRole("dialog");
    expect(createApiKey).toHaveBeenCalledWith("CI report", 365);
    expect(within(dlg).getAllByText(new RegExp(FULL)).length).toBeGreaterThan(
      0,
    );
    expect(within(dlg).getByText(/only time/)).toBeTruthy();
    expect(
      within(dlg).getByText(/Authorization: Bearer vras_key_AbCd/),
    ).toBeTruthy();
    fireEvent.click(
      within(dlg).getByRole("button", { name: "I have copied it" }),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.queryByText(new RegExp(FULL))).toBeNull(); // gone for good
  });

  it("does not create a key without a name", async () => {
    show();
    await openTab();
    const button = await screen.findByRole("button", { name: "Create key" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(createApiKey).not.toHaveBeenCalled();
  });

  it("can create a key that never expires", async () => {
    show();
    await openTab();
    fireEvent.change(await screen.findByLabelText("What is it for?"), {
      target: { value: "Forever" },
    });
    fireEvent.change(screen.getByLabelText("Expires"), {
      target: { value: "never" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    await screen.findByRole("dialog");
    expect(createApiKey).toHaveBeenCalledWith("Forever", null);
  });

  it("asks before revoking, then revokes", async () => {
    keys = [key({})];
    show();
    await openTab();
    fireEvent.click(await screen.findByLabelText("Revoke Monthly script"));
    const dlg = await screen.findByRole("dialog");
    expect(within(dlg).getByText(/stops working immediately/)).toBeTruthy();
    expect(revokeApiKey).not.toHaveBeenCalled();
    fireEvent.click(within(dlg).getByRole("button", { name: "Revoke key" }));
    await waitFor(() => expect(revokeApiKey).toHaveBeenCalledWith("k1"));
  });

  it("cancelling a revoke changes nothing", async () => {
    keys = [key({})];
    show();
    await openTab();
    fireEvent.click(await screen.findByLabelText("Revoke Monthly script"));
    const dlg = await screen.findByRole("dialog");
    fireEvent.click(within(dlg).getByRole("button", { name: "Cancel" }));
    expect(revokeApiKey).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("audit wording", () => {
  it("names the key but never shows more", () => {
    expect(
      auditLabel({
        action: "api_key.create",
        target: "k1",
        detail: { name: "CI report", expires_in_days: 90 },
      }),
    ).toBe("created an API key: CI report");
    expect(
      auditLabel({
        action: "api_key.revoke",
        target: "k1",
        detail: { name: "CI report" },
      }),
    ).toBe("revoked an API key: CI report");
  });
});
