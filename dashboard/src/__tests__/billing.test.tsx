import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Billing, Checkout } from "../lib/types";

const base: Billing = {
  plan: "free",
  max_agents: 5,
  machine_count: 2,
  free_machines: 5,
  pro_machines: 50,
  status: null,
  interval: null,
  period_end: null,
  cancel_at: null,
  billing_enabled: true,
  can_manage: true,
  has_subscription: false,
  managed_by_owner: false,
  environment: "sandbox",
  client_token: "test_x",
  prices: [
    { interval: "month", amount: "29.00", currency: "USD" },
    { interval: "year", amount: "290.00", currency: "USD" },
  ],
};
let state: Billing = base;

const billing = vi.fn(async () => state);
const billingCheckout = vi.fn<(interval: string) => Promise<Checkout>>(
  async () => ({
    transaction_id: "txn_1",
    environment: "sandbox" as const,
    client_token: "test_x",
  }),
);
const billingPortal = vi.fn(async () => ({ url: "https://portal.example/x" }));
const openCheckout = vi.fn<
  (o: { transactionId: string }, done: () => void) => Promise<void>
>(async () => undefined);

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role: "admin" } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    billing: () => billing(),
    billingCheckout: (i: string) => billingCheckout(i),
    billingPortal: () => billingPortal(),
  },
}));
vi.mock("../lib/paddle", () => ({
  openCheckout: (o: { transactionId: string }, d: () => void) =>
    openCheckout(o, d),
}));

import { BillingTab } from "../components/Billing";
import { Subscription } from "../pages/Subscription";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <BillingTab />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  state = base;
  vi.clearAllMocks();
});

describe("BillingTab", () => {
  it("shows both plans with the price from the server and opens checkout", async () => {
    show();
    expect(await screen.findByText(/2 of 5 machines used/)).toBeInTheDocument();
    expect(screen.getByText(/\$29\.00 \/ month/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("radio", { name: "Yearly" }));
    expect(screen.getByText(/\$290\.00 \/ year/)).toBeInTheDocument();
    expect(screen.getByText(/Test mode/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Upgrade to Pro" }));
    await waitFor(() => expect(openCheckout).toHaveBeenCalled());
    expect(billingCheckout).toHaveBeenCalledWith("year");
    expect(openCheckout.mock.calls[0][0].transactionId).toBe("txn_1");
  });

  it("says online payment is off when the server has no billing keys", async () => {
    state = { ...base, billing_enabled: false, prices: [] };
    show();
    expect(
      await screen.findByText(/Online payment is not switched on yet/),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Upgrade to Pro" })).toBeNull();
  });

  it("gives subscribers a portal button and warns about a failed payment", async () => {
    state = {
      ...base,
      plan: "pro",
      max_agents: 50,
      status: "past_due",
      has_subscription: true,
      interval: "month",
      period_end: "2027-01-05T00:00:00Z",
    };
    const open = vi.spyOn(window, "open").mockReturnValue(null);
    show();
    expect(
      await screen.findByText(/last payment did not go through/),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Upgrade to Pro" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Manage billing" }));
    await waitFor(() =>
      expect(open).toHaveBeenCalledWith(
        "https://portal.example/x",
        "_blank",
        "noopener,noreferrer",
      ),
    );
  });

  it("shows when a cancelled subscription ends", async () => {
    state = {
      ...base,
      plan: "pro",
      max_agents: 50,
      status: "active",
      has_subscription: true,
      cancel_at: "2027-01-20T00:00:00Z",
    };
    show();
    expect(
      await screen.findByText(/Your subscription ends on/),
    ).toBeInTheDocument();
    expect(screen.getByText("Current plan")).toBeInTheDocument();
  });

  it("does not offer upgrade or portal to people who are not admins", async () => {
    state = { ...base, can_manage: false };
    show();
    expect(await screen.findByText(/Ask an admin of Acme/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Upgrade to Pro" })).toBeNull();
  });

  it("hides the plan cards for hand-managed organizations", async () => {
    state = {
      ...base,
      plan: "enterprise",
      max_agents: 500,
      managed_by_owner: true,
    };
    show();
    expect(
      await screen.findByText(/arranged directly with VRAS/),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText("Pro plan")).toBeNull();
  });
});

describe("Subscription page", () => {
  it("has its own heading and shows the plan", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <Subscription />
      </QueryClientProvider>,
    );
    expect(
      screen.getByRole("heading", { level: 1, name: "Subscription" }),
    ).toBeInTheDocument();
    expect(await screen.findByText(/Upgrade to Pro/i)).toBeInTheDocument();
  });
});
