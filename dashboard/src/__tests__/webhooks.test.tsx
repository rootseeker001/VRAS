import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Webhook } from "../lib/types";

let role = "admin";
let items: Webhook[];
const hook = (over: Partial<Webhook> = {}): Webhook => ({
  id: "w1",
  name: "Ops channel",
  kind: "slack",
  url_masked: "https://hooks.slack.com/…1234",
  on_new_finding: true,
  severity_threshold: "HIGH",
  on_new_kev: true,
  on_machine_stale: false,
  on_exploit_watch: false,
  is_active: true,
  created_at: new Date().toISOString(),
  last_attempt_at: null,
  last_ok_at: null,
  last_error: null,
  failures: 0,
  ...over,
});
const createWebhook = vi.fn(async (...args: unknown[]) => {
  void args;
  return hook({ id: "w2" });
});
const setWebhookActive = vi.fn(async () => hook());
const deleteWebhook = vi.fn(async () => undefined);
const testWebhook = vi.fn(async () => ({
  ok: true,
  detail: "Message delivered.",
}));

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/api", () => ({
  api: {
    webhooks: vi.fn(async () => items),
    createWebhook: (...a: unknown[]) => createWebhook(...(a as [unknown])),
    setWebhookActive: (...a: unknown[]) => setWebhookActive(...(a as [])),
    deleteWebhook: (...a: unknown[]) => deleteWebhook(...(a as [])),
    testWebhook: (...a: unknown[]) => testWebhook(...(a as [])),
  },
}));

import { Webhooks } from "../components/Webhooks";

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Webhooks />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  role = "admin";
  items = [hook()];
});

describe("Webhooks section", () => {
  it("shows the masked address and when it fires, never a full address", async () => {
    show();
    expect(await screen.findByText("Ops channel")).toBeInTheDocument();
    expect(
      screen.getByText("https://hooks.slack.com/…1234"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/new findings, HIGH and above; new findings CISA says/),
    ).toBeInTheDocument();
    expect(screen.getByText("Nothing sent yet")).toBeInTheDocument();
  });

  it("adds a webhook with the chosen conditions", async () => {
    show();
    await screen.findByText("Ops channel");
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: " Teams ops " },
    });
    fireEvent.change(screen.getByLabelText("Send to"), {
      target: { value: "teams" },
    });
    fireEvent.change(screen.getByLabelText("Webhook address"), {
      target: { value: "https://x.webhook.office.com/abc " },
    });
    fireEvent.click(screen.getByLabelText(/a machine has not reported/));
    fireEvent.click(screen.getByRole("button", { name: "Add webhook" }));
    await waitFor(() => expect(createWebhook).toHaveBeenCalled());
    expect(createWebhook.mock.calls[0][0]).toEqual({
      name: "Teams ops",
      kind: "teams",
      url: "https://x.webhook.office.com/abc",
      on_new_finding: true,
      severity_threshold: "CRITICAL",
      on_new_kev: true,
      on_machine_stale: true,
      on_exploit_watch: false,
    });
  });

  it("can be set up for exploit watch alone", async () => {
    show();
    await screen.findByText("Ops channel");
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "w" } });
    fireEvent.change(screen.getByLabelText("Webhook address"), {
      target: { value: "https://example.com/h" },
    });
    fireEvent.click(screen.getByLabelText(/a new finding appears/));
    fireEvent.click(screen.getByLabelText(/exploited in the wild/));
    fireEvent.click(screen.getByLabelText(/exploit watch/));
    fireEvent.click(screen.getByRole("button", { name: "Add webhook" }));
    await waitFor(() => expect(createWebhook).toHaveBeenCalled());
    expect(createWebhook.mock.calls[0][0]).toMatchObject({
      on_new_finding: false,
      on_new_kev: false,
      on_exploit_watch: true,
    });
  });

  it("refuses to save when nothing is chosen to be told about", async () => {
    show();
    await screen.findByText("Ops channel");
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "x" } });
    fireEvent.change(screen.getByLabelText("Webhook address"), {
      target: { value: "https://example.com/h" },
    });
    fireEvent.click(screen.getByLabelText(/a new finding appears/));
    fireEvent.click(screen.getByLabelText(/exploited in the wild/));
    fireEvent.click(screen.getByRole("button", { name: "Add webhook" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Choose at least one thing",
    );
    expect(createWebhook).not.toHaveBeenCalled();
  });

  it("sends a test and shows the result, or the reason it failed", async () => {
    show();
    fireEvent.click(await screen.findByText("Send test"));
    expect(await screen.findByText("Test message sent.")).toBeInTheDocument();
    testWebhook.mockResolvedValueOnce({
      ok: false,
      detail: "The receiver answered HTTP 404.",
    });
    fireEvent.click(screen.getByText("Send test"));
    expect(
      await screen.findByText("Test failed: The receiver answered HTTP 404."),
    ).toBeInTheDocument();
  });

  it("shows a failing webhook plainly and lets an admin pause it", async () => {
    items = [hook({ last_error: "Could not connect.", failures: 3 })];
    show();
    expect(
      await screen.findByText(/Last attempt failed \(3 in a row\)/),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByText("Pause"));
    await waitFor(() => expect(setWebhookActive).toHaveBeenCalled());
    expect(setWebhookActive.mock.calls[0]).toEqual(["w1", false]);
  });

  it("is read-only for viewers", async () => {
    role = "viewer";
    show();
    await screen.findByText("Ops channel");
    expect(screen.queryByLabelText("Webhook address")).toBeNull();
    expect(screen.queryByText("Send test")).toBeNull();
    expect(screen.queryByText("Delete")).toBeNull();
  });
});
