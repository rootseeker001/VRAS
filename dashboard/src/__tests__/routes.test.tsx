import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/config", () => ({
  CONFIG_OK: true,
  API_URL: "http://api.invalid",
  OAUTH_GOOGLE: false,
  OAUTH_GITHUB: false,
  SUPABASE_URL: "http://supabase.invalid",
  SUPABASE_KEY: "key",
  AGENT_RELEASE_URL: "http://releases.invalid",
  CONTACT_EMAIL: "",
}));
vi.mock("../lib/supabase", () => ({
  supabase: {
    auth: {
      getSession: () => Promise.resolve({ data: { session: null } }),
      onAuthStateChange: () => ({
        data: { subscription: { unsubscribe: () => undefined } },
      }),
      signOut: () => Promise.resolve(),
    },
  },
}));

import App from "../App";
import { AuthProvider } from "../auth/AuthProvider";
import { setDemoMode } from "../lib/api";

function Probe() {
  const l = useLocation();
  return (
    <p data-testid="where">
      {l.pathname}
      {l.search}|{JSON.stringify(l.state)}
    </p>
  );
}

function show(path: string) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <AuthProvider>
          <App />
          <Probe />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  setDemoMode(false);
  // The overview chart measures its box; jsdom has no ResizeObserver.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

describe("public pages", () => {
  it("the front page is a landing page with the two calls to action", () => {
    show("/");
    expect(
      screen.getByRole("heading", { level: 1, name: /actually using/i }),
    ).toBeInTheDocument();
    expect(
      screen.getAllByRole("link", { name: "Try Live Demo" })[0],
    ).toHaveAttribute("href", "/demo");
    expect(
      screen.getAllByRole("link", { name: "Start Free Beta" })[0],
    ).toHaveAttribute("href", "/signup");
    expect(screen.getAllByRole("link", { name: "Log in" })[0]).toHaveAttribute(
      "href",
      "/login",
    );
  });

  it("the footer offers a status link for uptime monitors", () => {
    show("/");
    expect(screen.getByRole("link", { name: "Status" })).toHaveAttribute(
      "href",
      "/health.json",
    );
  });

  it("/signup opens the sign-up form", () => {
    show("/signup");
    expect(
      screen.getByRole("button", { name: "Create account" }),
    ).toBeInTheDocument();
  });

  it("/login opens the sign-in form", () => {
    show("/login");
    expect(screen.getByRole("button", { name: "Sign in" })).toBeInTheDocument();
  });
});

describe("the product is behind sign-in", () => {
  it("sends a signed-out visitor from /app/risks to the login page and remembers where they were going", async () => {
    show("/app/risks");
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toMatch(/^\/login\|/),
    );
    expect(screen.getByTestId("where").textContent).toContain(
      '"from":"/app/risks"',
    );
  });

  it("old addresses keep working: /risks?search=x becomes /app/risks?search=x", async () => {
    show("/risks?search=openssl");
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toMatch(/^\/login\|/),
    );
    expect(screen.getByTestId("where").textContent).toContain(
      '"from":"/app/risks?search=openssl"',
    );
  });

  it("an unknown address goes to the front page", async () => {
    show("/nothing-here");
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toMatch(/^\/\|/),
    );
  });
});

describe("the demo", () => {
  it("opens without signing in, says it is sample data, and shows the sample fleet", async () => {
    show("/demo");
    expect(
      await screen.findByText(/live interactive demo with sample data/i),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", {
        name: "Create a Free Account to Add Your Machines",
      }),
    ).toHaveAttribute("href", "/signup");
    expect(
      await screen.findByText("7 of 8 machines reported recently"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("where").textContent).toMatch(/^\/demo\|/);
  });

  it("shows only the six demo pages in the menu, with links inside /demo", async () => {
    show("/demo");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    const links = Array.from(nav.querySelectorAll("a")).map((a) => [
      a.textContent,
      a.getAttribute("href"),
    ]);
    expect(links).toEqual([
      ["Overview", "/demo"],
      ["Risks", "/demo/risks"],
      ["Actions", "/demo/actions"],
      ["Machines", "/demo/machines"],
      ["Compliance", "/demo/compliance"],
      ["Insurer pack", "/demo/insurer"],
    ]);
  });

  it("a page that is not in the demo goes back to the demo overview", async () => {
    show("/demo/settings");
    await waitFor(() =>
      expect(screen.getByTestId("where").textContent).toMatch(/^\/demo\|/),
    );
  });

  it("turns demo mode off again when the demo is left", async () => {
    const { unmount } = show("/demo");
    await screen.findByText(/live interactive demo/i);
    unmount();
    const { isDemoMode } = await import("../lib/api");
    expect(isDemoMode()).toBe(false);
  });
});

describe("the demo survives the sign-in listener", () => {
  it("keeps loading sample data when the sign-in listener reports nobody signed in", async () => {
    // Real Supabase reports "no session" to every listener at page start; that must not empty the demo's cache.
    const supa = await import("../lib/supabase");
    const real = supa.supabase.auth.onAuthStateChange;
    supa.supabase.auth.onAuthStateChange = ((
      cb: (e: string, s: null) => void,
    ) => {
      cb("INITIAL_SESSION", null); // at once, while the first requests are still in flight
      return { data: { subscription: { unsubscribe: () => undefined } } };
    }) as unknown as typeof real;
    try {
      show("/demo");
      expect(
        await screen.findByText("7 of 8 machines reported recently"),
      ).toBeInTheDocument();
    } finally {
      supa.supabase.auth.onAuthStateChange = real;
    }
  });
});
