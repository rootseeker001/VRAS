import { vi } from "vitest";

vi.mock("../lib/supabase", () => ({
  supabase: {
    auth: {
      getSession: async () => ({
        data: { session: { access_token: "jwt-123" } },
      }),
    },
  },
}));

import { ApiError, api, buildQuery, errorMessage, setApiOrg } from "../lib/api";

describe("buildQuery", () => {
  it("skips empty values and encodes the rest", () => {
    expect(buildQuery({ a: "", b: undefined, c: null })).toBe("");
    expect(buildQuery({ search: "log4j core", page: 2, status: "" })).toBe(
      "?search=log4j+core&page=2",
    );
  });
});

describe("errorMessage", () => {
  it("reads string and validation-list details", () => {
    expect(errorMessage({ code: "X", detail: "Nope" }, "fb")).toBe("Nope");
    expect(
      errorMessage(
        { detail: [{ loc: ["body", "name"], msg: "field required" }] },
        "fb",
      ),
    ).toBe("name: field required");
    expect(errorMessage(null, "fb")).toBe("fb");
  });
});

describe("request", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    setApiOrg(null);
  });

  it("sends the bearer token and org header", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(
        new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 }),
      );
    setApiOrg("org-1");
    await api.machines();
    const [url, init] = spy.mock.calls[0];
    expect(String(url)).toMatch(/\/machines$/);
    const h = (init as RequestInit).headers as Record<string, string>;
    expect(h.Authorization).toBe("Bearer jwt-123");
    expect(h["X-Org-Id"]).toBe("org-1");
  });

  it("omits the org header for /me", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(
        new Response(JSON.stringify({ user_id: "u", email: null, orgs: [] }), {
          status: 200,
        }),
      );
    setApiOrg("org-1");
    await api.me();
    const h = (spy.mock.calls[0][1] as RequestInit).headers as Record<
      string,
      string
    >;
    expect(h["X-Org-Id"]).toBeUndefined();
  });

  it("turns API errors into ApiError with the server message", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          code: "AGENT_LIMIT_REACHED",
          detail: "Plan allows 5 machines",
        }),
        { status: 403 },
      ),
    );
    await expect(api.createOrgToken()).rejects.toMatchObject({
      status: 403,
      code: "AGENT_LIMIT_REACHED",
      message: "Plan allows 5 machines",
    });
  });

  it("handles non-JSON error pages and network failures", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("<html>bad gateway</html>", { status: 502 }),
    );
    await expect(api.summary()).rejects.toMatchObject({
      status: 502,
      code: "HTTP_502",
    });
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(
      new TypeError("Failed to fetch"),
    );
    const err = await api.summary().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(0);
  });

  it("returns undefined for 204", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(null, { status: 204 }),
    );
    await expect(api.deleteAlertRule("r1")).resolves.toBeUndefined();
  });
});
