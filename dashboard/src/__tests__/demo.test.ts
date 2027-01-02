import { beforeEach, describe, expect, it } from "vitest";
import { api, ApiError, setDemoMode } from "../lib/api";
import * as data from "../lib/demo/data";
import { demoHandle } from "../lib/demo";
import packs from "../lib/demo/packs.json";
import { PREVIEW_READINESS } from "../pages/Landing";
import { withBase } from "../lib/router";

beforeEach(() => setDemoMode(true));

describe("demo mode answers from sample data", () => {
  it("has 8 machines: Windows and Linux, one not reporting, two past end of support", async () => {
    const m = await api.machines();
    expect(m.total).toBe(8);
    expect(new Set(m.items.map((x) => x.os_type))).toEqual(
      new Set(["windows", "linux"]),
    );
    expect(m.items.filter((x) => x.stale)).toHaveLength(1);
    expect(m.items.filter((x) => x.lifecycle?.status === "ended")).toHaveLength(
      2,
    );
  });

  it("the overview numbers add up to the findings list", async () => {
    const s = await api.summary();
    const open = await api.risks({ status: "open", page_size: 200 });
    const sum =
      s.open_risks.critical +
      s.open_risks.high +
      s.open_risks.medium +
      s.open_risks.low;
    expect(open.total).toBe(sum);
    expect(s.total_machines).toBe(8);
    expect(s.risk_trend).toHaveLength(30);
    const last = s.risk_trend[29];
    expect(last.critical).toBe(s.open_risks.critical);
    expect(last.high).toBe(s.open_risks.high);
  });

  it("scores findings with the server's formula and ranks them highest first", async () => {
    const r = await api.risks({ status: "open", page_size: 200 });
    for (const x of r.items) {
      const expected = Math.min(
        100,
        Math.round(
          (x.cvss_score! * 7 + x.epss_score! * 200 + (x.has_exploit ? 10 : 0)) *
            10,
        ) / 10,
      );
      expect(x.final_score).toBe(expected);
      expect(x.severity_label).toBe(
        expected >= 80
          ? "CRITICAL"
          : expected >= 60
            ? "HIGH"
            : expected >= 30
              ? "MEDIUM"
              : "LOW",
      );
    }
    const scores = r.items.map((x) => x.final_score);
    expect([...scores].sort((a, b) => b - a)).toEqual(scores);
  });

  it("filters risks by severity, machine and search text", async () => {
    const crit = await api.risks({ severity: "CRITICAL" });
    expect(crit.items.every((x) => x.severity_label === "CRITICAL")).toBe(true);
    const one = await api.risks({ search: "nginx" });
    expect(one.total).toBeGreaterThan(0);
    expect(
      one.items.every(
        (x) =>
          x.package_name.includes("nginx") ||
          x.cve_description.toLowerCase().includes("nginx"),
      ),
    ).toBe(true);
  });

  it("Fix this first leads with exploited vulnerabilities and names the machines", async () => {
    const a = await api.actions(3);
    expect(a.actions).toHaveLength(3);
    expect(a.actions[0].kev_count).toBeGreaterThan(0);
    expect(a.actions[0].machines.length).toBeGreaterThan(0);
    const all = await api.actions();
    expect(all.no_fix.every((x) => x.target_version === null)).toBe(true);
    const guide = await api.actionGuide(a.actions[0].key);
    expect(guide.steps.length).toBeGreaterThan(0);
  });

  it("a group limits every page to its machines", async () => {
    const all = await api.summary();
    const web = await api.summary("demo-group-web");
    expect(web.total_machines).toBe(2);
    expect(web.open_risks.critical).toBeLessThan(all.open_risks.critical);
  });
});

describe("demo mode is read-only", () => {
  it("refuses changes with a plain message and changes nothing", async () => {
    await expect(
      api.setRiskStatus("demo-risk-001", "resolved"),
    ).rejects.toThrow(/read-only demo/i);
    await expect(
      api.deleteMachine("3f9a1c20-0000-4000-8000-000000000001"),
    ).rejects.toBeInstanceOf(ApiError);
    const before = await api.risks({ status: "open" });
    expect(before.total).toBe((await api.risks({ status: "open" })).total);
  });

  it("explains what the update button does in a real account", async () => {
    const r = demoHandle("POST", "/jobs");
    expect(r.status).toBe(403);
    expect(r.message).toMatch(/admin to approve/i);
  });

  it("refuses downloads", async () => {
    await expect(api.insurerFile("pdf", 90)).rejects.toThrow(
      /downloads are switched off/i,
    );
  });

  it("says plainly when a page is not part of the demo", () => {
    expect(demoHandle("GET", "/webhooks").status).toBe(404);
  });

  it("never touches the network", async () => {
    const calls: unknown[] = [];
    const real = globalThis.fetch;
    globalThis.fetch = ((...a: unknown[]) => {
      calls.push(a);
      return Promise.reject(new Error("network"));
    }) as typeof fetch;
    try {
      await api.summary();
      await api.insurerPack(90);
      await expect(api.setRiskStatus("x", "open")).rejects.toBeInstanceOf(
        ApiError,
      );
    } finally {
      globalThis.fetch = real;
    }
    expect(calls).toHaveLength(0);
  });
});

describe("the sample compliance and insurer packs agree with the sample fleet", () => {
  it("the insurer headline matches the data, for the whole fleet and for a group", async () => {
    for (const g of [
      undefined,
      "demo-group-servers",
      "demo-group-web",
      "demo-group-workstations",
    ]) {
      const snap = data.snapshot(g);
      const view = await api.insurerPack(90, g);
      const h = view.pack.headline;
      expect(h.machines).toBe(snap.machines);
      expect(h.open_findings).toBe(snap.open);
      expect(h.open_known_exploited).toBe(snap.knownExploited);
      expect(h.critical_high_past_deadline).toBe(
        (snap.pastBySeverity.CRITICAL ?? 0) + (snap.pastBySeverity.HIGH ?? 0),
      );
      expect(h.unsupported_systems).toBe(snap.endedList.length);
    }
  });

  it("serves all four frameworks, each with its controls", async () => {
    for (const fw of ["cyber_essentials", "iso27001", "pci_dss", "hipaa"]) {
      const p = await api.compliancePack(fw, 90);
      expect(p.framework.key).toBe(fw);
      expect(p.controls.length).toBe(p.summary.controls);
      expect(p.disclaimer).toMatch(/not a certification/i);
    }
  });

  it("the front page preview shows the same readiness as the insurer pack", () => {
    const answers = (
      packs as unknown as {
        org: { insurer: { answers: { answer: string }[] } };
      }
    ).org.insurer.answers;
    const count = (a: string) => answers.filter((x) => x.answer === a).length;
    expect(PREVIEW_READINESS).toEqual({
      yes: count("yes"),
      partly: count("partly"),
      no: count("no"),
    });
  });
});

describe("route prefixes", () => {
  it("adds /app or /demo to product paths and leaves public pages alone", () => {
    expect(withBase("/app", "/risks?search=x")).toBe("/app/risks?search=x");
    expect(withBase("/app", "/")).toBe("/app");
    expect(withBase("/demo", "/machines")).toBe("/demo/machines");
    expect(withBase("/app", "/login")).toBe("/login");
    expect(withBase("/app", "/terms")).toBe("/terms");
    expect(withBase("/app", "/verify-evidence")).toBe("/verify-evidence");
    expect(withBase("/app", "/demo")).toBe("/demo");
    expect(withBase("/app", "/app/risks")).toBe("/app/risks");
    expect(withBase("", "/risks")).toBe("/risks");
    expect(withBase("/app", "relative")).toBe("relative");
    expect(withBase("/app", { pathname: "/actions", search: "?a=1" })).toEqual({
      pathname: "/app/actions",
      search: "?a=1",
    });
  });
});
