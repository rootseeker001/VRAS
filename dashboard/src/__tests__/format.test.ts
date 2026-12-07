import {
  atLeast,
  formatCvss,
  formatEpss,
  isStale,
  machineDetail,
  machineLabels,
  presentFamilies,
  statusLabel,
  timeAgo,
  toCsv,
} from "../lib/format";

const NOW = new Date("2026-12-04T12:00:00Z");

describe("timeAgo", () => {
  it("handles null, recent and old timestamps", () => {
    expect(timeAgo(null, NOW)).toBe("never");
    expect(timeAgo("2026-12-04T11:59:40Z", NOW)).toBe("just now");
    expect(timeAgo("2026-12-04T11:30:00Z", NOW)).toBe("30 min ago");
    expect(timeAgo("2026-12-04T09:00:00Z", NOW)).toBe("3 h ago");
    expect(timeAgo("2026-12-03T12:00:00Z", NOW)).toBe("1 day ago");
    expect(timeAgo("2026-12-01T12:00:00Z", NOW)).toBe("3 days ago");
  });
  it("does not go negative for clock-skewed future times", () => {
    expect(timeAgo("2026-12-04T12:05:00Z", NOW)).toBe("just now");
  });
  it("tolerates garbage", () => {
    expect(timeAgo("not a date", NOW)).toBe("unknown");
  });
});

describe("isStale", () => {
  it("is stale after 3 hours or when never seen", () => {
    expect(isStale(null, NOW)).toBe(true);
    expect(isStale("2026-12-04T10:00:00Z", NOW)).toBe(false);
    expect(isStale("2026-12-04T08:59:00Z", NOW)).toBe(true);
  });
});

describe("number formatting", () => {
  it("formats EPSS as a percentage", () => {
    expect(formatEpss(null)).toBe("n/a");
    expect(formatEpss(0)).toBe("0.0%");
    expect(formatEpss(0.0004)).toBe("<0.1%");
    expect(formatEpss(0.03276)).toBe("3.3%");
    expect(formatEpss(0.61757)).toBe("62%");
  });
  it("formats CVSS", () => {
    expect(formatCvss(null)).toBe("n/a");
    expect(formatCvss(9)).toBe("9.0");
  });
});

describe("roles and labels", () => {
  it("orders roles", () => {
    expect(atLeast("admin", "analyst")).toBe(true);
    expect(atLeast("viewer", "analyst")).toBe(false);
    expect(atLeast(undefined, "viewer")).toBe(false);
  });
  it("labels statuses", () => {
    expect(statusLabel("false_positive")).toBe("False positive");
    expect(statusLabel("open")).toBe("Open");
  });
});

describe("toCsv", () => {
  it("quotes commas, quotes and newlines", () => {
    expect(toCsv([["a,b", 'say "hi"', "x\ny", 1, null, true]])).toBe(
      '"a,b","say ""hi""","x\ny",1,,true',
    );
  });
  it("neutralises spreadsheet formulas", () => {
    const out = toCsv([
      ['=HYPERLINK("http://evil")', "+1", "-1", "@SUM(A1)", "safe"],
    ]);
    expect(out.startsWith("\"'=HYPERLINK")).toBe(true);
    expect(out).toContain("'+1");
    expect(out).toContain("'-1");
    expect(out).toContain("'@SUM(A1)");
    expect(out.endsWith(",safe")).toBe(true);
  });
});

describe("machineLabels", () => {
  const m = (
    agent_id: string,
    hostname: string,
    ip_address: string | null,
  ) => ({ agent_id, hostname, ip_address });

  it("leaves unique hostnames alone", () => {
    const labels = machineLabels([
      m("aaaa1111", "web-01", "10.0.0.1"),
      m("bbbb2222", "db-01", null),
    ]);
    expect(labels.get("aaaa1111")).toBe("web-01");
    expect(labels.get("bbbb2222")).toBe("db-01");
  });

  it("tells same-named machines apart by IP", () => {
    const labels = machineLabels([
      m("aaaa1111", "kali", "10.0.0.1"),
      m("bbbb2222", "Kali", "10.0.0.2"),
    ]);
    expect(labels.get("aaaa1111")).toBe("kali (10.0.0.1)");
    expect(labels.get("bbbb2222")).toBe("Kali (10.0.0.2)");
  });

  it("falls back to a short id when the IP is shared or missing", () => {
    const labels = machineLabels([
      m("aaaa1111", "kali", "10.0.0.1"),
      m("bbbb2222", "kali", "10.0.0.1"),
      m("cccc3333", "kali", null),
    ]);
    expect(labels.get("aaaa1111")).toBe("kali (#aaaa)");
    expect(labels.get("bbbb2222")).toBe("kali (#bbbb)");
    expect(labels.get("cccc3333")).toBe("kali (#cccc)");
  });
});

describe("machine names and OS options", () => {
  const m = (
    agent_id: string,
    hostname: string,
    ip_address: string | null,
    display_name: string | null = null,
  ) => ({ agent_id, hostname, ip_address, display_name });

  it("uses the name the admin chose, and does not add a suffix once names differ", () => {
    const labels = machineLabels([
      m("aaaa1111", "kali", "10.0.2.15", "Lab VM 1"),
      m("bbbb2222", "kali", "10.0.2.15"),
    ]);
    expect(labels.get("aaaa1111")).toBe("Lab VM 1");
    expect(labels.get("bbbb2222")).toBe("kali");
  });

  it("shows only the OS families that some machine belongs to, in a stable order", () => {
    const order = [
      "windows",
      "linux",
      "debian_based",
      "kali",
      "redhat",
    ] as const;
    const machines = [
      { os_families: ["linux", "debian_based", "kali"] as const },
      { os_families: ["windows"] as const },
    ];
    expect(
      presentFamilies(
        machines.map((x) => ({ os_families: [...x.os_families] })),
        order,
      ),
    ).toEqual(["windows", "linux", "debian_based", "kali"]);
  });

  it("describes a machine with OS and IP, and optionally its short id", () => {
    const kali = {
      ...m("a3f2c0de", "kali", "10.0.2.15"),
      os_version: "Kali GNU/Linux Rolling",
    };
    expect(machineDetail(kali)).toBe("Kali GNU/Linux Rolling · 10.0.2.15");
    expect(machineDetail(kali, true)).toBe(
      "Kali GNU/Linux Rolling · 10.0.2.15 · #a3f2",
    );
    expect(
      machineDetail({ ...m("a3f2c0de", "x", null), os_type: "windows" }),
    ).toBe("windows");
  });
});

import { auditLabel } from "../lib/format";

describe("auditLabel", () => {
  it("writes a readable line with the useful details", () => {
    expect(
      auditLabel({
        action: "invite.create",
        target: "bob@example.com",
        detail: { role: "analyst" },
      }),
    ).toBe("invited someone: bob@example.com, analyst");
    expect(
      auditLabel({
        action: "member.role",
        target: "u1",
        detail: { from: "viewer", to: "admin" },
      }),
    ).toBe("changed someone's role: viewer → admin");
    expect(
      auditLabel({
        action: "machine.delete",
        target: "a1",
        detail: { hostname: "kali" },
      }),
    ).toBe("deleted a machine: kali");
  });
  it("falls back to the raw action for ones it does not know", () => {
    expect(
      auditLabel({ action: "something.new", target: null, detail: null }),
    ).toBe("something.new");
  });
});

describe("watchText", () => {
  it("describes a CISA listing and an EPSS jump", async () => {
    const { watchText } = await import("../lib/format");
    expect(
      watchText({
        kind: "kev",
        epss_before: null,
        epss_after: null,
        due_date: "2027-01-05",
      }),
    ).toBe("now on CISA’s exploited list (due 2027-01-05)");
    expect(
      watchText({
        kind: "epss",
        epss_before: 0.04,
        epss_after: 0.4567,
        due_date: null,
      }),
    ).toBe("chance of exploitation rose from 4% to 46%");
  });
});
