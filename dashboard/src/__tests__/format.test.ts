import { atLeast, formatCvss, formatEpss, isStale, statusLabel, timeAgo, toCsv } from "../lib/format";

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
    expect(toCsv([["a,b", 'say "hi"', "x\ny", 1, null, true]])).toBe('"a,b","say ""hi""","x\ny",1,,true');
  });
  it("neutralises spreadsheet formulas", () => {
    const out = toCsv([["=HYPERLINK(\"http://evil\")", "+1", "-1", "@SUM(A1)", "safe"]]);
    expect(out.startsWith("\"'=HYPERLINK")).toBe(true);
    expect(out).toContain("'+1");
    expect(out).toContain("'-1");
    expect(out).toContain("'@SUM(A1)");
    expect(out.endsWith(",safe")).toBe(true);
  });
});
