import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  HeartbeatDot,
  OsIcon,
  Pill,
  SeverityBadge,
  StatusBadge,
} from "../components/ui";
import { JobBadge } from "../components/JobBadge";

describe("status pills and micro-visuals", () => {
  it("keeps the severity words and gives each a soft tint", () => {
    render(
      <>
        <SeverityBadge severity="CRITICAL" />
        <SeverityBadge severity="HIGH" />
        <SeverityBadge severity="MEDIUM" />
        <SeverityBadge severity="LOW" />
      </>,
    );
    expect(screen.getByText("CRITICAL").className).toContain("bg-red-50");
    expect(screen.getByText("HIGH").className).toContain("bg-orange-50");
    expect(screen.getByText("MEDIUM").className).toContain("bg-amber-50");
    expect(screen.getByText("LOW").className).toContain("bg-slate-100");
  });

  it("shows risk and job status words in soft pills", () => {
    render(
      <>
        <StatusBadge status="resolved" />
        <JobBadge status="failed" />
        <Pill tone="emerald" dot>
          Up to date
        </Pill>
      </>,
    );
    expect(screen.getByText("Resolved").className).toContain("bg-emerald-50");
    expect(screen.getByText("Failed").className).toContain("bg-red-50");
    expect(screen.getByText("Up to date").className).toContain("emerald");
  });

  it("names the operating system for screen readers", () => {
    render(
      <>
        <OsIcon os="windows" />
        <OsIcon os="linux" />
        <OsIcon os="macos" />
        <OsIcon os={null} />
      </>,
    );
    for (const name of ["Windows", "Linux", "macOS", "Unknown system"]) {
      expect(screen.getByRole("img", { name })).toBeTruthy();
    }
  });

  it("pulses only for an online machine", () => {
    const { container, rerender } = render(<HeartbeatDot state="online" />);
    expect(
      container.querySelector(".motion-safe\\:animate-heartbeat"),
    ).not.toBeNull();
    rerender(<HeartbeatDot state="stale" />);
    expect(
      container.querySelector(".motion-safe\\:animate-heartbeat"),
    ).toBeNull();
    rerender(<HeartbeatDot state="offline" label="Not reporting" />);
    expect(screen.getByRole("img", { name: "Not reporting" })).toBeTruthy();
  });
});
