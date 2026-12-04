import { render, screen } from "@testing-library/react";
import { ScoreChip, SeverityBadge, StatCard } from "../components/ui";

describe("ui components", () => {
  it("renders severity text, not only colour", () => {
    render(<SeverityBadge severity="CRITICAL" />);
    expect(screen.getByText("CRITICAL")).toBeInTheDocument();
  });
  it("caps the score bar at 100%", () => {
    const { container } = render(<ScoreChip score={140} severity="CRITICAL" />);
    expect(container.querySelector("[style]")).toHaveStyle({ width: "100%" });
  });
  it("shows a stat with its label", () => {
    render(<StatCard label="Critical" value={7} tone="CRITICAL" />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("7")).toBeInTheDocument();
  });
});
