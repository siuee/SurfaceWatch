import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SeverityBars } from "../results/SeverityBars";
import { PhaseTimeline, phaseState } from "../scan/PhaseTimeline";
import { LiveLog } from "../scan/LiveLog";
import { Switch } from "../ui/Switch";

describe("Switch", () => {
  it("toggles and respects disabled", () => {
    const onChange = vi.fn();
    const { rerender } = render(<Switch label="Ports" checked={false} onChange={onChange} />);
    fireEvent.click(screen.getByRole("switch", { name: "Ports" }));
    expect(onChange).toHaveBeenCalledWith(true);
    rerender(<Switch label="Ports" checked={false} onChange={onChange} disabled />);
    fireEvent.click(screen.getByRole("switch", { name: "Ports" }));
    expect(onChange).toHaveBeenCalledTimes(1);
  });
});

describe("PhaseTimeline", () => {
  const events = [
    { type: "phase", phase: "scope", status: "done", message: "ok" },
    { type: "phase", phase: "dns", status: "start", message: "Enumerating" },
    { type: "phase", phase: "subdomains", status: "skipped", message: "skipped" },
  ];
  it("derives phase state from events", () => {
    expect(phaseState(events, "scope").status).toBe("done");
    expect(phaseState(events, "dns").status).toBe("active");
    expect(phaseState(events, "subdomains").status).toBe("skipped");
    expect(phaseState(events, "risk").status).toBe("pending");
  });
  it("renders labels and messages", () => {
    render(<PhaseTimeline events={events} />);
    expect(screen.getByText("DNS intelligence")).toBeInTheDocument();
    expect(screen.getByText("Enumerating")).toBeInTheDocument();
  });
});

describe("LiveLog", () => {
  it("renders hostile event text as text, not HTML", () => {
    render(<LiveLog active={false} events={[{ type: "finding", severity: "high", title: "<img src=x onerror=alert(1)>", asset: "a", t: 1 }]} />);
    const log = screen.getByTestId("live-log");
    expect(log.querySelector("img")).toBeNull();
    expect(log.textContent).toContain("<img src=x onerror=alert(1)>");
  });
});

describe("SeverityBars", () => {
  it("shows counts and toggles the filter", () => {
    const onSelect = vi.fn();
    render(<SeverityBars counts={{ critical: 2, info: 1 }} onSelect={onSelect} />);
    expect(screen.getByText("2")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Critical"));
    expect(onSelect).toHaveBeenCalledWith("critical");
  });
});
