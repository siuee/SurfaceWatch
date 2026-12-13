import { describe, expect, it } from "vitest";
import { filterFindings } from "../../components/results/FindingsList";
import { toApiError } from "../api";
import { parseHash } from "../router";
import type { Finding } from "../types";
import { gradeColor, timeAgo, totalFindings, validateDomain } from "../utils";

describe("validateDomain", () => {
  it.each([
    ["example.com", null],
    ["  Sub.Example.COM. ", null],
    ["localhost", null],
    ["", "Enter a domain"],
    ["https://example.com", "not a URL"],
    ["example.com/path", "not a URL"],
    ["10.0.0.1", "IP addresses"],
    ["example.com:443", "IP addresses and ports"],
    ["example", "fully qualified"],
    ["-bad.example.com", "valid domain"],
    ["a".repeat(254) + ".com", "too long"],
  ])("%s", (input, expected) => {
    const result = validateDomain(input);
    if (expected === null) expect(result).toBeNull();
    else expect(result).toContain(expected);
  });
});

describe("router", () => {
  it("parses routes and rejects junk ids", () => {
    expect(parseHash("")).toEqual({ name: "home" });
    expect(parseHash("#/history")).toEqual({ name: "history" });
    expect(parseHash("#/scan/abc-123")).toEqual({ name: "scan", id: "abc-123" });
    expect(parseHash("#/scan/<script>")).toEqual({ name: "home" });
    expect(parseHash("#/compare/a/b")).toEqual({ name: "compare", base: "a", compare: "b" });
    expect(parseHash("#/unknown")).toEqual({ name: "home" });
  });
});

describe("toApiError", () => {
  it("reads structured, validation and plain errors", () => {
    expect(toApiError(403, { detail: { code: "out_of_scope", message: "nope" } })).toMatchObject({ status: 403, code: "out_of_scope", message: "nope" });
    expect(toApiError(409, { detail: { code: "already_running", message: "busy", scan_id: "x" } }).scanId).toBe("x");
    expect(toApiError(422, { detail: [{ loc: ["body", "options", "port_list"], msg: "Invalid port" }] }).message).toBe("options.port_list: Invalid port");
    expect(toApiError(404, { detail: "Not Found" }).message).toBe("Not Found");
    expect(toApiError(500, null, "boom").message).toBe("boom");
    expect(toApiError(502, null).message).toContain("502");
  });
});

describe("helpers", () => {
  it("formats relative time", () => {
    const now = Date.parse("2026-01-01T12:00:00Z");
    expect(timeAgo("2026-01-01T11:59:50Z", now)).toBe("just now");
    expect(timeAgo("2026-01-01T11:30:00Z", now)).toBe("30m ago");
    expect(timeAgo("2026-01-01T06:00:00Z", now)).toBe("6h ago");
    expect(timeAgo("2025-12-29T12:00:00Z", now)).toBe("3d ago");
    expect(timeAgo(null)).toBe("-");
    expect(timeAgo("garbage")).toBe("-");
  });
  it("totals and colours", () => {
    expect(totalFindings({ high: 2, low: 3 })).toBe(5);
    expect(totalFindings({})).toBe(0);
    expect(gradeColor("A")).toBe("#34d399");
    expect(gradeColor(undefined)).toBe("#94a3b8");
  });
});

describe("filterFindings", () => {
  const f = (id: string, severity: Finding["severity"], category: string, title: string): Finding => ({
    id, severity, category, title, asset: `https://${id}.example.com/`, evidence: "ev", impact: "", remediation: "", confidence: "observed", references: [],
  });
  const list = [f("a", "high", "CORS", "CORS reflects"), f("b", "low", "Cookies", "Cookie flag"), f("c", "high", "TLS", "Expired")];
  it("filters by severity, category and text", () => {
    expect(filterFindings(list, "high", "", null).map((x) => x.id)).toEqual(["a", "c"]);
    expect(filterFindings(list, null, "", "Cookies").map((x) => x.id)).toEqual(["b"]);
    expect(filterFindings(list, null, "  EXPIRED ", null).map((x) => x.id)).toEqual(["c"]);
    expect(filterFindings(list, null, "b.example", null).map((x) => x.id)).toEqual(["b"]);
    expect(filterFindings(list, "low", "cors", null)).toEqual([]);
  });
});
