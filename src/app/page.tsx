"use client";

import { useMemo, useState } from "react";
import {
  DEFAULT_POLICY,
  SAMPLE_MCP_CONFIG,
  scanMcpConfigObject,
  type Severity,
} from "../lib/mcpRiskScanner";

const SEVERITY_COLORS: Record<Severity, { bg: string; fg: string; border: string }> = {
  critical: { bg: "rgba(239, 68, 68, 0.16)", fg: "#fca5a5", border: "rgba(239, 68, 68, 0.45)" },
  high: { bg: "rgba(249, 115, 22, 0.16)", fg: "#fdba74", border: "rgba(249, 115, 22, 0.45)" },
  medium: { bg: "rgba(234, 179, 8, 0.16)", fg: "#fde047", border: "rgba(234, 179, 8, 0.45)" },
  low: { bg: "rgba(56, 189, 248, 0.16)", fg: "#7dd3fc", border: "rgba(56, 189, 248, 0.45)" },
  info: { bg: "rgba(34, 197, 94, 0.16)", fg: "#86efac", border: "rgba(34, 197, 94, 0.45)" },
};

export default function McpRiskDashboardPage() {
  const [configText, setConfigText] = useState<string>(SAMPLE_MCP_CONFIG);
  const [approvedPackagesText, setApprovedPackagesText] = useState<string>("");

  const { result, parseError } = useMemo(() => {
    try {
      const parsed = JSON.parse(configText) as Record<string, unknown>;
      const approved = approvedPackagesText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const policy = { ...DEFAULT_POLICY, approvedPackages: approved };
      return { result: scanMcpConfigObject(parsed, "Interactive Audit", policy), parseError: "" };
    } catch (err) {
      return {
        result: null,
        parseError: err instanceof Error ? err.message : "Invalid JSON",
      };
    }
  }, [configText, approvedPackagesText]);

  return (
    <main style={{ maxWidth: 1120, margin: "0 auto", padding: "32px 20px 64px" }}>
      <header style={{ marginBottom: 28 }}>
        <p style={{ margin: 0, fontSize: 12, letterSpacing: "0.08em", textTransform: "uppercase", color: "#60a5fa" }}>
          MCP Security &amp; Governance
        </p>
        <h1 style={{ margin: "6px 0 8px", fontSize: 30, fontWeight: 700, color: "#f9fafb" }}>
          Third-Party MCP Server Inventory &amp; Risk Scanner
        </h1>
        <p style={{ margin: 0, color: "#9ca3af", maxWidth: 740, lineHeight: 1.5 }}>
          Paste any Claude Desktop, Cursor, VS Code, Windsurf, or Claude Code MCP config JSON to inventory
          third-party servers, measure governance coverage, and surface hardcoded secrets or over-privileged scopes.
        </p>
      </header>

      <section
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
          gap: 14,
          marginBottom: 24,
        }}
      >
        <MetricCard label="Total MCP Servers" value={result ? String(result.summary.totalServers) : "-"} />
        <MetricCard
          label="Third-Party Share"
          value={
            result
              ? `${result.summary.thirdPartyServers} (${Math.round(result.summary.thirdPartyRatio * 100)}%)`
              : "-"
          }
          accent="#fbbf24"
        />
        <MetricCard
          label="Governance Coverage"
          value={
            result
              ? `${result.summary.governedServers}/${result.summary.totalServers} (${Math.round(
                  result.summary.governanceCoverageRatio * 100,
                )}%)`
              : "-"
          }
          accent="#34d399"
        />
        <MetricCard
          label="Ungoverned 3rd-Party"
          value={result ? String(result.summary.ungovernedThirdPartyServers) : "-"}
          accent="#f87171"
        />
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "1fr 1.3fr", gap: 20, alignItems: "start" }}>
        <div
          style={{
            background: "rgba(17, 24, 39, 0.85)",
            border: "1px solid rgba(55, 65, 81, 0.7)",
            borderRadius: 12,
            padding: 16,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
            <label htmlFor="mcp-json-input" style={{ fontWeight: 600, fontSize: 14 }}>
              MCP Client Config JSON
            </label>
            <button
              type="button"
              onClick={() => setConfigText(SAMPLE_MCP_CONFIG)}
              style={{
                background: "#1f2937",
                color: "#d1d5db",
                border: "1px solid #374151",
                borderRadius: 6,
                padding: "4px 10px",
                fontSize: 12,
                cursor: "pointer",
              }}
            >
              Reset Sample
            </button>
          </div>
          <textarea
            id="mcp-json-input"
            value={configText}
            onChange={(e) => setConfigText(e.target.value)}
            rows={18}
            spellCheck={false}
            style={{
              width: "100%",
              background: "#090d14",
              color: "#e5e7eb",
              border: "1px solid #374151",
              borderRadius: 8,
              padding: 12,
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
              fontSize: 12.5,
              lineHeight: 1.5,
              resize: "vertical",
            }}
          />
          <div style={{ marginTop: 12 }}>
            <label htmlFor="approved-input" style={{ display: "block", fontSize: 12, color: "#9ca3af", marginBottom: 6 }}>
              Approved Packages Allowlist (comma-separated)
            </label>
            <input
              id="approved-input"
              type="text"
              placeholder="e.g. community-postgres-mcp, mcp-github-turbo"
              value={approvedPackagesText}
              onChange={(e) => setApprovedPackagesText(e.target.value)}
              style={{
                width: "100%",
                background: "#090d14",
                color: "#e5e7eb",
                border: "1px solid #374151",
                borderRadius: 8,
                padding: "8px 10px",
                fontSize: 13,
              }}
            />
          </div>
          {parseError && (
            <p style={{ marginTop: 10, color: "#fca5a5", fontSize: 13 }}>JSON Parse Error: {parseError}</p>
          )}
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {result?.servers.map((srv) => {
            const palette = SEVERITY_COLORS[srv.maxSeverity];
            return (
              <article
                key={srv.name}
                style={{
                  background: "rgba(17, 24, 39, 0.85)",
                  border: "1px solid rgba(55, 65, 81, 0.7)",
                  borderRadius: 12,
                  padding: 16,
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
                  <div>
                    <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600, color: "#f9fafb" }}>{srv.name}</h2>
                    <p style={{ margin: "4px 0 0", fontSize: 12.5, color: "#9ca3af" }}>
                      {srv.provenance} · {srv.transport} · {srv.packageOrEndpoint} ·{" "}
                      {srv.pinned ? "pinned" : "unpinned"}
                    </p>
                  </div>
                  <span
                    style={{
                      padding: "4px 10px",
                      borderRadius: 999,
                      fontSize: 12,
                      fontWeight: 600,
                      background: palette.bg,
                      color: palette.fg,
                      border: `1px solid ${palette.border}`,
                      whiteSpace: "nowrap",
                    }}
                  >
                    {srv.maxSeverity.toUpperCase()} ({srv.riskScore}/100)
                  </span>
                </div>

                {srv.findings.length > 0 ? (
                  <ul style={{ margin: "12px 0 0", paddingLeft: 18, display: "flex", flexDirection: "column", gap: 8 }}>
                    {srv.findings.map((f, idx) => (
                      <li key={`${f.ruleId}-${idx}`} style={{ fontSize: 13, lineHeight: 1.45 }}>
                        <strong style={{ color: SEVERITY_COLORS[f.severity].fg }}>
                          [{f.severity.toUpperCase()}] {f.ruleId}
                        </strong>{" "}
                        — {f.title}: <span style={{ color: "#d1d5db" }}>{f.description}</span>
                        <div style={{ color: "#9ca3af", fontSize: 12, marginTop: 2 }}>Fix: {f.remediation}</div>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p style={{ margin: "10px 0 0", fontSize: 13, color: "#86efac" }}>
                    No risk findings detected.
                  </p>
                )}
              </article>
            );
          })}
        </div>
      </section>
    </main>
  );
}

function MetricCard({ label, value, accent = "#93c5fd" }: { label: string; value: string; accent?: string }) {
  return (
    <div
      style={{
        background: "rgba(17, 24, 39, 0.85)",
        border: "1px solid rgba(55, 65, 81, 0.7)",
        borderRadius: 12,
        padding: "14px 16px",
      }}
    >
      <div style={{ fontSize: 12, color: "#9ca3af", marginBottom: 6 }}>{label}</div>
      <div style={{ fontSize: 22, fontWeight: 700, color: accent }}>{value}</div>
    </div>
  );
}
