import { useCallback, useEffect, useState } from "react";
import { Sparkles, RefreshCw } from "lucide-react";
import {
  enrichFindingCves,
  getFindingIntelligence,
  runFindingTriage,
} from "../services/intelligenceService";
import type { FindingIntelligenceData } from "../types/intelligence";

interface FindingIntelligenceProps {
  findingId: string;
}

export function FindingIntelligence({ findingId }: FindingIntelligenceProps) {
  const [data, setData] = useState<FindingIntelligenceData | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadIntelligence = useCallback(async () => {
    setError(null);
    try {
      const res = await getFindingIntelligence(findingId);
      setData(res);
    } catch {
      setError("Unable to load vulnerability intelligence.");
    }
  }, [findingId]);

  useEffect(() => {
    void loadIntelligence();
  }, [loadIntelligence]);

  async function handleEnrichAndTriage() {
    setBusy(true);
    setError(null);
    try {
      await enrichFindingCves(findingId);
      await runFindingTriage(findingId);
      await loadIntelligence();
    } catch {
      setError("Intelligence enrichment or triage failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      aria-label="Vulnerability intelligence"
      style={{
        borderTop: "1px solid var(--border)",
        marginTop: 16,
        paddingTop: 16,
      }}
    >
      <div className="card-header">
        <h3 style={{ margin: 0 }}>
          <Sparkles size={16} style={{ verticalAlign: "middle", marginRight: 6 }} />
          Vulnerability Intelligence &amp; Advisory Triage
        </h3>
        <button
          className="btn btn-primary"
          disabled={busy}
          onClick={handleEnrichAndTriage}
        >
          <RefreshCw size={14} /> {busy ? "Analyzing..." : "Enrich & Run Triage"}
        </button>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}
      {!data && !error && <p>Loading intelligence...</p>}

      {data && (
        <div>
          <p>
            <strong>CVEs:</strong>{" "}
            <span className="mono">{data.cve_ids.join(", ") || "None mapped"}</span>{" "}
            &middot; <strong>CWEs:</strong>{" "}
            <span className="mono">{data.cwe_ids.join(", ") || "None mapped"}</span>
          </p>

          {data.cve_records.length > 0 && (
            <div style={{ marginTop: 10 }}>
              {data.cve_records.map((cve) => (
                <div key={cve.cve_id} className="alert alert-warning" style={{ marginBottom: 8 }}>
                  <strong>{cve.cve_id}</strong> &mdash; CVSS:{" "}
                  {cve.cvss_score !== null ? `${cve.cvss_score} (${cve.cvss_severity})` : "N/A"}
                  {cve.known_exploited && " · CISA KEV"}
                  {cve.stale && " · (Stale cached data)"}
                </div>
              ))}
            </div>
          )}

          {data.latest_triage && (
            <div style={{ marginTop: 12 }}>
              <div style={{ display: "flex", gap: 10, alignItems: "center", marginBottom: 8 }}>
                <span className="badge badge-pending">
                  {data.latest_triage.priority} ({data.latest_triage.risk_score}/100)
                </span>
                <span className="badge badge-neutral">Advisory Only</span>
                <span style={{ fontSize: "0.8rem", color: "var(--muted)" }}>
                  {data.latest_triage.model_version}
                </span>
              </div>

              <p>{data.latest_triage.summary}</p>

              <h4>Risk Factors</h4>
              <ul>
                {data.latest_triage.reasons.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>

              <h4>Recommended Analyst Actions</h4>
              <ol>
                {data.latest_triage.recommendations.map((rec, i) => (
                  <li key={i}>{rec}</li>
                ))}
              </ol>

              <h4>Verified Sources</h4>
              <ul>
                {data.latest_triage.references.map((ref, i) => (
                  <li key={i}>
                    <a href={ref.url} target="_blank" rel="noreferrer">
                      {ref.title} ({ref.source})
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <h4 style={{ marginTop: 14 }}>
            Observed Occurrences ({data.occurrences.length})
          </h4>
          {data.occurrences.length === 0 ? (
            <p style={{ color: "var(--muted)", fontSize: "0.88rem" }}>
              Run triage to register canonical identity and occurrence history.
            </p>
          ) : (
            <ul className="mono" style={{ fontSize: "0.82rem" }}>
              {data.occurrences.map((o, i) => (
                <li key={`${o.scan_job_id}-${i}`}>
                  Scan {o.scan_job_id} &middot; Alert {o.scanner_alert_id || "—"} &middot;{" "}
                  Evidence {o.evidence_ref || "—"}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
