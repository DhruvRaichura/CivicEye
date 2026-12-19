import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Download, StopCircle } from "lucide-react";
import {
  cancelScanJob,
  downloadScanReport,
  getScanJob,
  listScanFindings,
} from "../../services/scanService";
import { FindingIntelligence } from "../../components/FindingIntelligence";
import type {
  Finding,
  FindingConfidence,
  FindingReviewStatus,
  FindingSeverity,
  ScanJob,
} from "../../types/scan";

export function ScanDetails() {
  const { scanId } = useParams<{ scanId: string }>();
  const [job, setJob] = useState<ScanJob | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | "">("");
  const [confidenceFilter, setConfidenceFilter] = useState<FindingConfidence | "">("");
  const [reviewFilter, setReviewFilter] = useState<FindingReviewStatus | "">("");
  const [urlFilter, setUrlFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDetails = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError(null);
    try {
      const [j, f] = await Promise.all([
        getScanJob(scanId),
        listScanFindings(scanId, {
          severity: severityFilter || undefined,
          confidence: confidenceFilter || undefined,
          review_status: reviewFilter || undefined,
          affected_url: urlFilter.trim() || undefined,
          limit: 100,
          offset: 0,
        }),
      ]);
      setJob(j);
      setFindings(f.items);
    } catch {
      setError("Failed to load scan details.");
    } finally {
      setLoading(false);
    }
  }, [scanId, severityFilter, confidenceFilter, reviewFilter, urlFilter]);

  useEffect(() => {
    void loadDetails();
  }, [loadDetails]);

  async function handleCancel() {
    if (!job) return;
    try {
      const updated = await cancelScanJob(job.id);
      setJob(updated);
    } catch {
      setError("Failed to cancel scan job.");
    }
  }

  async function handleDownloadReport() {
    if (!job) return;
    try {
      const blob = await downloadScanReport(job.id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `scan-${job.id}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setError("Raw report is unavailable or access was denied.");
    }
  }

  if (loading) return <p>Loading scan details...</p>;
  if (error || !job) return <div className="alert alert-danger">{error || "Not found."}</div>;

  return (
    <div>
      <div style={{ marginBottom: 14 }}>
        <Link to="/scans">&larr; Back to Scan Queue</Link>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h1 style={{ marginBottom: 4 }}>Scan Job</h1>
            <p className="mono" style={{ margin: 0, color: "var(--muted)" }}>
              {job.id}
            </p>
          </div>
          <span className="badge badge-neutral">{job.status}</span>
        </div>

        <div className="grid-2">
          <div>
            <p>
              <strong>Target URL:</strong> <span className="mono">{job.target_url}</span>
            </p>
            <p>
              <strong>Profile:</strong> <span className="mono">{job.scan_profile}</span>
            </p>
            <p>
              <strong>Policy Decision:</strong>{" "}
              <span className="mono">{job.policy_reason_code}</span>
            </p>
          </div>
          <div>
            <p>
              <strong>Created:</strong> {new Date(job.created_at).toISOString()}
            </p>
            <p>
              <strong>Started:</strong>{" "}
              {job.started_at ? new Date(job.started_at).toISOString() : "—"}
            </p>
            <p>
              <strong>Finished:</strong>{" "}
              {job.finished_at ? new Date(job.finished_at).toISOString() : "—"}
            </p>
          </div>
        </div>

        {job.error_message && (
          <div className="alert alert-danger" style={{ marginTop: 12 }}>
            {job.error_code}: {job.error_message}
          </div>
        )}

        <div style={{ display: "flex", gap: 10, marginTop: 12 }}>
          {(job.status === "queued" || job.status === "running") && (
            <button className="btn btn-danger" onClick={handleCancel}>
              <StopCircle size={16} /> Cancel Scan
            </button>
          )}
          {job.status === "completed" && (
            <button className="btn" onClick={handleDownloadReport}>
              <Download size={16} /> Download Raw Report
            </button>
          )}
        </div>
      </div>

      <div className="card">
        <h2>Normalized Candidate Findings ({findings.length})</h2>
        <p style={{ color: "var(--muted)", fontSize: "0.88rem" }}>
          Scanner alerts are unconfirmed candidates until reviewed by a security analyst.
        </p>

        <div className="grid-2" style={{ marginBottom: 14 }}>
          <select
            className="form-control"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as FindingSeverity | "")}
          >
            <option value="">All Severities</option>
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
            <option value="info">info</option>
          </select>
          <select
            className="form-control"
            value={confidenceFilter}
            onChange={(e) =>
              setConfidenceFilter(e.target.value as FindingConfidence | "")
            }
          >
            <option value="">All Confidences</option>
            <option value="confirmed">confirmed</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
          <select
            className="form-control"
            value={reviewFilter}
            onChange={(e) =>
              setReviewFilter(e.target.value as FindingReviewStatus | "")
            }
          >
            <option value="">All Review Statuses</option>
            <option value="needs_review">needs_review</option>
            <option value="confirmed">confirmed</option>
            <option value="false_positive">false_positive</option>
          </select>
          <input
            className="form-control"
            placeholder="Filter by affected URL..."
            value={urlFilter}
            onChange={(e) => setUrlFilter(e.target.value)}
          />
        </div>

        {findings.length === 0 ? (
          <p style={{ color: "var(--muted)" }}>No findings recorded for this filter.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Title</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Review Status</th>
                <th>Affected URL</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr
                  key={f.id}
                  onClick={() => setSelectedFinding(f)}
                  style={{ cursor: "pointer" }}
                >
                  <td>{f.title}</td>
                  <td>{f.severity}</td>
                  <td>{f.confidence}</td>
                  <td>{f.review_status}</td>
                  <td className="mono">{f.affected_url}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selectedFinding && (
        <div className="card">
          <div className="card-header">
            <h3 style={{ margin: 0 }}>{selectedFinding.title}</h3>
            <button className="btn" onClick={() => setSelectedFinding(null)}>
              Close
            </button>
          </div>
          <p>
            <strong>Scanner:</strong> {selectedFinding.scanner} (Alert{" "}
            {selectedFinding.scanner_alert_id})
          </p>
          <p>
            <strong>Description:</strong> {selectedFinding.description}
          </p>
          <p>
            <strong>Sanitized Evidence Summary:</strong>{" "}
            <span className="mono">{selectedFinding.evidence_summary || "—"}</span>
          </p>
          <FindingIntelligence findingId={selectedFinding.id} />
        </div>
      )}
    </div>
  );
}
