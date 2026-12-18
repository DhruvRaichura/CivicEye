import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Play, ShieldAlert } from "lucide-react";
import { listTargets } from "../../services/targetService";
import { listTargetAuthorizations } from "../../services/authorizationService";
import { createScanJob } from "../../services/scanService";
import type { Target } from "../../types/target";
import type { Authorization } from "../../types/authorization";
import type { ScanProfile } from "../../types/scan";

export function ScanCreate() {
  const navigate = useNavigate();
  const [targets, setTargets] = useState<Target[]>([]);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [authorizations, setAuthorizations] = useState<Authorization[]>([]);
  const [selectedAuthId, setSelectedAuthId] = useState("");
  const [profile, setProfile] = useState<ScanProfile>("zap_baseline_passive");
  const [targetUrl, setTargetUrl] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void listTargets({ limit: 100, offset: 0 }).then((res) => {
      setTargets(res.items);
    });
  }, []);

  useEffect(() => {
    if (!selectedTargetId) {
      return;
    }
    const target = targets.find((t) => t.id === selectedTargetId);
    if (target) {
      const scheme = target.is_lab_target ? "http" : "https";
      setTargetUrl(`${scheme}://${target.canonical_domain}/`);
    }
    void listTargetAuthorizations(selectedTargetId, { limit: 50, offset: 0 }).then(
      (res) => {
        const active = res.items.filter((a) => a.status === "active");
        setAuthorizations(active);
        setSelectedAuthId(active[0]?.id || "");
      }
    );
  }, [selectedTargetId, targets]);

  const selectedAuth = authorizations.find((a) => a.id === selectedAuthId);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!selectedTargetId) return;
    setError(null);
    setSubmitting(true);
    try {
      const job = await createScanJob({
        target_id: selectedTargetId,
        authorization_id: selectedAuthId || null,
        scan_profile: profile,
        target_url: targetUrl.trim() || undefined,
        idempotency_key: crypto.randomUUID(),
      });
      navigate(`/scans/${job.id}`);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: { message?: string; reason_code?: string } | string } } })
          ?.response?.data?.detail;
      if (typeof detail === "object" && detail !== null) {
        setError(
          `${detail.message || "Scan blocked"} (Reason: ${detail.reason_code || "POLICY_DENIED"})`
        );
      } else {
        setError(typeof detail === "string" ? detail : "Failed to queue scan job.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div>
      <div style={{ marginBottom: 14 }}>
        <Link to="/scans">&larr; Back to Scan Queue</Link>
      </div>
      <div className="card">
        <h1>New Bounded Scan Job</h1>
        <div className="alert alert-warning">
          <ShieldAlert size={16} style={{ verticalAlign: "middle", marginRight: 6 }} />
          All policy checks are enforced on the backend and re-verified by the worker
          immediately before execution.
        </div>
        {error && <div className="alert alert-danger">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="scan-target">Registered Target *</label>
            <select
              id="scan-target"
              className="form-control"
              value={selectedTargetId}
              onChange={(e) => setSelectedTargetId(e.target.value)}
              required
            >
              <option value="">Select target...</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.canonical_domain} {t.is_lab_target ? "(Lab)" : ""}
                </option>
              ))}
            </select>
          </div>

          <div className="form-group">
            <label htmlFor="scan-auth">Active Authorization Record</label>
            <select
              id="scan-auth"
              className="form-control"
              value={selectedAuthId}
              onChange={(e) => setSelectedAuthId(e.target.value)}
            >
              <option value="">None / Select active authorization...</option>
              {authorizations.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.granted_by} &mdash; valid until{" "}
                  {new Date(a.valid_until).toISOString()}
                </option>
              ))}
            </select>
          </div>

          {selectedAuth && (
            <div className="alert alert-success">
              <strong>Approved Scope:</strong>{" "}
              {selectedAuth.scopes
                .map((s) => `${s.host_pattern}${s.path_prefix} (${s.test_type})`)
                .join(", ")}
            </div>
          )}

          <div className="grid-2">
            <div className="form-group">
              <label htmlFor="scan-profile">Allowlisted Scan Profile *</label>
              <select
                id="scan-profile"
                className="form-control"
                value={profile}
                onChange={(e) => setProfile(e.target.value as ScanProfile)}
              >
                <option value="zap_baseline_passive">
                  zap_baseline_passive (passive)
                </option>
                <option value="zap_safe_http">
                  zap_safe_http (safe_http_checks)
                </option>
                <option value="zap_active_lab">
                  zap_active_lab (intrusive_testing, Lab Mode only)
                </option>
              </select>
            </div>
            <div className="form-group">
              <label htmlFor="scan-url">Target URL *</label>
              <input
                id="scan-url"
                className="form-control mono"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                required
              />
            </div>
          </div>

          <button type="submit" className="btn btn-primary" disabled={submitting}>
            <Play size={16} /> {submitting ? "Submitting..." : "Queue Scan Job"}
          </button>
        </form>
      </div>
    </div>
  );
}
