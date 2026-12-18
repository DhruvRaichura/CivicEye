import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";
import { Archive, FileCheck2, ShieldCheck } from "lucide-react";
import {
  archiveTarget,
  checkTargetPolicy,
  getTarget,
} from "../services/targetService";
import { listTargetAuthorizations } from "../services/authorizationService";
import type { Target } from "../types/target";
import type {
  Authorization,
  PolicyDecision,
  TestType,
} from "../types/authorization";
import { StatusBadge } from "../components/StatusBadge";

export function TargetDetailPage() {
  const { targetId } = useParams<{ targetId: string }>();
  const [target, setTarget] = useState<Target | null>(null);
  const [authorizations, setAuthorizations] = useState<Authorization[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Policy evaluator test form
  const [testUrl, setTestUrl] = useState("");
  const [testType, setTestType] = useState<TestType>("safe_http_checks");
  const [policyResult, setPolicyResult] = useState<PolicyDecision | null>(null);
  const [checkingPolicy, setCheckingPolicy] = useState(false);

  const loadData = useCallback(async () => {
    if (!targetId) return;
    setLoading(true);
    setError(null);
    try {
      const [t, authRes] = await Promise.all([
        getTarget(targetId),
        listTargetAuthorizations(targetId, { limit: 50, offset: 0 }),
      ]);
      setTarget(t);
      setAuthorizations(authRes.items);
      setTestUrl(`https://${t.canonical_domain}/`);
    } catch {
      setError("Target not found or inaccessible.");
    } finally {
      setLoading(false);
    }
  }, [targetId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleArchive() {
    if (!target) return;
    try {
      const updated = await archiveTarget(target.id);
      setTarget(updated);
    } catch {
      setError("Failed to archive target.");
    }
  }

  async function handlePolicyCheck(e: FormEvent) {
    e.preventDefault();
    if (!target) return;
    setCheckingPolicy(true);
    try {
      const res = await checkTargetPolicy(target.id, testUrl.trim(), testType);
      setPolicyResult(res);
    } catch {
      setError("Failed to evaluate policy.");
    } finally {
      setCheckingPolicy(false);
    }
  }

  if (loading) return <p>Loading target details...</p>;
  if (error || !target) return <div className="alert alert-danger">{error || "Target not found."}</div>;

  return (
    <div>
      <div style={{ marginBottom: 14 }}>
        <Link to="/targets">&larr; Back to Targets</Link>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h1 style={{ marginBottom: 4 }} className="mono">
              {target.canonical_domain}
            </h1>
            <p style={{ margin: 0, color: "var(--muted)" }}>
              {target.display_name || "No display name"} &middot; Created{" "}
              {new Date(target.created_at).toLocaleString()}
            </p>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <StatusBadge status={target.status} />
            <StatusBadge status={target.authorization_status} />
          </div>
        </div>

        {target.authorization_status !== "active" && (
          <div className="alert alert-warning">
            Active security testing is <strong>denied</strong> for this target until an
            authorization record is submitted, reviewed, and active.
          </div>
        )}

        <div style={{ display: "flex", gap: 10 }}>
          {target.status !== "archived" && (
            <>
              <Link
                className="btn btn-primary"
                to={`/targets/${target.id}/authorizations/new`}
              >
                <FileCheck2 size={16} /> Add Authorization
              </Link>
              <button className="btn" onClick={handleArchive}>
                <Archive size={16} /> Archive Target
              </button>
            </>
          )}
        </div>
      </div>

      <div className="card">
        <h2>Authorization History</h2>
        {authorizations.length === 0 ? (
          <p style={{ color: "var(--muted)" }}>
            No authorization records submitted yet.
          </p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Status</th>
                <th>Granted By</th>
                <th>Valid Window (UTC)</th>
                <th>Scopes</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {authorizations.map((auth) => (
                <tr key={auth.id}>
                  <td>
                    <StatusBadge status={auth.status} />
                  </td>
                  <td>
                    {auth.granted_by}
                    <div style={{ fontSize: "0.78rem", color: "var(--muted)" }}>
                      {auth.grantor_role}
                    </div>
                  </td>
                  <td style={{ fontSize: "0.84rem" }}>
                    {new Date(auth.valid_from).toISOString()} &rarr;{" "}
                    {new Date(auth.valid_until).toISOString()}
                  </td>
                  <td className="mono" style={{ fontSize: "0.82rem" }}>
                    {auth.scopes.map((s) => `${s.host_pattern}${s.path_prefix} (${s.test_type})`).join(", ")}
                  </td>
                  <td>
                    <Link className="btn" to={`/authorizations/${auth.id}`}>
                      View
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h2>
          <ShieldCheck size={18} style={{ verticalAlign: "middle", marginRight: 6 }} />
          Authorization Policy Evaluator (Default-Deny Check)
        </h2>
        <form onSubmit={handlePolicyCheck} className="grid-2" style={{ alignItems: "end" }}>
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label htmlFor="policy-url">Requested URL</label>
            <input
              id="policy-url"
              className="form-control mono"
              value={testUrl}
              onChange={(e) => setTestUrl(e.target.value)}
              required
            />
          </div>
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label htmlFor="policy-type">Test Category</label>
            <select
              id="policy-type"
              className="form-control"
              value={testType}
              onChange={(e) => setTestType(e.target.value as TestType)}
            >
              <option value="passive">passive</option>
              <option value="safe_http_checks">safe_http_checks</option>
              <option value="authenticated_testing">authenticated_testing</option>
              <option value="intrusive_testing">intrusive_testing</option>
            </select>
          </div>
          <div>
            <button type="submit" className="btn btn-primary" disabled={checkingPolicy}>
              {checkingPolicy ? "Evaluating..." : "Evaluate Policy"}
            </button>
          </div>
        </form>

        {policyResult && (
          <div
            className={`alert ${policyResult.allowed ? "alert-success" : "alert-danger"}`}
            style={{ marginTop: 14, marginBottom: 0 }}
          >
            <strong>{policyResult.allowed ? "ALLOW" : "DENY"}</strong> &mdash; Reason:{" "}
            <span className="mono">{policyResult.reason}</span>
          </div>
        )}
      </div>
    </div>
  );
}
