import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { CheckCircle, ShieldOff, XCircle } from "lucide-react";
import {
  approveAuthorization,
  createAuthorization,
  getAuthorization,
  rejectAuthorization,
  revokeAuthorization,
} from "../services/authorizationService";
import { getTarget } from "../services/targetService";
import type { User } from "../types/auth";
import type { Authorization, TestType } from "../types/authorization";
import { StatusBadge } from "../components/StatusBadge";
import { RevokeModal } from "../components/authorizations/RevokeModal";

interface AuthorizationPageProps {
  currentUser: User;
}

export function AuthorizationPage({ currentUser }: AuthorizationPageProps) {
  const { targetId, authorizationId } = useParams<{
    targetId?: string;
    authorizationId?: string;
  }>();
  const navigate = useNavigate();
  const isCreateMode = Boolean(targetId && !authorizationId);

  // Detail state
  const [auth, setAuth] = useState<Authorization | null>(null);
  const [loading, setLoading] = useState(!isCreateMode);
  const [error, setError] = useState<string | null>(null);
  const [reviewNotes, setReviewNotes] = useState("");
  const [showRevokeModal, setShowRevokeModal] = useState(false);

  // Create form state
  const [grantedBy, setGrantedBy] = useState("");
  const [grantorRole, setGrantorRole] = useState("");
  const [restrictions, setRestrictions] = useState("");
  const [validFrom, setValidFrom] = useState(
    () => new Date().toISOString().slice(0, 16)
  );
  const [validUntil, setValidUntil] = useState(
    () => new Date(Date.now() + 7 * 86400_000).toISOString().slice(0, 16)
  );
  const [hostPattern, setHostPattern] = useState("");
  const [pathPrefix, setPathPrefix] = useState("/");
  const [testType, setTestType] = useState<TestType>("safe_http_checks");
  const [maxRpm, setMaxRpm] = useState(60);
  const [evidenceFile, setEvidenceFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadDetail = useCallback(async () => {
    if (!authorizationId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await getAuthorization(authorizationId);
      setAuth(data);
    } catch {
      setError("Authorization record not found.");
    } finally {
      setLoading(false);
    }
  }, [authorizationId]);

  useEffect(() => {
    if (isCreateMode && targetId) {
      void getTarget(targetId).then((t) => setHostPattern(t.canonical_domain)).catch(() => {});
    } else {
      void loadDetail();
    }
  }, [isCreateMode, targetId, loadDetail]);

  async function handleCreateSubmit(e: FormEvent) {
    e.preventDefault();
    if (!targetId || !evidenceFile) {
      setError("An evidence document file is required.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const created = await createAuthorization(
        targetId,
        {
          granted_by: grantedBy.trim(),
          grantor_role: grantorRole.trim(),
          restrictions: restrictions.trim() || null,
          valid_from: new Date(validFrom + ":00Z").toISOString(),
          valid_until: new Date(validUntil + ":00Z").toISOString(),
          scopes: [
            {
              host_pattern: hostPattern.trim(),
              path_prefix: pathPrefix.trim() || "/",
              test_type: testType,
              max_requests_per_minute: Number(maxRpm),
            },
          ],
          idempotency_key: crypto.randomUUID(),
        },
        evidenceFile
      );
      navigate(`/authorizations/${created.id}`);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: unknown } } })?.response?.data
          ?.detail;
      setError(
        typeof detail === "string"
          ? detail
          : "Failed to submit authorization. Check all fields and evidence file."
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleApprove() {
    if (!auth) return;
    try {
      const updated = await approveAuthorization(auth.id, reviewNotes);
      setAuth(updated);
    } catch {
      setError("Failed to approve authorization.");
    }
  }

  async function handleReject() {
    if (!auth) return;
    try {
      const updated = await rejectAuthorization(auth.id, reviewNotes);
      setAuth(updated);
    } catch {
      setError("Failed to reject authorization.");
    }
  }

  async function handleRevoke(reason: string) {
    if (!auth) return;
    const updated = await revokeAuthorization(auth.id, reason);
    setAuth(updated);
    setShowRevokeModal(false);
  }

  if (isCreateMode) {
    return (
      <div>
        <div style={{ marginBottom: 14 }}>
          <Link to={`/targets/${targetId}`}>&larr; Back to Target</Link>
        </div>
        <div className="card">
          <h1>Submit Authorization Record</h1>
          <div className="alert alert-warning">
            New authorizations start in <strong>pending</strong> status and require
            authorized reviewer approval before any testing is permitted.
          </div>
          {error && <div className="alert alert-danger">{error}</div>}
          <form onSubmit={handleCreateSubmit}>
            <div className="grid-2">
              <div className="form-group">
                <label htmlFor="granted-by">Grantor Name / Organization *</label>
                <input
                  id="granted-by"
                  className="form-control"
                  placeholder="Jane Doe (Acme Corp)"
                  value={grantedBy}
                  onChange={(e) => setGrantedBy(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <label htmlFor="grantor-role">Grantor Role *</label>
                <input
                  id="grantor-role"
                  className="form-control"
                  placeholder="CISO / Domain Owner"
                  value={grantorRole}
                  onChange={(e) => setGrantorRole(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="grid-2">
              <div className="form-group">
                <label htmlFor="valid-from">Valid From (UTC) *</label>
                <input
                  id="valid-from"
                  type="datetime-local"
                  className="form-control"
                  value={validFrom}
                  onChange={(e) => setValidFrom(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <label htmlFor="valid-until">Valid Until (UTC) *</label>
                <input
                  id="valid-until"
                  type="datetime-local"
                  className="form-control"
                  value={validUntil}
                  onChange={(e) => setValidUntil(e.target.value)}
                  required
                />
              </div>
            </div>

            <h3>Explicit Testing Scope</h3>
            <div className="grid-2">
              <div className="form-group">
                <label htmlFor="scope-host">Exact Hostname *</label>
                <input
                  id="scope-host"
                  className="form-control mono"
                  value={hostPattern}
                  onChange={(e) => setHostPattern(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <label htmlFor="scope-path">Allowed Path Prefix *</label>
                <input
                  id="scope-path"
                  className="form-control mono"
                  value={pathPrefix}
                  onChange={(e) => setPathPrefix(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <label htmlFor="scope-type">Permitted Test Category *</label>
                <select
                  id="scope-type"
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
              <div className="form-group">
                <label htmlFor="scope-rpm">Max Requests / Minute *</label>
                <input
                  id="scope-rpm"
                  type="number"
                  min={1}
                  max={6000}
                  className="form-control"
                  value={maxRpm}
                  onChange={(e) => setMaxRpm(Number(e.target.value))}
                  required
                />
              </div>
            </div>

            <div className="form-group">
              <label htmlFor="restrictions">Restrictions / Notes</label>
              <textarea
                id="restrictions"
                className="form-control"
                rows={2}
                value={restrictions}
                onChange={(e) => setRestrictions(e.target.value)}
              />
            </div>

            <div className="form-group">
              <label htmlFor="evidence-file">
                Signed Authorization Evidence (.pdf, .png, .txt, .eml, .docx) *
              </label>
              <input
                id="evidence-file"
                type="file"
                className="form-control"
                onChange={(e) => setEvidenceFile(e.target.files?.[0] || null)}
                required
              />
            </div>

            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Submitting..." : "Submit Authorization"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  if (loading) return <p>Loading authorization...</p>;
  if (error || !auth) return <div className="alert alert-danger">{error || "Not found."}</div>;

  const isReviewer =
    currentUser.role === "reviewer" || currentUser.role === "admin";

  return (
    <div>
      <div style={{ marginBottom: 14 }}>
        <Link to={`/targets/${auth.target_id}`}>&larr; Back to Target</Link>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h1 style={{ marginBottom: 4 }}>Authorization Record</h1>
            <p className="mono" style={{ margin: 0, color: "var(--muted)" }}>
              ID: {auth.id}
            </p>
          </div>
          <StatusBadge status={auth.status} />
        </div>

        <div className="grid-2">
          <div>
            <p>
              <strong>Granted By:</strong> {auth.granted_by} ({auth.grantor_role})
            </p>
            <p>
              <strong>Valid From (UTC):</strong>{" "}
              {new Date(auth.valid_from).toISOString()}
            </p>
            <p>
              <strong>Valid Until (UTC):</strong>{" "}
              {new Date(auth.valid_until).toISOString()}
            </p>
          </div>
          <div>
            <p>
              <strong>Evidence File:</strong> {auth.evidence_filename}
            </p>
            <p className="mono" style={{ wordBreak: "break-all", fontSize: "0.8rem" }}>
              <strong>SHA-256:</strong> {auth.evidence_checksum}
            </p>
            <p className="mono" style={{ fontSize: "0.8rem" }}>
              <strong>Storage Ref:</strong> {auth.evidence_ref}
            </p>
          </div>
        </div>

        {auth.restrictions && (
          <p style={{ marginTop: 10 }}>
            <strong>Restrictions:</strong> {auth.restrictions}
          </p>
        )}

        {auth.revoked_at && (
          <div className="alert alert-danger" style={{ marginTop: 12 }}>
            <strong>Revoked</strong> at {new Date(auth.revoked_at).toISOString()} &mdash;
            Reason: {auth.revocation_reason}
          </div>
        )}
      </div>

      <div className="card">
        <h2>Permitted Scope Entries</h2>
        <table className="table">
          <thead>
            <tr>
              <th>Host</th>
              <th>Path Prefix</th>
              <th>Test Type</th>
              <th>Max Req / Min</th>
              <th>UTC Time Window</th>
            </tr>
          </thead>
          <tbody>
            {auth.scopes.map((scope) => (
              <tr key={scope.id}>
                <td className="mono">{scope.host_pattern}</td>
                <td className="mono">{scope.path_prefix}</td>
                <td>{scope.test_type}</td>
                <td>{scope.max_requests_per_minute}</td>
                <td>
                  {scope.time_window_start && scope.time_window_end
                    ? `${scope.time_window_start}–${scope.time_window_end}`
                    : "Anytime"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {isReviewer && auth.status === "pending" && (
        <div className="card">
          <h2>Reviewer Decision</h2>
          <div className="form-group">
            <label htmlFor="review-notes">Review Notes</label>
            <input
              id="review-notes"
              className="form-control"
              value={reviewNotes}
              onChange={(e) => setReviewNotes(e.target.value)}
              placeholder="Document verification of grantor and evidence..."
            />
          </div>
          <div style={{ display: "flex", gap: 10 }}>
            <button className="btn btn-success" onClick={handleApprove}>
              <CheckCircle size={16} /> Approve Authorization
            </button>
            <button className="btn btn-danger" onClick={handleReject}>
              <XCircle size={16} /> Reject Authorization
            </button>
          </div>
        </div>
      )}

      {(auth.status === "pending" || auth.status === "active") && (
        <div className="card">
          <h2>Revocation</h2>
          <p style={{ color: "var(--muted)", marginBottom: 12 }}>
            Immediately revoke this authorization to block any future active testing.
          </p>
          <button className="btn btn-danger" onClick={() => setShowRevokeModal(true)}>
            <ShieldOff size={16} /> Revoke Authorization
          </button>
        </div>
      )}

      {showRevokeModal && (
        <RevokeModal
          onClose={() => setShowRevokeModal(false)}
          onConfirm={handleRevoke}
        />
      )}
    </div>
  );
}
