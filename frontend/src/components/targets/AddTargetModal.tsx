import { useState, type FormEvent } from "react";
import { AlertTriangle } from "lucide-react";
import { createTarget } from "../../services/targetService";
import type { Target } from "../../types/target";

interface AddTargetModalProps {
  onClose: () => void;
  onCreated: (target: Target) => void;
}

export function AddTargetModal({ onClose, onCreated }: AddTargetModalProps) {
  const [domain, setDomain] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [isLabTarget, setIsLabTarget] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const created = await createTarget({
        domain: domain.trim(),
        display_name: displayName.trim() || null,
        is_lab_target: isLabTarget,
      });
      onCreated(created);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: unknown } } })?.response?.data
          ?.detail;
      setError(
        typeof detail === "string"
          ? detail
          : "Failed to register target. Enter a valid hostname (e.g. app.example.org)."
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal-box">
        <h2>Register Target Asset</h2>
        <div className="alert alert-warning">
          <AlertTriangle size={16} style={{ verticalAlign: "middle", marginRight: 6 }} />
          <strong>Notice:</strong> Registering a domain does <strong>not</strong>{" "}
          authorize active scanning. An approved, non-expired authorization record
          with evidence is required before any assessment.
        </div>

        {error && <div className="alert alert-danger">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="target-domain">Hostname *</label>
            <input
              id="target-domain"
              className="form-control"
              placeholder="app.example.org"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              required
            />
          </div>

          <div className="form-group">
            <label htmlFor="target-display-name">Display Name (optional)</label>
            <input
              id="target-display-name"
              className="form-control"
              placeholder="Customer Portal Staging"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
            />
          </div>

          <div className="form-group" style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <input
              id="target-lab"
              type="checkbox"
              checked={isLabTarget}
              onChange={(e) => setIsLabTarget(e.target.checked)}
            />
            <label htmlFor="target-lab" style={{ marginBottom: 0 }}>
              Owned local lab target (Lab Mode)
            </label>
          </div>

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Registering..." : "Register Target"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
