import { useState, type FormEvent } from "react";
import { ShieldOff } from "lucide-react";

interface RevokeModalProps {
  onClose: () => void;
  onConfirm: (reason: string) => Promise<void>;
}

export function RevokeModal({ onClose, onConfirm }: RevokeModalProps) {
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (reason.trim().length < 3) {
      setError("Please provide a revocation reason (at least 3 characters).");
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      await onConfirm(reason.trim());
    } catch {
      setError("Failed to revoke authorization.");
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal-box">
        <h2>
          <ShieldOff size={18} style={{ verticalAlign: "middle", marginRight: 6 }} />
          Revoke Authorization
        </h2>
        <div className="alert alert-danger">
          Revoking this authorization takes effect immediately and{" "}
          <strong>blocks all future active testing</strong> against the target.
          The historical record and audit trail will be preserved.
        </div>
        {error && <div className="alert alert-danger">{error}</div>}
        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="revoke-reason">Revocation Reason *</label>
            <textarea
              id="revoke-reason"
              className="form-control"
              rows={3}
              placeholder="e.g., Assessment window ended early or scope changed"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              required
            />
          </div>
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-danger" disabled={submitting}>
              {submitting ? "Revoking..." : "Confirm Revocation"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
