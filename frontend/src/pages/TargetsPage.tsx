import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Plus, Search } from "lucide-react";
import { listTargets } from "../services/targetService";
import type { Target } from "../types/target";
import { StatusBadge } from "../components/StatusBadge";
import { AddTargetModal } from "../components/targets/AddTargetModal";

export function TargetsPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showAddModal, setShowAddModal] = useState(false);

  const loadTargets = useCallback(async (query: string) => {
    setLoading(true);
    setError(null);
    try {
      const res = await listTargets({
        search: query.trim() || undefined,
        limit: 50,
        offset: 0,
      });
      setTargets(res.items);
      setTotal(res.total);
    } catch {
      setError("Failed to load target inventory.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTargets(search);
  }, [loadTargets, search]);

  return (
    <div>
      <div className="card-header">
        <div>
          <h1 style={{ marginBottom: 4 }}>Target Inventory</h1>
          <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.9rem" }}>
            Registered assets ({total}). Registration alone never grants permission to scan.
          </p>
        </div>
        <button className="btn btn-primary" onClick={() => setShowAddModal(true)}>
          <Plus size={16} /> Add Target
        </button>
      </div>

      <div className="card" style={{ padding: 14 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <Search size={16} color="#94a3b8" />
          <input
            className="form-control"
            placeholder="Search by hostname or display name..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      <div className="card">
        {loading ? (
          <p>Loading targets...</p>
        ) : targets.length === 0 ? (
          <p style={{ color: "var(--muted)" }}>
            No targets registered yet. Click &ldquo;Add Target&rdquo; to register an asset.
          </p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>Display Name</th>
                <th>Target Status</th>
                <th>Authorization Status</th>
                <th>Valid Until</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((target) => (
                <tr key={target.id}>
                  <td className="mono">
                    <Link to={`/targets/${target.id}`}>{target.canonical_domain}</Link>
                    {target.is_lab_target && (
                      <span
                        className="badge badge-neutral"
                        style={{ marginLeft: 8, fontSize: "0.7rem" }}
                      >
                        Lab
                      </span>
                    )}
                  </td>
                  <td>{target.display_name || "—"}</td>
                  <td>
                    <StatusBadge status={target.status} />
                  </td>
                  <td>
                    <StatusBadge status={target.authorization_status} />
                  </td>
                  <td>
                    {target.active_authorization_valid_until
                      ? new Date(target.active_authorization_valid_until).toLocaleString()
                      : "—"}
                  </td>
                  <td>
                    <Link className="btn" to={`/targets/${target.id}`}>
                      View Details
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {showAddModal && (
        <AddTargetModal
          onClose={() => setShowAddModal(false)}
          onCreated={() => {
            setShowAddModal(false);
            void loadTargets(search);
          }}
        />
      )}
    </div>
  );
}
