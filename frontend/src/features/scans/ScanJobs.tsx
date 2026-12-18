import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { listScanJobs } from "../../services/scanService";
import type { ScanJob, ScanJobStatus } from "../../types/scan";

function scanBadgeClass(status: ScanJobStatus): string {
  switch (status) {
    case "completed":
      return "badge-active";
    case "queued":
    case "running":
    case "authorizing":
    case "normalizing":
      return "badge-pending";
    case "rejected":
    case "failed":
    case "cancelled":
      return "badge-danger";
    default:
      return "badge-neutral";
  }
}

export function ScanJobs() {
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadJobs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await listScanJobs({ limit: 50, offset: 0 });
      setJobs(res.items);
      setTotal(res.total);
    } catch {
      setError("Failed to load scan jobs.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadJobs();
  }, [loadJobs]);

  return (
    <div>
      <div className="card-header">
        <div>
          <h1 style={{ marginBottom: 4 }}>Scan Queue</h1>
          <p style={{ margin: 0, color: "var(--muted)" }}>
            Bounded scan jobs ({total}).
          </p>
        </div>
        <Link className="btn btn-primary" to="/scans/new">
          <Plus size={16} /> New Scan
        </Link>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      <div className="card">
        {loading ? (
          <p>Loading scan jobs...</p>
        ) : jobs.length === 0 ? (
          <p style={{ color: "var(--muted)" }}>No scan jobs created yet.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Status</th>
                <th>Profile</th>
                <th>Target URL</th>
                <th>Policy Decision</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((job) => (
                <tr key={job.id}>
                  <td>
                    <span className={`badge ${scanBadgeClass(job.status)}`}>
                      {job.status}
                    </span>
                  </td>
                  <td className="mono">{job.scan_profile}</td>
                  <td className="mono">{job.target_url}</td>
                  <td className="mono">{job.policy_reason_code}</td>
                  <td>{new Date(job.created_at).toLocaleString()}</td>
                  <td>
                    <Link className="btn" to={`/scans/${job.id}`}>
                      Inspect
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
