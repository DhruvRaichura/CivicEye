import type { AuthorizationStatus } from "../types/authorization";

interface StatusBadgeProps {
  status: AuthorizationStatus | "registered" | "archived" | null;
}

export function StatusBadge({ status }: StatusBadgeProps) {
  if (!status) {
    return <span className="badge badge-neutral">Not Authorized</span>;
  }

  switch (status) {
    case "active":
      return <span className="badge badge-active">Authorized (Active)</span>;
    case "pending":
      return <span className="badge badge-pending">Pending Review</span>;
    case "expired":
      return <span className="badge badge-danger">Expired</span>;
    case "revoked":
      return <span className="badge badge-danger">Revoked</span>;
    case "rejected":
      return <span className="badge badge-danger">Rejected</span>;
    case "registered":
      return <span className="badge badge-neutral">Registered</span>;
    case "archived":
      return <span className="badge badge-neutral">Archived</span>;
    default:
      return <span className="badge badge-neutral">{status}</span>;
  }
}
