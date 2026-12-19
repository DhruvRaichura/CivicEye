import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Activity, Download, Plus, ShieldAlert } from "lucide-react";
import {
  addSocIoc,
  downloadSocSummaryReport,
  getSocDashboard,
  ingestSocEvent,
  listSocEvents,
  updateSocAlertStatus,
} from "../services/socService";
import type {
  IocIndicatorType,
  SecurityEvent,
  SocAlertStatus,
  SocDashboard,
  SocSeverity,
} from "../types/soc";

export function SocDashboardPage() {
  const [dashboard, setDashboard] = useState<SocDashboard | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Event ingestion form
  const [source, setSource] = useState("firewall");
  const [eventType, setEventType] = useState("failed_login");
  const [srcIp, setSrcIp] = useState("");
  const [severity, setSeverity] = useState<SocSeverity>("low");

  // IOC form
  const [iocType, setIocType] = useState<IocIndicatorType>("ip");
  const [iocValue, setIocValue] = useState("");

  const loadSoc = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [dash, evs] = await Promise.all([
        getSocDashboard(),
        listSocEvents(25),
      ]);
      setDashboard(dash);
      setEvents(evs);
    } catch {
      setError("Failed to load SOC monitoring data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSoc();
  }, [loadSoc]);

  async function handleIngestEvent(e: FormEvent) {
    e.preventDefault();
    try {
      await ingestSocEvent({
        source: source.trim(),
        event_type: eventType.trim(),
        src_ip: srcIp.trim() || null,
        severity,
      });
      await loadSoc();
    } catch {
      setError("Failed to ingest telemetry event.");
    }
  }

  async function handleAddIoc(e: FormEvent) {
    e.preventDefault();
    if (!iocValue.trim()) return;
    try {
      await addSocIoc({
        indicator_type: iocType,
        value: iocValue.trim(),
      });
      setIocValue("");
      await loadSoc();
    } catch {
      setError("Failed to add local IOC.");
    }
  }

  async function handleAlertStatus(alertId: string, status: SocAlertStatus) {
    try {
      await updateSocAlertStatus(alertId, status);
      await loadSoc();
    } catch {
      setError("Failed to update alert status.");
    }
  }

  async function handleExportReport() {
    try {
      const blob = await downloadSocSummaryReport(24);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "soc-incident-report-24h.json";
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setError("Failed to export incident summary report.");
    }
  }

  return (
    <div>
      <div className="card-header">
        <div>
          <h1 style={{ marginBottom: 4 }}>
            <Activity size={22} style={{ verticalAlign: "middle", marginRight: 8 }} />
            SOC Monitoring &amp; Correlation
          </h1>
          <p style={{ margin: 0, color: "var(--muted)" }}>
            Continuous telemetry ingestion, local IOC matching, and rolling-window alert correlation.
          </p>
        </div>
        <button className="btn" onClick={handleExportReport}>
          <Download size={16} /> Export 24h Report
        </button>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}
      {loading && <p>Loading SOC dashboard...</p>}

      {dashboard && (
        <>
          <div className="grid-2" style={{ marginBottom: 20 }}>
            <div className="card" style={{ marginBottom: 0 }}>
              <div style={{ color: "var(--muted)", fontSize: "0.85rem" }}>Total Events</div>
              <h2 style={{ margin: "6px 0 0" }}>{dashboard.total_events}</h2>
            </div>
            <div className="card" style={{ marginBottom: 0 }}>
              <div style={{ color: "var(--muted)", fontSize: "0.85rem" }}>Open Alerts</div>
              <h2 style={{ margin: "6px 0 0" }}>{dashboard.open_alerts}</h2>
            </div>
            <div className="card" style={{ marginBottom: 0 }}>
              <div style={{ color: "var(--muted)", fontSize: "0.85rem" }}>Local IOCs</div>
              <h2 style={{ margin: "6px 0 0" }}>{dashboard.ioc_count}</h2>
            </div>
            <div className="card" style={{ marginBottom: 0 }}>
              <div style={{ color: "var(--muted)", fontSize: "0.85rem" }}>Critical / High Open</div>
              <h2 style={{ margin: "6px 0 0" }}>
                {(dashboard.severity.critical || 0)} / {(dashboard.severity.high || 0)}
              </h2>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <h2>Ingest Telemetry Event</h2>
              <form onSubmit={handleIngestEvent}>
                <div className="form-group">
                  <label htmlFor="soc-source">Source</label>
                  <input
                    id="soc-source"
                    className="form-control"
                    value={source}
                    onChange={(e) => setSource(e.target.value)}
                    required
                  />
                </div>
                <div className="form-group">
                  <label htmlFor="soc-type">Event Type</label>
                  <input
                    id="soc-type"
                    className="form-control"
                    value={eventType}
                    onChange={(e) => setEventType(e.target.value)}
                    required
                  />
                </div>
                <div className="form-group">
                  <label htmlFor="soc-ip">Source IP</label>
                  <input
                    id="soc-ip"
                    className="form-control mono"
                    placeholder="198.51.100.20"
                    value={srcIp}
                    onChange={(e) => setSrcIp(e.target.value)}
                  />
                </div>
                <div className="form-group">
                  <label htmlFor="soc-sev">Severity</label>
                  <select
                    id="soc-sev"
                    className="form-control"
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value as SocSeverity)}
                  >
                    <option value="low">low</option>
                    <option value="medium">medium</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </select>
                </div>
                <button type="submit" className="btn btn-primary">
                  <Plus size={16} /> Ingest Event
                </button>
              </form>
            </div>

            <div className="card">
              <h2>Add Local Threat Indicator (IOC)</h2>
              <form onSubmit={handleAddIoc}>
                <div className="form-group">
                  <label htmlFor="ioc-type">Indicator Type</label>
                  <select
                    id="ioc-type"
                    className="form-control"
                    value={iocType}
                    onChange={(e) => setIocType(e.target.value as IocIndicatorType)}
                  >
                    <option value="ip">ip</option>
                    <option value="domain">domain</option>
                    <option value="sha256">sha256</option>
                  </select>
                </div>
                <div className="form-group">
                  <label htmlFor="ioc-val">Indicator Value</label>
                  <input
                    id="ioc-val"
                    className="form-control mono"
                    placeholder="198.51.100.20 or evil.example"
                    value={iocValue}
                    onChange={(e) => setIocValue(e.target.value)}
                    required
                  />
                </div>
                <button type="submit" className="btn btn-primary">
                  <Plus size={16} /> Add IOC
                </button>
              </form>
            </div>
          </div>

          <div className="card">
            <h2>
              <ShieldAlert size={18} style={{ verticalAlign: "middle", marginRight: 6 }} />
              Correlated Alerts ({dashboard.recent_alerts.length})
            </h2>
            {dashboard.recent_alerts.length === 0 ? (
              <p style={{ color: "var(--muted)" }}>No alerts triggered yet.</p>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Title</th>
                    <th>Source IP</th>
                    <th>Count</th>
                    <th>Status</th>
                    <th>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {dashboard.recent_alerts.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <span className="badge badge-danger">{a.severity}</span>
                      </td>
                      <td>{a.title}</td>
                      <td className="mono">{a.source_ip || "—"}</td>
                      <td>{a.event_count}</td>
                      <td>
                        <select
                          className="form-control"
                          value={a.status}
                          onChange={(e) =>
                            handleAlertStatus(a.id, e.target.value as SocAlertStatus)
                          }
                        >
                          <option value="open">open</option>
                          <option value="investigating">investigating</option>
                          <option value="closed">closed</option>
                        </select>
                      </td>
                      <td style={{ fontSize: "0.85rem" }}>{a.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="card">
            <h2>Recent Ingested Events ({events.length})</h2>
            {events.length === 0 ? (
              <p style={{ color: "var(--muted)" }}>No events ingested yet.</p>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Type</th>
                    <th>Source IP</th>
                    <th>IOC Matches</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr key={ev.id}>
                      <td>{ev.source}</td>
                      <td className="mono">{ev.event_type}</td>
                      <td className="mono">{ev.src_ip || "—"}</td>
                      <td className="mono">{ev.ioc_matches.join(", ") || "—"}</td>
                      <td>{new Date(ev.timestamp).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </div>
  );
}
