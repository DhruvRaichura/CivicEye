import { useEffect, useState } from "react";
import {
  BrowserRouter,
  Link,
  Navigate,
  Route,
  Routes,
} from "react-router-dom";
import { LogOut, Shield } from "lucide-react";
import api, { TOKEN_STORAGE_KEY } from "./services/api";
import { fetchCurrentUser, logoutUser } from "./services/authService";
import type { User } from "./types/auth";
import { LoginPage } from "./pages/LoginPage";
import { TargetsPage } from "./pages/TargetsPage";
import { TargetDetailPage } from "./pages/TargetDetailPage";
import { AuthorizationPage } from "./pages/AuthorizationPage";
import { ScanCreate } from "./features/scans/ScanCreate";
import { ScanJobs } from "./features/scans/ScanJobs";
import { ScanDetails } from "./features/scans/ScanDetails";
import { SocDashboardPage } from "./pages/SocDashboardPage";

function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [apiHealth, setApiHealth] = useState("checking...");

  useEffect(() => {
    api
      .get("/health")
      .then((res) => setApiHealth(`${res.data.api} / db: ${res.data.database}`))
      .catch(() => setApiHealth("unavailable"));

    const token = localStorage.getItem(TOKEN_STORAGE_KEY);
    if (!token) {
      setAuthChecked(true);
      return;
    }
    fetchCurrentUser()
      .then((u) => setUser(u))
      .catch(() => logoutUser())
      .finally(() => setAuthChecked(true));
  }, []);

  function handleLogout() {
    logoutUser();
    setUser(null);
  }

  return (
    <BrowserRouter>
      <div className="app-shell">
        <header className="topbar">
          <Link to="/targets" className="topbar-brand" style={{ textDecoration: "none" }}>
            <Shield size={20} color="#38bdf8" />
            <span>CyberSentinel</span>
          </Link>
          <div className="topbar-nav">
            <span style={{ color: "var(--muted)", fontSize: "0.82rem" }}>
              API: {apiHealth}
            </span>
            {user && (
              <>
                <Link to="/targets">Targets</Link>
                <Link to="/scans">Scans</Link>
                <Link to="/soc">SOC</Link>
                <span style={{ color: "var(--muted)" }}>
                  {user.email} ({user.role})
                </span>
                <button className="btn" onClick={handleLogout}>
                  <LogOut size={14} /> Sign Out
                </button>
              </>
            )}
          </div>
        </header>

        <main className="main-content">
          {!authChecked ? (
            <p>Loading session...</p>
          ) : !user ? (
            <LoginPage onAuthenticated={setUser} />
          ) : (
            <Routes>
              <Route path="/targets" element={<TargetsPage />} />
              <Route path="/targets/:targetId" element={<TargetDetailPage />} />
              <Route
                path="/targets/:targetId/authorizations/new"
                element={<AuthorizationPage currentUser={user} />}
              />
              <Route
                path="/authorizations/:authorizationId"
                element={<AuthorizationPage currentUser={user} />}
              />
              <Route path="/scans" element={<ScanJobs />} />
              <Route path="/scans/new" element={<ScanCreate />} />
              <Route path="/scans/:scanId" element={<ScanDetails />} />
              <Route path="/soc" element={<SocDashboardPage />} />
              <Route path="*" element={<Navigate to="/targets" replace />} />
            </Routes>
          )}
        </main>
      </div>
    </BrowserRouter>
  );
}

export default App;
