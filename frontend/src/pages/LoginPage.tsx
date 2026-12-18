import { useState, type FormEvent } from "react";
import { Shield } from "lucide-react";
import { loginUser, registerUser } from "../services/authService";
import type { User } from "../types/auth";

interface LoginPageProps {
  onAuthenticated: (user: User) => void;
}

export function LoginPage({ onAuthenticated }: LoginPageProps) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const resp =
        mode === "login"
          ? await loginUser(email.trim(), password)
          : await registerUser(email.trim(), fullName.trim(), password);
      onAuthenticated(resp.user);
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: unknown } } })?.response?.data
          ?.detail;
      setError(
        typeof detail === "string" ? detail : "Authentication failed. Check your credentials."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div style={{ maxWidth: 420, margin: "40px auto" }}>
      <div className="card">
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 14 }}>
          <Shield size={22} color="#38bdf8" />
          <h2 style={{ margin: 0 }}>
            {mode === "login" ? "Sign in to CyberSentinel" : "Create Account"}
          </h2>
        </div>

        {error && <div className="alert alert-danger">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="auth-email">Email</label>
            <input
              id="auth-email"
              type="email"
              className="form-control"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </div>

          {mode === "register" && (
            <div className="form-group">
              <label htmlFor="auth-name">Full Name</label>
              <input
                id="auth-name"
                className="form-control"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                required
                minLength={2}
              />
            </div>
          )}

          <div className="form-group">
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              type="password"
              className="form-control"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              minLength={mode === "register" ? 8 : 1}
            />
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            style={{ width: "100%", justifyContent: "center" }}
            disabled={loading}
          >
            {loading
              ? "Submitting..."
              : mode === "login"
              ? "Sign In"
              : "Create Account"}
          </button>
        </form>

        <div style={{ marginTop: 14, fontSize: "0.88rem", textAlign: "center" }}>
          {mode === "login" ? (
            <>
              Need an account?{" "}
              <button
                type="button"
                className="btn"
                style={{ padding: "3px 8px", fontSize: "0.82rem" }}
                onClick={() => setMode("register")}
              >
                Register
              </button>
            </>
          ) : (
            <>
              Already registered?{" "}
              <button
                type="button"
                className="btn"
                style={{ padding: "3px 8px", fontSize: "0.82rem" }}
                onClick={() => setMode("login")}
              >
                Sign In
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
