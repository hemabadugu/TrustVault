import { useState } from "react";
import { Loader2, Lock, LogIn, Mail, ShieldCheck } from "lucide-react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import AlertBanner from "../components/AlertBanner";
import { useAuth } from "../context/AuthContext";

export default function LoginPage() {
  const { isAuthenticated, loading, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [infoMessage, setInfoMessage] = useState(
    location.state?.registeredMessage || ""
  );

  if (!loading && isAuthenticated) {
    return <Navigate to="/dashboard" replace />;
  }

  const fromPath = location.state?.from?.pathname || "/dashboard";

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError("");
    setInfoMessage("");

    const trimmedEmail = email.trim().toLowerCase();
    if (!trimmedEmail || !password) {
      setError("Email and password are required.");
      return;
    }

    setSubmitting(true);
    try {
      await login({ email: trimmedEmail, password });
      navigate(fromPath, { replace: true });
    } catch (err) {
      setError(err.message || "Unable to sign in.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-md">
      <div className="mb-6 flex flex-col items-center text-center">
        <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-blue-600 text-white shadow-lg shadow-blue-600/30">
          <ShieldCheck className="h-6 w-6" />
        </div>
        <h1 className="mt-4 text-2xl font-bold tracking-tight text-white">
          Sign in to TrustVault
        </h1>
      </div>

      <div className="auth-glass-card login-glass-card rounded-2xl p-6 sm:p-8">
          {infoMessage && (
            <AlertBanner
              variant="success"
              message={infoMessage}
              onDismiss={() => setInfoMessage("")}
              className="mb-5"
            />
          )}
          {error && (
            <AlertBanner
              variant="error"
              message={error}
              onDismiss={() => setError("")}
              className="mb-5"
            />
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label
                htmlFor="login-email"
                className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-700"
              >
                Email Address
              </label>
              <div className="flex items-center gap-2.5 bg-transparent">
                <Mail
                  aria-hidden="true"
                  className="h-4 w-4 shrink-0 text-slate-300"
                />
                <input
                  id="login-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="alice@example.com"
                  className="w-full border-0 bg-transparent px-0 py-2.5 text-sm text-white placeholder:text-slate-300/75 focus:outline-none focus:ring-0"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-700"
              >
                Password
              </label>
              <div className="flex items-center gap-2.5 bg-transparent">
                <Lock
                  aria-hidden="true"
                  className="h-4 w-4 shrink-0 text-slate-300"
                />
                <input
                  id="login-password"
                  type="password"
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full border-0 bg-transparent px-0 py-2.5 text-sm text-white placeholder:text-slate-300/75 focus:outline-none focus:ring-0"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-700 disabled:opacity-50"
            >
              {submitting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Signing in...</span>
                </>
              ) : (
                <>
                  <LogIn className="h-4 w-4" />
                  <span>Sign In</span>
                </>
              )}
            </button>
          </form>

          <p className="mt-6 text-center text-xs text-slate-600">
            New to TrustVault?{" "}
            <Link
              to="/register"
              className="font-semibold text-blue-600 hover:text-blue-700"
            >
              Create an account
            </Link>
          </p>
        </div>
    </div>
  );
}
