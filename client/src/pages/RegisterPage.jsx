import { useState } from "react";
import { Loader2, Lock, Mail, ShieldCheck, User, UserPlus } from "lucide-react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import AlertBanner from "../components/AlertBanner";
import { useAuth } from "../context/AuthContext";
import { validateRegistrationPassword } from "../utils/formatters";

const STRENGTH_LEVELS = [
  { label: "Weak", color: "bg-rose-500", textColor: "text-rose-400" },
  { label: "Fair", color: "bg-amber-400", textColor: "text-amber-300" },
  { label: "Good", color: "bg-sky-400", textColor: "text-sky-300" },
  { label: "Strong", color: "bg-emerald-400", textColor: "text-emerald-300" },
];

function getPasswordStrength(password) {
  if (!password) {
    return { score: 0, label: "", color: "", textColor: "" };
  }

  if (password.trim().length === 0 || password.length < 8) {
    return { score: 1, ...STRENGTH_LEVELS[0] };
  }

  let variety = 0;
  if (/[a-z]/.test(password)) variety += 1;
  if (/[A-Z]/.test(password)) variety += 1;
  if (/\d/.test(password)) variety += 1;
  if (/[^a-zA-Z0-9\s]/.test(password)) variety += 1;

  let score = 2;
  if (password.length >= 12) {
    score = variety >= 3 || (password.length >= 16 && variety >= 2) ? 4 : 3;
  }

  return { score, ...STRENGTH_LEVELS[score - 1] };
}

export default function RegisterPage() {
  const { isAuthenticated, loading, register } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  if (!loading && isAuthenticated) {
    return <Navigate to="/dashboard" replace />;
  }

  const strength = getPasswordStrength(password);

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError("");

    const trimmedName = name.trim();
    if (trimmedName.length < 2 || trimmedName.length > 100) {
      setError("Name must be between 2 and 100 characters.");
      return;
    }

    const pwError = validateRegistrationPassword(password);
    if (pwError) {
      setError(pwError);
      return;
    }

    setSubmitting(true);
    try {
      await register({
        name: trimmedName,
        email: email.trim().toLowerCase(),
        password,
      });
      navigate("/login", {
        replace: true,
        state: {
          registeredMessage:
            "Account created successfully. Please sign in to continue.",
        },
      });
    } catch (err) {
      setError(err.message || "Registration failed.");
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
          Create your TrustVault account
        </h1>
        <p className="mt-1 text-sm text-slate-300">
          Zero-trust private document sharing and verifiable audit trails
        </p>
      </div>

      <div className="auth-glass-card rounded-2xl p-6 sm:p-8">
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
                htmlFor="register-name"
                className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-700"
              >
                Full Name
              </label>
              <div className="flex items-center gap-2.5 bg-transparent">
                <User
                  aria-hidden="true"
                  className="h-4 w-4 shrink-0 text-slate-300"
                />
                <input
                  id="register-name"
                  type="text"
                  required
                  minLength={2}
                  maxLength={100}
                  autoComplete="name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alice Example"
                  className="w-full border-0 bg-transparent px-0 py-2.5 text-sm text-white placeholder:text-slate-300/75 focus:outline-none focus:ring-0"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="register-email"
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
                  id="register-email"
                  type="email"
                  required
                  maxLength={254}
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
                htmlFor="register-password"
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
                  id="register-password"
                  type="password"
                  required
                  minLength={12}
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="At least 12 characters"
                  className="w-full border-0 bg-transparent px-0 py-2.5 text-sm text-white placeholder:text-slate-300/75 focus:outline-none focus:ring-0"
                />
              </div>
              <div className="mt-2 space-y-1.5">
                <div
                  className="grid grid-cols-4 gap-1.5"
                  role="progressbar"
                  aria-label="Password strength"
                  aria-valuemin={0}
                  aria-valuemax={4}
                  aria-valuenow={strength.score}
                >
                  {[1, 2, 3, 4].map((segment) => (
                    <span
                      key={segment}
                      className={`h-1.5 rounded-full transition-colors duration-200 ${
                        strength.score >= segment
                          ? strength.color
                          : "bg-white/15"
                      }`}
                    />
                  ))}
                </div>
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-400">Password strength</span>
                  {strength.label && (
                    <span className={`font-semibold ${strength.textColor}`}>
                      {strength.label}
                    </span>
                  )}
                </div>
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
                  <span>Creating account...</span>
                </>
              ) : (
                <>
                  <UserPlus className="h-4 w-4" />
                  <span>Create Account</span>
                </>
              )}
            </button>
          </form>

          <p className="mt-6 text-center text-xs text-slate-600">
            Already have an account?{" "}
            <Link
              to="/login"
              className="font-semibold text-blue-600 hover:text-blue-700"
            >
              Sign in
            </Link>
          </p>
        </div>
    </div>
  );
}
