import { useEffect, useRef, useState } from "react";
import {
  FileText,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  ScrollText,
  Share2,
  ShieldCheck,
  UploadCloud,
  User,
  X,
} from "lucide-react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { useSpotlight } from "../context/SpotlightContext";

const NAV_GROUPS = [
  {
    title: "WORKSPACE",
    items: [
      { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
      { to: "/documents", label: "My Documents", icon: FileText },
      { to: "/shared", label: "Shared With Me", icon: Share2 },
      { to: "/upload", label: "Upload Document", icon: UploadCloud },
    ],
  },
  {
    title: "SECURITY CENTER",
    items: [{ to: "/audit", label: "Audit Logs", icon: ScrollText }],
  },
];

const getUserInitials = (user) => {
  const name = typeof user?.name === "string" ? user.name.trim() : "";
  if (name.length > 0) {
    const parts = name.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) {
      return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
    }
    return name.slice(0, 2).toUpperCase();
  }

  const email = typeof user?.email === "string" ? user.email.trim() : "";
  if (email.length > 0) {
    return email[0].toUpperCase();
  }

  return "";
};

export default function Layout({ title, subtitle, children }) {
  const { user, logout } = useAuth();
  const { isSupported: spotlightSupported } = useSpotlight();
  const navigate = useNavigate();
  const location = useLocation();
  const profileContainerRef = useRef(null);

  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);

  useEffect(() => {
    setProfileOpen(false);
    setSidebarOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!profileOpen) return undefined;

    const handleOutsideClick = (event) => {
      if (
        profileContainerRef.current &&
        !profileContainerRef.current.contains(event.target)
      ) {
        setProfileOpen(false);
      }
    };

    const handleEscape = (event) => {
      if (event.key === "Escape") {
        setProfileOpen(false);
      }
    };

    document.addEventListener("pointerdown", handleOutsideClick);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("pointerdown", handleOutsideClick);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [profileOpen]);

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await logout();
      setProfileOpen(false);
      navigate("/login", { replace: true });
    } finally {
      setLoggingOut(false);
    }
  };

  const initials = getUserInitials(user);
  let staggerIndex = 0;

  return (
    <div className="dashboard-shell flex min-h-screen text-slate-900">
      {/* Dedicated fixed background image & dark scrim layers */}
      <div aria-hidden="true" className="dashboard-bg-image" />
      <div aria-hidden="true" className="dashboard-bg-overlay" />

      {/* Mobile drawer backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/70 backdrop-blur-xs md:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Floating Glass Cybersecurity Sidebar:
          - Mobile (< md): slide-over floating glass drawer
          - Tablet (md): compact icon-only floating rail
          - Desktop (lg+): full floating glass navigation panel */}
      <aside
        className={`sidebar-floating-panel fixed inset-y-3 left-3 z-40 flex w-64 flex-col rounded-2xl text-slate-100 transition-transform duration-200 md:sticky md:top-4 md:my-4 md:ml-4 md:h-[calc(100vh-2rem)] md:w-[4.75rem] md:shrink-0 md:translate-x-0 lg:w-64 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-[120%]"
        }`}
      >
        {/* Top TrustVault Shield Brand */}
        <div className="flex h-16 items-center justify-between border-b border-white/10 px-4 md:justify-center md:px-2 lg:justify-between lg:px-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-[#FB7185]/35 bg-gradient-to-br from-[#C1123F] to-[#780D2D] text-white shadow-[0_0_18px_rgba(193,18,63,0.38)]">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div className="md:hidden lg:block">
              <span className="block text-sm font-bold tracking-wide text-white">
                TrustVault
              </span>
              <span className="block text-[10px] font-semibold uppercase tracking-[0.14em] text-[#FDA4AF]">
                Zero-Trust Vault
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white md:hidden"
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Grouped Navigation */}
        <nav
          aria-label="Primary"
          className="flex-1 space-y-5 overflow-y-auto px-3 py-4 md:px-2 lg:px-3"
        >
          {NAV_GROUPS.map((group, groupIdx) => (
            <div
              key={group.title}
              className={
                groupIdx > 0 ? "border-t border-white/10 pt-4" : undefined
              }
            >
              <p className="mb-2.5 px-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-[#9CA3AF] md:hidden lg:block">
                {group.title}
              </p>

              <div className="space-y-2">
                {group.items.map(({ to, label, icon: Icon }) => {
                  const delaySeconds = staggerIndex * 0.75;
                  staggerIndex += 1;

                  return (
                    <NavLink
                      key={to}
                      to={to}
                      title={label}
                      aria-label={label}
                      style={{ "--nav-delay": `${delaySeconds}s` }}
                      className={({ isActive }) =>
                        `sidebar-nav-item md:justify-center md:px-1.5 lg:justify-start lg:px-3 ${
                          isActive ? "sidebar-nav-item--active" : ""
                        }`
                      }
                      onClick={() => setSidebarOpen(false)}
                    >
                      {({ isActive }) => (
                        <>
                          {isActive && (
                            <span
                              aria-hidden="true"
                              className="absolute left-0 top-1/2 h-5 w-1 -translate-y-1/2 rounded-r-full bg-[#FDA4AF] shadow-[0_0_12px_#FB7185] md:hidden lg:block"
                            />
                          )}
                          <span className="sidebar-nav-icon-bubble">
                            <Icon className="h-4 w-4 shrink-0" />
                          </span>
                          <span className="truncate md:hidden lg:inline">
                            {label}
                          </span>
                          {isActive && (
                            <span
                              aria-hidden="true"
                              className="ml-auto h-1.5 w-1.5 shrink-0 rounded-full bg-white shadow-[0_0_10px_rgba(255,255,255,0.9)] md:hidden lg:inline-block"
                            />
                          )}
                        </>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* Bottom Circular Profile Icon & Popover */}
        <div className="flex justify-start border-t border-white/10 px-4 py-3.5 md:justify-center md:px-2 lg:justify-start lg:px-4">
          <div ref={profileContainerRef} className="relative inline-block">
            {profileOpen && (
              <div
                role="menu"
                aria-label="Account details"
                className="absolute bottom-full left-0 z-50 mb-3 w-56 rounded-xl border border-[#353535] bg-[#101010]/95 p-3.5 shadow-2xl ring-1 ring-white/10 backdrop-blur-md"
              >
                <div className="flex items-center gap-2.5 border-b border-[#252525] pb-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#C1123F]/50 bg-[#1B1216] text-xs font-semibold text-[#FDA4AF]">
                    {initials || <User className="h-4 w-4" />}
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-xs font-semibold text-[#F3F4F6]">
                      {user?.name || "Authenticated User"}
                    </p>
                    <p className="truncate text-[11px] text-[#9CA3AF]">
                      {user?.email || ""}
                    </p>
                  </div>
                </div>

                <div className="space-y-1.5 py-2.5 text-[11px] text-[#B4BAC4]">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-[#FB7185]">
                      <Lock className="h-3 w-3" />
                      <span>Session Protected</span>
                    </span>
                    <span className="rounded-full bg-[#1C1C1C] px-2 py-0.5 text-[10px] font-medium text-[#D1D5DB]">
                      Owner
                    </span>
                  </div>
                  {user?.id && (
                    <p className="truncate font-mono text-[10px] text-[#9CA3AF]">
                      ID: {user.id}
                    </p>
                  )}
                </div>

                <button
                  type="button"
                  role="menuitem"
                  onClick={handleLogout}
                  disabled={loggingOut}
                  className="flex w-full items-center justify-center gap-2 rounded-lg border border-[#353535] bg-[#161616] px-3 py-2 text-xs font-semibold text-[#F3F4F6] transition hover:border-[#C1123F]/60 hover:bg-[#1f1216] disabled:opacity-50"
                >
                  <LogOut className="h-3.5 w-3.5 text-[#FB7185]" />
                  <span>{loggingOut ? "Signing out..." : "Sign out"}</span>
                </button>
              </div>
            )}

            <button
              type="button"
              onClick={() => setProfileOpen((prev) => !prev)}
              aria-expanded={profileOpen}
              aria-haspopup="menu"
              aria-label="Account profile menu"
              title={user?.name || user?.email || "Account profile"}
              className={`relative flex h-11 w-11 items-center justify-center rounded-full border text-xs font-semibold tracking-wide transition duration-200 focus:outline-none focus:ring-2 focus:ring-[#C1123F]/40 ${
                profileOpen
                  ? "border-[#C1123F] bg-[#1b1216] text-white shadow-[0_0_18px_rgba(193,18,63,0.4)]"
                  : "border-[#353535] bg-[#141414]/85 text-[#E5E7EB] hover:scale-105 hover:border-[#C1123F]/75 hover:bg-[#1a1417] hover:text-white hover:shadow-[0_0_16px_rgba(193,18,63,0.3)]"
              }`}
            >
              {initials || <User className="h-5 w-5" />}
              <span
                aria-hidden="true"
                className="absolute right-0 bottom-0 h-2.5 w-2.5 rounded-full border-2 border-[#080808] bg-emerald-500"
              />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-slate-200 bg-white/95 px-4 backdrop-blur-xs sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="rounded-lg border border-slate-200 p-2 text-slate-600 hover:bg-slate-100 md:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="min-w-0">
              <h1 className="truncate text-lg font-semibold text-slate-900">
                {title}
              </h1>
              {subtitle && (
                <p className="hidden truncate text-xs text-slate-500 sm:block">
                  {subtitle}
                </p>
              )}
            </div>
          </div>

          <div
            className={`flex items-center gap-3 ${
              spotlightSupported ? "md:mr-44" : ""
            }`}
          >
            <span className="hidden items-center gap-1.5 rounded-full bg-slate-100 px-3 py-1 text-xs font-medium text-slate-700 sm:inline-flex">
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              {user?.email}
            </span>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 p-4 sm:p-6">
          {children}
        </main>
      </div>
    </div>
  );
}
