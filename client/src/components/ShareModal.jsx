import { useEffect, useState } from "react";
import { Loader2, Share2, Trash2, UserPlus, X } from "lucide-react";
import { sharesApi } from "../services/api";
import { formatDateTime } from "../utils/formatters";
import AlertBanner from "./AlertBanner";

export default function ShareModal({ documentItem, onClose }) {
  const [shares, setShares] = useState([]);
  const [loading, setLoading] = useState(true);
  const [email, setEmail] = useState("");
  const [permission, setPermission] = useState("view");
  const [submitting, setSubmitting] = useState(false);
  const [busyShareId, setBusyShareId] = useState(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState(null);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    let active = true;
    const loadShares = async () => {
      setLoading(true);
      setError("");
      try {
        const res = await sharesApi.listForDocument(documentItem.id);
        if (active) {
          setShares(res?.data?.shares || []);
        }
      } catch (err) {
        if (active) {
          setError(err.message || "Failed to load active shares.");
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    loadShares();
    const activeShares = shares.filter((item) => !item.revokedAt);
  const revokedShares = shares.filter((item) => Boolean(item.revokedAt));

  return () => {
      active = false;
    };
  }, [documentItem.id]);

  const handleCreateShare = async (event) => {
    event.preventDefault();
    const trimmedEmail = email.trim().toLowerCase();
    if (!trimmedEmail) {
      setError("Recipient email is required.");
      return;
    }

    setError("");
    setSuccess("");
    setSubmitting(true);

    try {
      const res = await sharesApi.create(documentItem.id, {
        email: trimmedEmail,
        permission,
      });
      const created = res?.data?.share;
      if (created) {
        setShares((prev) => [created, ...prev]);
      }
      setEmail("");
      setPermission("view");
      setSuccess(`Shared with ${trimmedEmail} (${permission} permission).`);
    } catch (err) {
      setError(err.message || "Failed to share document.");
    } finally {
      setSubmitting(false);
    }
  };

  const handlePermissionChange = async (shareId, nextPermission) => {
    setError("");
    setSuccess("");
    setBusyShareId(shareId);

    try {
      const res = await sharesApi.updatePermission(documentItem.id, shareId, {
        permission: nextPermission,
      });
      const updated = res?.data?.share;
      setShares((prev) =>
        prev.map((item) =>
          item.id === shareId
            ? { ...item, permission: updated?.permission || nextPermission }
            : item
        )
      );
      setSuccess(`Updated permission to "${nextPermission}".`);
    } catch (err) {
      setError(err.message || "Failed to update permission.");
    } finally {
      setBusyShareId(null);
    }
  };

  const handleRevoke = async (shareId) => {
    setError("");
    setSuccess("");
    setBusyShareId(shareId);

    try {
      const res = await sharesApi.revoke(documentItem.id, shareId);
      const revokedShare = res?.data?.share;
      setShares((prev) =>
        prev.map((item) =>
          item.id === shareId
            ? {
                ...item,
                revokedAt:
                  revokedShare?.revokedAt || new Date().toISOString(),
              }
            : item
        )
      );
      setConfirmRevokeId(null);
      setSuccess("Access revoked immediately.");
    } catch (err) {
      setError(err.message || "Failed to revoke share.");
    } finally {
      setBusyShareId(null);
    }
  };

  const activeShares = shares.filter((item) => !item.revokedAt);
  const revokedShares = shares.filter((item) => Boolean(item.revokedAt));

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
    >
      <div className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-200 bg-slate-950 px-6 py-4 text-white">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-blue-600/20 text-blue-300 ring-1 ring-blue-500/40">
              <Share2 className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <h2 className="truncate text-base font-semibold">
                Manage Access — {documentItem.originalFilename}
              </h2>
              <p className="text-xs text-slate-400">
                Grant or revoke per-user permissions
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
            aria-label="Close share dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto p-6">
          {error && (
            <AlertBanner
              variant="error"
              message={error}
              onDismiss={() => setError("")}
            />
          )}
          {success && (
            <AlertBanner
              variant="success"
              message={success}
              onDismiss={() => setSuccess("")}
            />
          )}

          {/* Create Share Form */}
          <form
            onSubmit={handleCreateShare}
            className="rounded-xl border border-slate-200 bg-slate-50 p-4"
          >
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-900">
              <UserPlus className="h-4 w-4 text-blue-600" />
              <span>Share with an existing user</span>
            </h3>
            <div className="grid gap-3 sm:grid-cols-[1fr_150px_auto]">
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="recipient@example.com"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
              />
              <select
                value={permission}
                onChange={(e) => setPermission(e.target.value)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-800 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
              >
                <option value="view">View only</option>
                <option value="download">Download</option>
              </select>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-blue-700 disabled:opacity-50"
              >
                {submitting ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  "Share"
                )}
              </button>
            </div>
          </form>

          {/* Active Shares List */}
          <div>
            <h3 className="mb-3 text-sm font-semibold text-slate-900">
              Active Recipients ({activeShares.length})
            </h3>

            {loading ? (
              <div className="flex items-center justify-center gap-2 rounded-xl border border-slate-200 py-8 text-sm text-slate-500">
                <Loader2 className="h-4 w-4 animate-spin text-blue-600" />
                <span>Loading share records...</span>
              </div>
            ) : activeShares.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50/70 px-4 py-8 text-center text-sm text-slate-500">
                No active recipients for this document.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200">
                {activeShares.map((share) => {
                  const isBusy = busyShareId === share.id;
                  const recipientEmail =
                    share.recipient?.email || share.recipientId;
                  const recipientName = share.recipient?.name;

                  const activeShares = shares.filter((item) => !item.revokedAt);
  const revokedShares = shares.filter((item) => Boolean(item.revokedAt));

  return (
                    <div
                      key={share.id}
                      className="flex flex-col gap-3 bg-white px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-sm font-semibold text-slate-900">
                          {recipientName || recipientEmail}
                        </p>
                        <p className="truncate text-xs text-slate-500">
                          {recipientEmail} &middot; Shared{" "}
                          {formatDateTime(share.createdAt)}
                        </p>
                      </div>

                      <div className="flex items-center gap-2">
                        <select
                          value={share.permission}
                          disabled={isBusy}
                          onChange={(e) =>
                            handlePermissionChange(share.id, e.target.value)
                          }
                          aria-label={`Permission for ${recipientEmail}`}
                          className="rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-800 focus:border-blue-500 focus:outline-none"
                        >
                          <option value="view">view</option>
                          <option value="download">download</option>
                        </select>

                        {confirmRevokeId === share.id ? (
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleRevoke(share.id)}
                              className="rounded-lg bg-red-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-red-700 disabled:opacity-50"
                            >
                              {isBusy ? "Revoking..." : "Confirm"}
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmRevokeId(null)}
                              className="rounded-lg border border-slate-200 px-2 py-1.5 text-xs text-slate-600 hover:bg-slate-100"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => setConfirmRevokeId(share.id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-red-200 bg-red-50 px-2.5 py-1.5 text-xs font-semibold text-red-700 hover:bg-red-100 disabled:opacity-50"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            <span>Revoke</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Revoked Shares History */}
          {!loading && revokedShares.length > 0 && (
            <div>
              <h3 className="mb-3 text-sm font-semibold text-slate-900">
                Revoked Access History ({revokedShares.length})
              </h3>
              <div className="divide-y divide-slate-200 overflow-hidden rounded-xl border border-slate-200">
                {revokedShares.map((share) => {
                  const recipientEmail =
                    share.recipient?.email || share.recipientId;
                  const recipientName = share.recipient?.name;

                  return (
                    <div
                      key={share.id}
                      className="flex flex-col gap-2 bg-slate-50 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-sm font-semibold text-slate-900">
                          {recipientName || recipientEmail}
                        </p>
                        <p className="truncate text-xs text-slate-500">
                          {recipientEmail} &middot; Granted{" "}
                          <span className="font-medium">{share.permission}</span>{" "}
                          on {formatDateTime(share.createdAt)} &middot; Revoked{" "}
                          {formatDateTime(share.revokedAt)}
                        </p>
                      </div>
                      <span className="inline-flex w-fit shrink-0 rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 text-xs font-semibold text-red-700">
                        Revoked
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
