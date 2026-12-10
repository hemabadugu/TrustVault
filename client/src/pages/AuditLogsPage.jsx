import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Filter,
  Loader2,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import AlertBanner from "../components/AlertBanner";
import Layout from "../components/Layout";
import { auditApi } from "../services/api";
import { AUDIT_ACTION_LABELS, formatDateTime } from "../utils/formatters";

const ACTION_BADGE_COLORS = {
  ACCESS_DENIED: "bg-red-50 text-red-700 ring-1 ring-red-200",
  SHARE_REVOKE: "bg-amber-50 text-amber-800 ring-1 ring-amber-200",
  GENESIS: "bg-slate-900 text-white",
  DOCUMENT_UPLOAD: "bg-blue-50 text-blue-700 ring-1 ring-blue-200",
  SHARE_CREATE: "bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200",
  SHARE_UPDATE: "bg-sky-50 text-sky-700 ring-1 ring-sky-200",
};

export default function AuditLogsPage() {
  const [records, setRecords] = useState([]);
  const [pagination, setPagination] = useState({
    page: 1,
    limit: 20,
    total: 0,
    totalPages: 1,
  });

  const [actionFilter, setActionFilter] = useState("");
  const [documentIdFilter, setDocumentIdFilter] = useState("");
  const [appliedFilters, setAppliedFilters] = useState({
    action: "",
    documentId: "",
  });

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifyError, setVerifyError] = useState("");

  const loadLogs = useCallback(
    async (page, limit, filters) => {
      setLoading(true);
      setError("");
      try {
        const res = await auditApi.list({
          page,
          limit,
          action: filters.action,
          documentId: filters.documentId,
        });
        setRecords(res?.data?.records || []);
        setPagination(
          res?.data?.pagination || { page, limit, total: 0, totalPages: 1 }
        );
      } catch (err) {
        setError(err.message || "Failed to load audit logs.");
      } finally {
        setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    loadLogs(pagination.page, pagination.limit, appliedFilters);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [appliedFilters, loadLogs]);

  const handleApplyFilters = (event) => {
    event.preventDefault();
    setAppliedFilters({
      action: actionFilter,
      documentId: documentIdFilter.trim(),
    });
    setPagination((prev) => ({ ...prev, page: 1 }));
    loadLogs(1, pagination.limit, {
      action: actionFilter,
      documentId: documentIdFilter.trim(),
    });
  };

  const handleResetFilters = () => {
    setActionFilter("");
    setDocumentIdFilter("");
    const empty = { action: "", documentId: "" };
    setAppliedFilters(empty);
    loadLogs(1, pagination.limit, empty);
  };

  const handlePageChange = (nextPage) => {
    if (nextPage < 1 || nextPage > pagination.totalPages) return;
    loadLogs(nextPage, pagination.limit, appliedFilters);
  };

  const handleLimitChange = (newLimit) => {
    loadLogs(1, newLimit, appliedFilters);
  };

  const handleVerifyChain = async () => {
    setVerifying(true);
    setVerifyError("");
    setVerifyResult(null);
    try {
      const res = await auditApi.verifyChain();
      setVerifyResult(res?.data || null);
    } catch (err) {
      setVerifyError(err.message || "Failed to verify audit hash chain.");
    } finally {
      setVerifying(false);
    }
  };

  return (
    <Layout
      title="Audit Logs"
      subtitle="Events for documents you own and your own account activity"
    >
      <div className="space-y-6">
        {/* Authenticated Vault Chain Verification */}
        <section className="rounded-xl border border-slate-800 bg-slate-950 p-5 text-white shadow-sm">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-blue-600/20 text-blue-300 ring-1 ring-blue-500/40">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-base font-semibold">
                  Vault Audit Integrity Verification
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Verifies tamper-evident SHA-256 HMAC signatures and checks
                  your owned document and account audit history via{" "}
                  <code className="text-blue-300">GET /api/audit/verify</code>.
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={handleVerifyChain}
              disabled={verifying}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-blue-700 disabled:opacity-50"
            >
              {verifying ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Verifying...</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="h-4 w-4" />
                  <span>Verify Audit Chain</span>
                </>
              )}
            </button>
          </div>

          {verifyError && (
            <AlertBanner
              variant="error"
              message={verifyError}
              onDismiss={() => setVerifyError("")}
              className="mt-4"
            />
          )}

          {verifyResult && (
            <div
              className={`mt-4 rounded-lg border p-4 text-sm ${
                verifyResult.valid
                  ? "border-emerald-500/40 bg-emerald-950/50 text-emerald-100"
                  : "border-red-500/40 bg-red-950/50 text-red-100"
              }`}
            >
              <div className="flex items-center gap-2 font-semibold">
                {verifyResult.valid ? (
                  <>
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    <span>Audit Chain Verified — No Tampering Detected</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="h-4 w-4 text-red-400" />
                    <span>Chain Integrity Violation Detected</span>
                  </>
                )}
              </div>
              <p className="mt-1 text-xs opacity-90">
                Verified {verifyResult.checkedCount} vault record(s)
                {verifyResult.verifiedAt
                  ? ` · ${formatDateTime(verifyResult.verifiedAt)}`
                  : ""}
              </p>

              {Array.isArray(verifyResult.issues) &&
                verifyResult.issues.length > 0 && (
                  <ul className="mt-3 space-y-1 font-mono text-xs">
                    {verifyResult.issues.map((issue, idx) => (
                      <li key={idx}>
                        {issue.sequence !== null && issue.sequence !== undefined
                          ? `Seq #${issue.sequence}`
                          : "Chain"}
                        : {issue.reason}
                      </li>
                    ))}
                  </ul>
                )}
            </div>
          )}
        </section>

        {/* Filters */}
        <form
          onSubmit={handleApplyFilters}
          className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs"
        >
          <div className="grid gap-3 sm:grid-cols-[200px_1fr_auto_auto]">
            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              aria-label="Filter by action"
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-800 focus:border-blue-600 focus:outline-none"
            >
              <option value="">All Actions</option>
              {AUDIT_ACTION_LABELS.map((action) => (
                <option key={action} value={action}>
                  {action}
                </option>
              ))}
            </select>

            <input
              type="text"
              value={documentIdFilter}
              onChange={(e) => setDocumentIdFilter(e.target.value)}
              placeholder="Filter by Document ID (optional)"
              className="rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
            />

            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-700"
            >
              <Filter className="h-3.5 w-3.5" />
              <span>Filter</span>
            </button>

            <button
              type="button"
              onClick={handleResetFilters}
              className="rounded-lg border border-slate-200 px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100"
            >
              Reset
            </button>
          </div>
        </form>

        {error && (
          <AlertBanner
            variant="error"
            message={error}
            onDismiss={() => setError("")}
          />
        )}

        {/* Audit Table */}
        <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-4">
            <div className="flex items-center gap-2">
              <ScrollText className="h-4 w-4 text-blue-600" />
              <h2 className="text-base font-semibold text-slate-900">
                Audit Trail ({pagination.total})
              </h2>
            </div>

            <div className="flex items-center gap-2 text-xs text-slate-600">
              <span>Per page:</span>
              <select
                value={pagination.limit}
                onChange={(e) => handleLimitChange(Number(e.target.value))}
                aria-label="Records per page"
                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs"
              >
                <option value={10}>10</option>
                <option value={20}>20</option>
                <option value={50}>50</option>
              </select>
            </div>
          </div>

          {loading ? (
            <div className="flex items-center justify-center gap-2 py-12 text-sm text-slate-500">
              <Loader2 className="h-4 w-4 animate-spin text-blue-600" />
              <span>Loading audit events...</span>
            </div>
          ) : records.length === 0 ? (
            <div className="px-6 py-12 text-center text-sm text-slate-500">
              No matching audit records found.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-4 py-3">Seq</th>
                    <th className="px-4 py-3">Timestamp</th>
                    <th className="px-4 py-3">Action</th>
                    <th className="px-4 py-3">Actor</th>
                    <th className="px-4 py-3">Document</th>
                    <th className="px-4 py-3">Metadata</th>
                    <th className="px-4 py-3">HMAC Hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {records.map((rec) => {
                    const badgeClass =
                      ACTION_BADGE_COLORS[rec.action] ||
                      "bg-slate-100 text-slate-700 ring-1 ring-slate-200";
                    return (
                      <tr key={rec.id || rec.sequence} className="hover:bg-slate-50">
                        <td className="px-4 py-3 font-mono font-semibold text-slate-900">
                          #{rec.sequence}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                          {formatDateTime(rec.timestamp)}
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${badgeClass}`}
                          >
                            {rec.action}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-slate-600">
                          {rec.actor ? (
                            <div>
                              <p className="font-medium text-slate-800">
                                {rec.actor.name}
                              </p>
                              <p className="text-[11px] text-slate-500">
                                {rec.actor.email}
                              </p>
                            </div>
                          ) : rec.actorUserId ? (
                            <span className="font-mono">
                              {rec.actorUserId.slice(0, 8)}…
                            </span>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="px-4 py-3 text-slate-600">
                          {rec.document?.originalFilename ? (
                            <span className="font-medium text-slate-800">
                              {rec.document.originalFilename}
                            </span>
                          ) : rec.documentId ? (
                            <span className="font-mono">
                              {rec.documentId.slice(0, 8)}…
                            </span>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="max-w-xs truncate px-4 py-3 font-mono text-[11px] text-slate-600">
                          {rec.metadata && Object.keys(rec.metadata).length > 0
                            ? JSON.stringify(rec.metadata)
                            : "{}"}
                        </td>
                        <td
                          className="px-4 py-3 font-mono text-[11px] text-slate-500"
                          title={rec.hash}
                        >
                          {rec.hash ? `${rec.hash.slice(0, 14)}…` : "—"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Pagination Footer */}
          <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-5 py-3 text-xs text-slate-600">
            <span>
              Page <strong>{pagination.page}</strong> of{" "}
              <strong>{pagination.totalPages}</strong>
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={loading || pagination.page <= 1}
                onClick={() => handlePageChange(pagination.page - 1)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                <span>Previous</span>
              </button>
              <button
                type="button"
                disabled={
                  loading || pagination.page >= pagination.totalPages
                }
                onClick={() => handlePageChange(pagination.page + 1)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-40"
              >
                <span>Next</span>
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </section>
      </div>
    </Layout>
  );
}
