import { useCallback, useEffect, useState } from "react";
import {
  Download,
  Eye,
  Loader2,
  RefreshCw,
  Share2,
} from "lucide-react";
import AlertBanner from "../components/AlertBanner";
import Layout from "../components/Layout";
import PreviewModal from "../components/PreviewModal";
import { documentsApi, triggerBlobDownload } from "../services/api";
import { formatBytes, formatDateTime, getMimeLabel } from "../utils/formatters";

export default function SharedWithMePage() {
  const [sharedItems, setSharedItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");
  const [busyDocId, setBusyDocId] = useState(null);
  const [previewState, setPreviewState] = useState(null);

  const loadSharedDocuments = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await documentsApi.listShared();
      setSharedItems(res?.data?.documents || []);
    } catch (err) {
      setError(err.message || "Failed to load shared documents.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSharedDocuments();
  }, [loadSharedDocuments]);

  const handleView = async (item) => {
    const { document: doc, permission } = item;
    setError("");
    setInfo("");
    setBusyDocId(doc.id);

    try {
      const result = await documentsApi.viewFile(doc.id, doc.originalFilename);
      if (result.isAttachment || result.contentType === "application/pdf") {
        if (permission !== "download") {
          setError(
            "PDF preview requires download permission. Ask the document owner to grant download access."
          );
          return;
        }
        triggerBlobDownload(result.blob, result.filename);
        setInfo(
          `"${result.filename}" was delivered safely as a file download (PDF inline viewing is disabled by backend security policy).`
        );
      } else {
        setPreviewState({
          filename: result.filename,
          contentType: result.contentType,
          blob: result.blob,
          allowDownload: permission === "download",
        });
      }
    } catch (err) {
      setError(err.message || "Unable to view this shared document.");
    } finally {
      setBusyDocId(null);
    }
  };

  const handleDownload = async (item) => {
    const { document: doc, permission } = item;
    if (permission !== "download") {
      return;
    }

    setError("");
    setInfo("");
    setBusyDocId(doc.id);

    try {
      const result = await documentsApi.downloadFile(
        doc.id,
        doc.originalFilename
      );
      triggerBlobDownload(result.blob, result.filename);
      setInfo(`Downloaded "${result.filename}".`);
    } catch (err) {
      setError(err.message || "Unable to download this shared document.");
    } finally {
      setBusyDocId(null);
    }
  };

  return (
    <Layout
      title="Shared with Me"
      subtitle="Active documents shared with your account"
    >
      <div className="space-y-6">
        {error && (
          <AlertBanner
            variant="error"
            message={error}
            onDismiss={() => setError("")}
          />
        )}
        {info && (
          <AlertBanner
            variant="info"
            message={info}
            onDismiss={() => setInfo("")}
          />
        )}

        <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs">
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
            <div className="flex items-center gap-2">
              <Share2 className="h-4 w-4 text-blue-600" />
              <h2 className="text-base font-semibold text-slate-900">
                Shared Documents ({sharedItems.length})
              </h2>
            </div>
            <button
              type="button"
              onClick={loadSharedDocuments}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
              />
              <span>Refresh</span>
            </button>
          </div>

          {loading ? (
            <div className="flex items-center justify-center gap-2 py-12 text-sm text-slate-500">
              <Loader2 className="h-4 w-4 animate-spin text-blue-600" />
              <span>Loading shared documents...</span>
            </div>
          ) : sharedItems.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <p className="text-sm font-medium text-slate-700">
                No documents shared with you yet
              </p>
              <p className="mt-1 text-xs text-slate-500">
                When another user shares a document with your email, it will
                appear here with the assigned view or download permission.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-5 py-3">Filename</th>
                    <th className="px-5 py-3">Owner</th>
                    <th className="px-5 py-3">Shared Date</th>
                    <th className="px-5 py-3">Permission</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {sharedItems.map((item) => {
                    const doc = item.document;
                    const busy = busyDocId === doc.id;
                    const canDownload = item.permission === "download";

                    return (
                      <tr key={item.shareId} className="hover:bg-slate-50/80">
                        <td className="px-5 py-3.5">
                          <p className="font-medium text-slate-900">
                            {doc.originalFilename}
                          </p>
                          <p className="mt-0.5 text-xs text-slate-500">
                            {getMimeLabel(doc.mimeType)} &middot;{" "}
                            {formatBytes(doc.size)}
                          </p>
                          {doc.mimeType === "application/pdf" &&
                            !canDownload && (
                              <p className="mt-1 text-[11px] font-medium text-amber-600">
                                PDF preview requires download permission
                              </p>
                            )}
                        </td>
                        <td className="px-5 py-3.5 text-xs text-slate-600">
                          <p className="font-medium text-slate-800">
                            {item.owner?.name}
                          </p>
                          <p className="text-slate-500">{item.owner?.email}</p>
                        </td>
                        <td className="px-5 py-3.5 text-xs text-slate-600">
                          {formatDateTime(item.createdAt)}
                        </td>
                        <td className="px-5 py-3.5">
                          <span
                            className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-semibold capitalize ${
                              canDownload
                                ? "bg-emerald-50 text-emerald-700"
                                : "bg-blue-50 text-blue-700"
                            }`}
                          >
                            {item.permission}
                          </span>
                        </td>
                        <td className="px-5 py-3.5">
                          <div className="flex items-center justify-end gap-2">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleView(item)}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                            >
                              <Eye className="h-3.5 w-3.5" />
                              <span>View</span>
                            </button>
                            {canDownload && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => handleDownload(item)}
                                className="inline-flex items-center gap-1 rounded-lg bg-blue-600 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                              >
                                <Download className="h-3.5 w-3.5" />
                                <span>Download</span>
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {previewState && (
        <PreviewModal
          filename={previewState.filename}
          contentType={previewState.contentType}
          blob={previewState.blob}
          onDownload={
            previewState.allowDownload
              ? () =>
                  triggerBlobDownload(previewState.blob, previewState.filename)
              : undefined
          }
          onClose={() => setPreviewState(null)}
        />
      )}
    </Layout>
  );
}
