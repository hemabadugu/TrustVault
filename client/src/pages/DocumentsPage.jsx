import { useCallback, useEffect, useState } from "react";
import {
  Check,
  Copy,
  Download,
  Eye,
  FileText,
  Loader2,
  RefreshCw,
  Share2,
} from "lucide-react";
import AlertBanner from "../components/AlertBanner";
import Layout from "../components/Layout";
import PreviewModal from "../components/PreviewModal";
import ShareModal from "../components/ShareModal";
import UploadCard from "../components/UploadCard";
import { useAuth } from "../context/AuthContext";
import { documentsApi, triggerBlobDownload } from "../services/api";
import { formatBytes, formatDateTime, getMimeLabel } from "../utils/formatters";

export default function DocumentsPage() {
  const { user } = useAuth();
  const [documents, setDocuments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");
  const [busyDocId, setBusyDocId] = useState(null);
  const [copiedId, setCopiedId] = useState(null);
  const [shareDoc, setShareDoc] = useState(null);
  const [previewState, setPreviewState] = useState(null);

  const loadDocuments = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await documentsApi.listOwned();
      setDocuments(res?.data?.documents || []);
    } catch (err) {
      setError(err.message || "Failed to load documents.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDocuments();
  }, [loadDocuments]);

  const handleCopyId = async (docId) => {
    try {
      await navigator.clipboard.writeText(docId);
      setCopiedId(docId);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Clipboard API unavailable in non-secure context; ignore gracefully
    }
  };

  const handleView = async (doc) => {
    setError("");
    setInfo("");
    setBusyDocId(doc.id);
    try {
      const result = await documentsApi.viewFile(doc.id, doc.originalFilename);
      if (result.isAttachment || result.contentType === "application/pdf") {
        triggerBlobDownload(result.blob, result.filename);
        setInfo(
          `"${result.filename}" was downloaded safely (PDF inline viewing is disabled by backend security policy).`
        );
      } else {
        setPreviewState({
          filename: result.filename,
          contentType: result.contentType,
          blob: result.blob,
        });
      }
    } catch (err) {
      setError(err.message || "Failed to view document.");
    } finally {
      setBusyDocId(null);
    }
  };

  const handleDownload = async (doc) => {
    setError("");
    setInfo("");
    setBusyDocId(doc.id);
    try {
      const result = await documentsApi.downloadFile(
        doc.id,
        doc.originalFilename
      );
      triggerBlobDownload(result.blob, result.filename);
    } catch (err) {
      setError(err.message || "Failed to download document.");
    } finally {
      setBusyDocId(null);
    }
  };

  return (
    <Layout
      title="My Documents"
      subtitle="All private files owned by your account"
    >
      <div className="space-y-6">
        <UploadCard
          onUploadSuccess={(newDoc) =>
            setDocuments((prev) => [newDoc, ...prev])
          }
        />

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
              <FileText className="h-4 w-4 text-blue-600" />
              <h2 className="text-base font-semibold text-slate-900">
                Owned Documents ({documents.length})
              </h2>
            </div>
            <button
              type="button"
              onClick={loadDocuments}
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
              <span>Loading documents...</span>
            </div>
          ) : documents.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <p className="text-sm font-medium text-slate-700">
                Your vault is empty
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Upload a PDF, PNG, JPEG, TXT, MP4, or WebM file above to get started.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-5 py-3">Filename</th>
                    <th className="px-5 py-3">Owner</th>
                    <th className="px-5 py-3">Date</th>
                    <th className="px-5 py-3">Permission</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {documents.map((doc) => {
                    const busy = busyDocId === doc.id;
                    return (
                      <tr key={doc.id} className="hover:bg-slate-50/80">
                        <td className="px-5 py-3.5">
                          <p className="font-medium text-slate-900">
                            {doc.originalFilename}
                          </p>
                          <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                            <span>
                              {getMimeLabel(doc.mimeType)} &middot;{" "}
                              {formatBytes(doc.size)}
                            </span>
                            <button
                              type="button"
                              onClick={() => handleCopyId(doc.id)}
                              title="Copy Document ID"
                              className="inline-flex items-center gap-1 rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600 hover:bg-slate-200"
                            >
                              <span>ID: {doc.id.slice(0, 8)}...</span>
                              {copiedId === doc.id ? (
                                <Check className="h-3 w-3 text-emerald-600" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                          </div>
                        </td>
                        <td className="px-5 py-3.5 text-xs text-slate-600">
                          <p className="font-medium text-slate-800">
                            {user?.name}
                          </p>
                          <p className="text-slate-500">{user?.email}</p>
                        </td>
                        <td className="px-5 py-3.5 text-xs text-slate-600">
                          {formatDateTime(doc.createdAt)}
                        </td>
                        <td className="px-5 py-3.5">
                          <span className="inline-flex rounded-full bg-blue-50 px-2.5 py-0.5 text-xs font-semibold text-blue-700">
                            Owner
                          </span>
                        </td>
                        <td className="px-5 py-3.5">
                          <div className="flex items-center justify-end gap-2">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleView(doc)}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                            >
                              <Eye className="h-3.5 w-3.5" />
                              <span>View</span>
                            </button>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleDownload(doc)}
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                            >
                              <Download className="h-3.5 w-3.5" />
                              <span>Download</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => setShareDoc(doc)}
                              className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
                            >
                              <Share2 className="h-3.5 w-3.5" />
                              <span>Share</span>
                            </button>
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

      {shareDoc && (
        <ShareModal
          documentItem={shareDoc}
          onClose={() => setShareDoc(null)}
        />
      )}

      {previewState && (
        <PreviewModal
          filename={previewState.filename}
          contentType={previewState.contentType}
          blob={previewState.blob}
          onDownload={() =>
            triggerBlobDownload(previewState.blob, previewState.filename)
          }
          onClose={() => setPreviewState(null)}
        />
      )}
    </Layout>
  );
}
