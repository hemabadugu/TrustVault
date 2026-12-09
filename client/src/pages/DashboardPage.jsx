import { useCallback, useEffect, useState } from "react";
import {
  ArrowRight,
  Download,
  Eye,
  FileText,
  HardDrive,
  Loader2,
  Share2,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";
import AlertBanner from "../components/AlertBanner";
import Layout from "../components/Layout";
import PreviewModal from "../components/PreviewModal";
import ShareModal from "../components/ShareModal";
import UploadCard from "../components/UploadCard";
import { useAuth } from "../context/AuthContext";
import { documentsApi, triggerBlobDownload } from "../services/api";
import { formatBytes, formatDateTime, getMimeLabel } from "../utils/formatters";

export default function DashboardPage() {
  const { user } = useAuth();
  const [documents, setDocuments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");
  const [busyDocId, setBusyDocId] = useState(null);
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

  const totalBytes = documents.reduce((acc, doc) => acc + (doc.size || 0), 0);
  const recentDocuments = documents.slice(0, 5);

  const handleView = async (doc) => {
    setError("");
    setInfo("");
    setBusyDocId(doc.id);
    try {
      const result = await documentsApi.viewFile(doc.id, doc.originalFilename);
      if (result.isAttachment || result.contentType === "application/pdf") {
        triggerBlobDownload(result.blob, result.filename);
        setInfo(
          `"${result.filename}" was delivered as a safe download (PDF inline rendering is disabled for security).`
        );
      } else {
        setPreviewState({
          docId: doc.id,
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
      title="Security Dashboard"
      subtitle="Upload private files, manage per-user permissions, and monitor vault activity"
    >
      <div className="space-y-6">
        {/* Metrics */}
        <div className="grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Owned Documents
              </span>
              <FileText className="h-4 w-4 text-blue-600" />
            </div>
            <p className="mt-2 text-2xl font-bold text-slate-900">
              {loading ? "—" : documents.length}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Stored in private Supabase Storage
            </p>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Vault Usage
              </span>
              <HardDrive className="h-4 w-4 text-blue-600" />
            </div>
            <p className="mt-2 text-2xl font-bold text-slate-900">
              {loading ? "—" : formatBytes(totalBytes)}
            </p>
            <p className="mt-1 text-xs text-slate-500">Max 10 MB per document</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950 p-5 text-white shadow-xs">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wide text-blue-300">
                Account &amp; Integrity
              </span>
              <ShieldCheck className="h-4 w-4 text-blue-400" />
            </div>
            <p className="mt-2 truncate text-lg font-bold">{user?.name}</p>
            <p className="mt-1 text-xs text-slate-400">
              Role: <span className="font-semibold text-white">{user?.role}</span>{" "}
              &middot; CSRF &amp; Audit Enabled
            </p>
          </div>
        </div>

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

        {/* Recent Documents */}
        <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs">
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Recent Documents
              </h2>
              <p className="text-xs text-slate-500">
                Latest files uploaded to your private vault
              </p>
            </div>
            <Link
              to="/documents"
              className="inline-flex items-center gap-1 text-xs font-semibold text-blue-600 hover:text-blue-700"
            >
              <span>View all</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {loading ? (
            <div className="flex items-center justify-center gap-2 py-10 text-sm text-slate-500">
              <Loader2 className="h-4 w-4 animate-spin text-blue-600" />
              <span>Loading your documents...</span>
            </div>
          ) : recentDocuments.length === 0 ? (
            <div className="px-5 py-10 text-center text-sm text-slate-500">
              No documents uploaded yet. Upload your first file above.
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
                  {recentDocuments.map((doc) => {
                    const busy = busyDocId === doc.id;
                    return (
                      <tr key={doc.id} className="hover:bg-slate-50/80">
                        <td className="px-5 py-3.5">
                          <p className="font-medium text-slate-900">
                            {doc.originalFilename}
                          </p>
                          <p className="text-xs text-slate-500">
                            {getMimeLabel(doc.mimeType)} &middot;{" "}
                            {formatBytes(doc.size)}
                          </p>
                        </td>
                        <td className="px-5 py-3.5 text-xs text-slate-600">
                          {user?.name}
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
