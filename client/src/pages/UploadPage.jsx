import { useState } from "react";
import { ArrowRight, CheckCircle2, FileText } from "lucide-react";
import { Link } from "react-router-dom";
import Layout from "../components/Layout";
import UploadCard from "../components/UploadCard";
import { formatBytes, formatDateTime, getMimeLabel } from "../utils/formatters";

export default function UploadPage() {
  const [recentUploads, setRecentUploads] = useState([]);

  return (
    <Layout
      title="Upload Document"
      subtitle="Encrypt and store private files inside your owner-controlled vault"
    >
      <div className="space-y-6">
        <UploadCard
          onUploadSuccess={(newDoc) =>
            setRecentUploads((prev) => [newDoc, ...prev])
          }
        />

        {recentUploads.length > 0 && (
          <section className="space-y-3">
            <div className="flex items-center justify-between border-b border-white/10 pb-3">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                <h2 className="text-base font-semibold text-white">
                  Uploaded in This Session ({recentUploads.length})
                </h2>
              </div>
              <Link
                to="/documents"
                className="inline-flex items-center gap-1 text-xs font-semibold text-blue-600 hover:text-blue-700"
              >
                <span>Manage in My Documents</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>

            <div className="divide-y divide-white/10">
              {recentUploads.map((doc) => (
                <div
                  key={doc.id}
                  className="flex items-center justify-between gap-4 py-3 text-sm transition hover:bg-white/[0.04]"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <FileText className="h-4 w-4 shrink-0 text-blue-600" />
                    <div className="min-w-0">
                      <p className="truncate font-medium text-slate-900">
                        {doc.originalFilename}
                      </p>
                      <p className="text-xs text-slate-500">
                        {getMimeLabel(doc.mimeType)} &middot;{" "}
                        {formatBytes(doc.size)} &middot;{" "}
                        {formatDateTime(doc.createdAt)}
                      </p>
                    </div>
                  </div>
                  <span className="inline-flex shrink-0 rounded-full bg-blue-50 px-2.5 py-0.5 text-xs font-semibold text-blue-700">
                    Owner
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </Layout>
  );
}
