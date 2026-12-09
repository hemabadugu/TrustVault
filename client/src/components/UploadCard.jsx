import { useRef, useState } from "react";
import { FileUp, Loader2, UploadCloud } from "lucide-react";
import { documentsApi } from "../services/api";
import {
  ACCEPT_ATTRIBUTE,
  formatBytes,
  validateClientFile,
} from "../utils/formatters";
import AlertBanner from "./AlertBanner";

export default function UploadCard({ onUploadSuccess }) {
  const inputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const handleSelectFile = (file) => {
    setError("");
    setSuccess("");
    const validationError = validateClientFile(file);
    if (validationError) {
      setSelectedFile(null);
      setError(validationError);
      return;
    }
    setSelectedFile(file);
  };

  const handleFileInputChange = (event) => {
    const file = event.target.files?.[0];
    if (file) {
      handleSelectFile(file);
    }
  };

  const handleDrop = (event) => {
    event.preventDefault();
    event.stopPropagation();
    setDragActive(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      handleSelectFile(file);
    }
  };

  const handleUpload = async (event) => {
    event.preventDefault();
    if (!selectedFile) {
      setError("Please select a file before uploading.");
      return;
    }

    setError("");
    setSuccess("");
    setUploading(true);

    try {
      const res = await documentsApi.upload(selectedFile);
      const uploadedDoc = res?.data?.document;
      setSelectedFile(null);
      if (inputRef.current) {
        inputRef.current.value = "";
      }
      setSuccess(
        `"${uploadedDoc?.originalFilename || "Document"}" uploaded securely to private storage.`
      );
      if (onUploadSuccess && uploadedDoc) {
        onUploadSuccess(uploadedDoc);
      }
    } catch (err) {
      setError(err.message || "Failed to upload document.");
    } finally {
      setUploading(false);
    }
  };

  return (
    <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Upload Private Document
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Allowed: PDF, PNG, JPEG, TXT, MP4, WebM &middot; Maximum 10 MB
          </p>
        </div>
        <span className="rounded-md bg-blue-50 px-2.5 py-1 text-xs font-medium text-blue-700">
          Private Bucket
        </span>
      </div>

      <form onSubmit={handleUpload} className="space-y-4">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={handleDrop}
          onClick={() => inputRef.current?.click()}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-4 py-7 text-center transition ${
            dragActive
              ? "border-blue-500 bg-blue-50/70"
              : "border-slate-300 bg-slate-50/70 hover:border-blue-400 hover:bg-slate-50"
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            accept={ACCEPT_ATTRIBUTE}
            onChange={handleFileInputChange}
            className="hidden"
          />
          <div className="flex h-11 w-11 items-center justify-center rounded-full bg-slate-900 text-white">
            <UploadCloud className="h-5 w-5" />
          </div>
          {selectedFile ? (
            <div className="mt-3">
              <p className="text-sm font-semibold text-slate-900">
                {selectedFile.name}
              </p>
              <p className="mt-0.5 text-xs text-slate-500">
                {formatBytes(selectedFile.size)} &middot;{" "}
                {selectedFile.type || "unknown"}
              </p>
            </div>
          ) : (
            <div className="mt-3">
              <p className="text-sm font-medium text-slate-700">
                Drag and drop a file here, or{" "}
                <span className="font-semibold text-blue-600">browse</span>
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Content is verified server-side before encryption in private storage.
              </p>
            </div>
          )}
        </div>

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

        <div className="flex items-center justify-end gap-3">
          {selectedFile && !uploading && (
            <button
              type="button"
              onClick={() => {
                setSelectedFile(null);
                if (inputRef.current) inputRef.current.value = "";
              }}
              className="rounded-lg border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100"
            >
              Clear
            </button>
          )}
          <button
            type="submit"
            disabled={!selectedFile || uploading}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-xs transition hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {uploading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                <span>Uploading...</span>
              </>
            ) : (
              <>
                <FileUp className="h-4 w-4" />
                <span>Upload Document</span>
              </>
            )}
          </button>
        </div>
      </form>
    </section>
  );
}
