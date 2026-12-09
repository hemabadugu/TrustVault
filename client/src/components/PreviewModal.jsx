import { useEffect, useState } from "react";
import { Download, Eye, X } from "lucide-react";

export default function PreviewModal({
  filename,
  contentType,
  blob,
  onDownload,
  onClose,
}) {
  const [objectUrl, setObjectUrl] = useState("");
  const [textContent, setTextContent] = useState("");

  useEffect(() => {
    if (!blob) return undefined;

    if (contentType.startsWith("text/plain")) {
      let active = true;
      blob.text().then((txt) => {
        if (active) setTextContent(txt);
      });
      return () => {
        active = false;
      };
    }

    const url = URL.createObjectURL(blob);
    setObjectUrl(url);
    return () => {
      URL.revokeObjectURL(url);
    };
  }, [blob, contentType]);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
    >
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-200 bg-slate-950 px-5 py-3.5 text-white">
          <div className="flex min-w-0 items-center gap-2.5">
            <Eye className="h-4 w-4 shrink-0 text-blue-400" />
            <div className="min-w-0">
              <h2 className="truncate text-sm font-semibold">{filename}</h2>
              <p className="text-[11px] text-slate-400">{contentType}</p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {onDownload && (
              <button
                type="button"
                onClick={onDownload}
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Download</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              aria-label="Close preview"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-auto bg-slate-100 p-4">
          {contentType.startsWith("text/plain") ? (
            <pre className="whitespace-pre-wrap break-words rounded-xl border border-slate-200 bg-white p-4 font-mono text-xs leading-relaxed text-slate-800">
              {textContent}
            </pre>
          ) : contentType.startsWith("image/") && objectUrl ? (
            <div className="flex justify-center">
              <img
                src={objectUrl}
                alt={filename}
                className="max-h-[70vh] rounded-lg border border-slate-200 bg-white object-contain shadow-xs"
              />
            </div>
          ) : contentType.startsWith("video/") && objectUrl ? (
            <div className="flex justify-center">
              <video
                src={objectUrl}
                controls
                className="max-h-[70vh] w-full rounded-lg bg-black"
              />
            </div>
          ) : (
            <p className="py-12 text-center text-sm text-slate-600">
              Inline preview is not available for this file type.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
