export const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB

export const ALLOWED_FILE_TYPES = {
  "application/pdf": { label: "PDF", accept: ".pdf", extensions: [".pdf"] },
  "image/png": { label: "PNG Image", accept: ".png", extensions: [".png"] },
  "image/jpeg": {
    label: "JPEG Image",
    accept: ".jpg,.jpeg",
    extensions: [".jpg", ".jpeg"],
  },
  "text/plain": { label: "Plain Text", accept: ".txt", extensions: [".txt"] },
  "video/mp4": { label: "MP4 Video", accept: ".mp4", extensions: [".mp4"] },
  "video/webm": { label: "WebM Video", accept: ".webm", extensions: [".webm"] },
};

export const ACCEPT_ATTRIBUTE = Object.values(ALLOWED_FILE_TYPES)
  .map((t) => t.accept)
  .join(",");

export const AUDIT_ACTION_LABELS = [
  "GENESIS",
  "USER_REGISTER",
  "USER_LOGIN",
  "USER_LOGOUT",
  "DOCUMENT_UPLOAD",
  "DOCUMENT_VIEW",
  "DOCUMENT_DOWNLOAD",
  "SHARE_CREATE",
  "SHARE_UPDATE",
  "SHARE_REVOKE",
  "ACCESS_DENIED",
];

export const formatBytes = (bytes) => {
  if (typeof bytes !== "number" || Number.isNaN(bytes) || bytes < 0) {
    return "0 B";
  }
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
};

export const formatDateTime = (isoString) => {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
};

export const getMimeLabel = (mimeType) =>
  ALLOWED_FILE_TYPES[mimeType]?.label || mimeType || "Unknown";

export const getUtf8ByteLength = (str) =>
  new TextEncoder().encode(String(str || "")).length;

export const validateRegistrationPassword = (password) => {
  if (typeof password !== "string" || password.length === 0) {
    return "Password is required.";
  }
  if (password.trim().length === 0) {
    return "Password cannot be blank or whitespace only.";
  }
  if (password.length < 12) {
    return "Password must be at least 12 characters long.";
  }
  if (getUtf8ByteLength(password) > 72) {
    return "Password cannot exceed 72 UTF-8 bytes.";
  }
  return null;
};

export const validateClientFile = (file) => {
  if (!file) {
    return "Please choose a file to upload.";
  }
  if (file.size === 0) {
    return "Uploaded file cannot be empty.";
  }
  if (file.size > MAX_FILE_SIZE_BYTES) {
    return "File exceeds the maximum allowed size of 10 MB.";
  }

  const lowerName = (file.name || "").toLowerCase();
  const dotIdx = lowerName.lastIndexOf(".");
  const ext = dotIdx >= 0 ? lowerName.slice(dotIdx) : "";
  const mime = (file.type || "").toLowerCase();
  const spec = ALLOWED_FILE_TYPES[mime];

  if (!spec) {
    return "Unsupported file type. Allowed: PDF, PNG, JPEG, TXT, MP4, WebM.";
  }
  if (ext && !spec.extensions.includes(ext)) {
    return "File extension does not match its MIME type.";
  }
  return null;
};
