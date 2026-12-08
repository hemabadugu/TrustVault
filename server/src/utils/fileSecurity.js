import crypto from "node:crypto";
import path from "node:path";

export const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB

export const ALLOWED_FILE_SPECS = {
  "application/pdf": {
    extensions: [".pdf"],
    defaultExtension: ".pdf",
  },
  "image/png": {
    extensions: [".png"],
    defaultExtension: ".png",
  },
  "image/jpeg": {
    extensions: [".jpg", ".jpeg"],
    defaultExtension: ".jpg",
  },
  "text/plain": {
    extensions: [".txt"],
    defaultExtension: ".txt",
  },
  "video/mp4": {
    extensions: [".mp4"],
    defaultExtension: ".mp4",
  },
  "video/webm": {
    extensions: [".webm"],
    defaultExtension: ".webm",
  },
};

export const ALLOWED_MIME_TYPES = Object.keys(ALLOWED_FILE_SPECS);

const DISALLOWED_ACTIVE_EXTENSIONS = new Set([
  ".html",
  ".htm",
  ".xhtml",
  ".svg",
  ".js",
  ".mjs",
  ".cjs",
  ".exe",
  ".dll",
  ".bat",
  ".cmd",
  ".sh",
  ".ps1",
  ".php",
]);

const hasBytesAt = (buffer, offset, expected) => {
  if (buffer.length < offset + expected.length) return false;
  for (let i = 0; i < expected.length; i += 1) {
    if (buffer[offset + i] !== expected[i]) return false;
  }
  return true;
};

const isPdfBuffer = (buffer) =>
  hasBytesAt(buffer, 0, [0x25, 0x50, 0x44, 0x46, 0x2d]); // "%PDF-"

const isPngBuffer = (buffer) =>
  hasBytesAt(buffer, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const isJpegBuffer = (buffer) =>
  hasBytesAt(buffer, 0, [0xff, 0xd8, 0xff]);

const isMp4Buffer = (buffer) => {
  if (buffer.length < 12) return false;
  // ISO BMFF box: bytes 4..7 == "ftyp"
  const boxType = buffer.subarray(4, 8).toString("ascii");
  if (boxType !== "ftyp") return false;
  const majorBrand = buffer.subarray(8, 12).toString("ascii");
  return /^[A-Za-z0-9 ]{4}$/.test(majorBrand);
};

const isWebmBuffer = (buffer) => {
  // EBML magic header 0x1A 0x45 0xDF 0xA3
  if (!hasBytesAt(buffer, 0, [0x1a, 0x45, 0xdf, 0xa3])) return false;
  // Inspect header region for DocType "webm"
  const headerSlice = buffer.subarray(0, Math.min(buffer.length, 128));
  return headerSlice.includes(Buffer.from("webm", "ascii"));
};

const isSafePlainTextBuffer = (buffer) => {
  if (buffer.length === 0) return false;

  // Reject binary headers disguised as text/plain
  if (
    isPdfBuffer(buffer) ||
    isPngBuffer(buffer) ||
    isJpegBuffer(buffer) ||
    isMp4Buffer(buffer) ||
    isWebmBuffer(buffer) ||
    hasBytesAt(buffer, 0, [0x4d, 0x5a]) || // PE/EXE "MZ"
    hasBytesAt(buffer, 0, [0x7f, 0x45, 0x4c, 0x46]) || // ELF
    hasBytesAt(buffer, 0, [0x50, 0x4b, 0x03, 0x04]) // ZIP
  ) {
    return false;
  }

  // Must decode strictly as valid UTF-8
  let decoded;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    return false;
  }

  // Reject NUL bytes and disallowed ASCII control characters
  for (let i = 0; i < decoded.length; i += 1) {
    const code = decoded.charCodeAt(i);
    const isAllowedWhitespace = code === 0x09 || code === 0x0a || code === 0x0d;
    if (code === 0x00 || (code < 0x20 && !isAllowedWhitespace) || code === 0x7f) {
      return false;
    }
  }

  return true;
};

const CONTENT_VALIDATORS = {
  "application/pdf": isPdfBuffer,
  "image/png": isPngBuffer,
  "image/jpeg": isJpegBuffer,
  "video/mp4": isMp4Buffer,
  "video/webm": isWebmBuffer,
  "text/plain": isSafePlainTextBuffer,
};

/**
 * Validates that the uploaded buffer is non-empty, within size limits,
 * matches an allowed MIME type, does not use a dangerous extension,
 * and passes actual content/magic-byte validation.
 */
export const validateUploadedFile = (file) => {
  if (!file || !Buffer.isBuffer(file.buffer)) {
    return { valid: false, message: "No file uploaded." };
  }

  if (file.size === 0 || file.buffer.length === 0) {
    return { valid: false, message: "Uploaded file cannot be empty." };
  }

  if (file.size > MAX_FILE_SIZE_BYTES || file.buffer.length > MAX_FILE_SIZE_BYTES) {
    return {
      valid: false,
      status: 413,
      message: "File exceeds the maximum allowed size of 10 MB.",
    };
  }

  const mimeType = typeof file.mimetype === "string" ? file.mimetype.toLowerCase() : "";
  const spec = ALLOWED_FILE_SPECS[mimeType];

  if (!spec) {
    return {
      valid: false,
      status: 400,
      message:
        "Unsupported file type. Allowed types: PDF, PNG, JPEG, TXT, MP4, WebM.",
    };
  }

  const ext = path.posix.extname(
    String(file.originalname || "").replaceAll("\\", "/").toLowerCase()
  );

  if (DISALLOWED_ACTIVE_EXTENSIONS.has(ext)) {
    return {
      valid: false,
      status: 400,
      message: "Executable or active script file extensions are not allowed.",
    };
  }

  if (ext && !spec.extensions.includes(ext)) {
    return {
      valid: false,
      status: 400,
      message: "File extension does not match the declared file type.",
    };
  }

  const contentValidator = CONTENT_VALIDATORS[mimeType];
  if (!contentValidator || !contentValidator(file.buffer)) {
    return {
      valid: false,
      status: 400,
      message: "File content does not match the declared file type.",
    };
  }

  return {
    valid: true,
    mimeType,
    size: file.buffer.length,
    sanitizedFilename: sanitizeFilename(file.originalname, spec.defaultExtension),
  };
};

/**
 * Sanitizes an untrusted original filename for safe storage as display metadata
 * and safe Content-Disposition headers. Never used as a storage path.
 */
export const sanitizeFilename = (rawName, fallbackExtension = "") => {
  const baseName = path.posix.basename(String(rawName || "").replaceAll("\\", "/"));

  const cleaned = baseName
    // Strip control chars, quotes, slashes, semicolons, and angle brackets
    .replace(/[\x00-\x1f\x7f"';\\/|<>*?:]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/^\.+/, "");

  if (!cleaned) {
    return `document${fallbackExtension}`;
  }

  if (cleaned.length > 150) {
    const ext = path.posix.extname(cleaned).slice(0, 10);
    const stem = cleaned.slice(0, 150 - ext.length);
    return `${stem}${ext}`;
  }

  return cleaned;
};

/**
 * Generates an unpredictable, collision-resistant storage path inside the
 * private Supabase bucket. Never derives paths from user-provided filenames.
 */
export const generateStoragePath = (ownerId, mimeType) => {
  const spec = ALLOWED_FILE_SPECS[mimeType];
  if (!spec) {
    throw new Error("Unsupported MIME type for storage path generation");
  }

  const randomId = crypto.randomUUID();
  return `documents/${ownerId.toString()}/${randomId}${spec.defaultExtension}`;
};

const buildAsciiFallbackFilename = (safeName) => {
  const replaced = safeName
    .replace(/[^A-Za-z0-9._-]/g, "_")
    .replace(/^[._]+/, "");

  if (!replaced) {
    return "document";
  }

  const ext = path.posix.extname(safeName);
  const safeExt = /^[.][A-Za-z0-9]+$/.test(ext) ? ext : "";
  if (safeExt && replaced === safeExt.slice(1)) {
    return `document${safeExt}`;
  }

  return replaced;
};

/**
 * Builds a safe Content-Disposition header (inline or attachment) with both
 * strict ASCII fallback (no leading dots) and RFC 5987 UTF-8 filename* encoding.
 */
export const buildContentDisposition = (disposition, filename) => {
  const mode = disposition === "inline" ? "inline" : "attachment";
  const safeName = sanitizeFilename(filename);
  const asciiFallback = buildAsciiFallbackFilename(safeName);
  const encodedUtf8 = encodeURIComponent(safeName).replace(
    /['()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );

  return `${mode}; filename="${asciiFallback}"; filename*=UTF-8''${encodedUtf8}`;
};
