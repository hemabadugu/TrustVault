import { getSupabaseBucket, getSupabaseClient } from "../config/supabase.js";

const MAX_LOG_MESSAGE_LENGTH = 200;

const SENSITIVE_ENV_KEYS = [
  "SUPABASE_URL",
  "SUPABASE_SERVICE_ROLE_KEY",
  "SESSION_SECRET",
  "CSRF_SECRET",
  "MONGODB_URI",
];

/**
 * Scrubs URLs, tokens, credentials, and sensitive env values from an error
 * message before logging it to server stderr.
 */
export const sanitizeStorageLogMessage = (rawMessage, env = process.env) => {
  if (typeof rawMessage !== "string" || rawMessage.trim().length === 0) {
    return "Unknown storage error";
  }

  let sanitized = rawMessage.slice(0, MAX_LOG_MESSAGE_LENGTH);

  for (const key of SENSITIVE_ENV_KEYS) {
    const val = env[key];
    if (typeof val === "string" && val.trim().length >= 6) {
      sanitized = sanitized.replaceAll(val.trim(), "[REDACTED_ENV]");
    }
  }

  sanitized = sanitized
    .replace(/https?:\/\/[^\s"']+/gi, "[REDACTED_URL]")
    .replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+/g, "[REDACTED_TOKEN]")
    .replace(/sb_(?:secret|publishable)_[A-Za-z0-9_-]+/g, "[REDACTED_KEY]")
    .replace(/Bearer\s+\S+/gi, "Bearer [REDACTED]")
    .replace(
      /(?:api[-_]?key|service[-_]?role[-_]?key|secret|token|authorization|password|cookie|x-csrf-token)\s*[:=]\s*[^\s,;]+/gi,
      "[REDACTED_CREDENTIAL]"
    )
    .replace(/[\r\n]+/g, " ")
    .trim();

  return sanitized || "Unknown storage error";
};

/**
 * Safely logs non-sensitive Supabase storage error diagnostics (code, status,
 * sanitized message) without ever logging secrets, env values, or file bytes.
 */
export const logStorageError = (operation, error, env = process.env) => {
  const details = {
    operation,
    name: typeof error?.name === "string" ? error.name : "Error",
    status: error?.status ?? null,
    statusCode: error?.statusCode ?? null,
    code: error?.code ?? null,
    causeCode: error?.originalError?.cause?.code ?? error?.cause?.code ?? null,
    message: sanitizeStorageLogMessage(error?.message, env),
  };

  console.error("Supabase storage error:", JSON.stringify(details));
};

const runStorageOperation = async (operation, failureMessage, fn) => {
  try {
    return await fn();
  } catch (error) {
    logStorageError(operation, error);
    throw new Error(failureMessage);
  }
};

/**
 * Uploads a validated buffer to the private Supabase Storage bucket.
 * Never generates public URLs or exposes storage credentials.
 */
export const uploadPrivateObject = async ({
  storagePath,
  buffer,
  contentType,
}) =>
  runStorageOperation("upload", "Storage upload failed", async () => {
    const supabase = getSupabaseClient();
    const bucket = getSupabaseBucket();

    const { error } = await supabase.storage
      .from(bucket)
      .upload(storagePath, buffer, {
        contentType,
        upsert: false,
      });

    if (error) {
      throw error;
    }
  });

/**
 * Downloads an object as a Buffer from the private Supabase Storage bucket.
 */
export const downloadPrivateObject = async (storagePath) =>
  runStorageOperation("download", "Storage download failed", async () => {
    const supabase = getSupabaseClient();
    const bucket = getSupabaseBucket();

    const { data, error } = await supabase.storage
      .from(bucket)
      .download(storagePath);

    if (error || !data) {
      throw error || new Error("Empty storage response");
    }

    const arrayBuffer = await data.arrayBuffer();
    return Buffer.from(arrayBuffer);
  });

/**
 * Removes an object from the private Supabase Storage bucket.
 * Used as compensating cleanup if metadata persistence fails after upload.
 */
export const deletePrivateObject = async (storagePath) =>
  runStorageOperation("cleanup", "Storage cleanup failed", async () => {
    const supabase = getSupabaseClient();
    const bucket = getSupabaseBucket();

    const { error } = await supabase.storage.from(bucket).remove([storagePath]);

    if (error) {
      throw error;
    }
  });

export const defaultStorageService = {
  uploadPrivateObject,
  downloadPrivateObject,
  deletePrivateObject,
};
