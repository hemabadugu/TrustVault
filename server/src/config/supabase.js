import { createClient } from "@supabase/supabase-js";

const PLACEHOLDER_INDICATORS = ["your_supabase", "your-project-id", "replace_with"];

let cachedClient = null;

/**
 * Validates required Supabase environment variables without ever logging
 * or exposing credential values in error messages.
 */
export const validateSupabaseConfig = (env = process.env) => {
  const url = env.SUPABASE_URL;
  const serviceRoleKey = env.SUPABASE_SERVICE_ROLE_KEY;
  const bucket = env.SUPABASE_BUCKET;

  if (typeof url !== "string" || url.trim().length === 0) {
    throw new Error("SUPABASE_URL environment variable is required.");
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(url.trim());
  } catch {
    throw new Error("SUPABASE_URL must be a valid URL.");
  }

  if (!["https:", "http:"].includes(parsedUrl.protocol)) {
    throw new Error("SUPABASE_URL must use https or http protocol.");
  }

  if (
    (parsedUrl.pathname !== "/" && parsedUrl.pathname !== "") ||
    parsedUrl.search.length > 0 ||
    parsedUrl.hash.length > 0
  ) {
    throw new Error(
      "SUPABASE_URL must be the base project origin URL without a path, query, or fragment."
    );
  }

  if (
    PLACEHOLDER_INDICATORS.some((marker) =>
      url.toLowerCase().includes(marker)
    )
  ) {
    throw new Error("SUPABASE_URL appears to contain a placeholder value.");
  }

  if (
    typeof serviceRoleKey !== "string" ||
    serviceRoleKey.trim().length === 0
  ) {
    throw new Error(
      "SUPABASE_SERVICE_ROLE_KEY environment variable is required."
    );
  }

  if (
    PLACEHOLDER_INDICATORS.some((marker) =>
      serviceRoleKey.toLowerCase().includes(marker)
    )
  ) {
    throw new Error(
      "SUPABASE_SERVICE_ROLE_KEY appears to contain a placeholder value."
    );
  }

  if (typeof bucket !== "string" || bucket.trim().length === 0) {
    throw new Error("SUPABASE_BUCKET environment variable is required.");
  }

  const trimmedBucket = bucket.trim();
  if (
    trimmedBucket.includes("/") ||
    trimmedBucket.includes("\\") ||
    trimmedBucket.includes("..")
  ) {
    throw new Error(
      "SUPABASE_BUCKET must be a single bucket name without path separators or traversal."
    );
  }

  return {
    url: parsedUrl.origin,
    serviceRoleKey: serviceRoleKey.trim(),
    bucket: trimmedBucket,
  };
};

/**
 * Returns the configured private Supabase Storage bucket name.
 */
export const getSupabaseBucket = (env = process.env) => {
  const { bucket } = validateSupabaseConfig(env);
  return bucket;
};

/**
 * Creates or returns a cached server-side Supabase client configured with
 * the service-role key (never exposed to clients; no browser session persistence).
 */
export const getSupabaseClient = (env = process.env) => {
  const { url, serviceRoleKey } = validateSupabaseConfig(env);

  if (cachedClient && env === process.env) {
    return cachedClient;
  }

  const client = createClient(url, serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });

  if (env === process.env) {
    cachedClient = client;
  }

  return client;
};
