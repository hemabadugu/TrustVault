import session from "express-session";
import MongoStore from "connect-mongo";
import mongoose from "mongoose";

export const SESSION_COOKIE_NAME = "trustvault.sid";
export const SESSION_TTL_SECONDS = 8 * 60 * 60; // 8 hours
export const SESSION_MAX_AGE_MS = SESSION_TTL_SECONDS * 1000;
const MIN_SESSION_SECRET_LENGTH = 32;

const INSECURE_SECRETS = new Set([
  "secret",
  "session_secret",
  "changeme",
  "password",
  "123456",
  "trustvault",
  "replace_with_a_long_random_session_secret",
]);

/**
 * Validates that a secret (e.g., SESSION_SECRET or CSRF_SECRET) is present,
 * meets minimum length (>= 32 chars), and is not an obvious placeholder or
 * repeated-character string.
 *
 * IMPORTANT: Character length and uniqueness checks are baseline sanity guards
 * only—they cannot measure or guarantee cryptographic randomness. Always
 * generate real secrets with a CSPRNG, e.g.:
 *   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
 *
 * Never logs or exposes the secret value in error messages.
 */
export const validateSecret = (secret, name = "SESSION_SECRET") => {
  if (typeof secret !== "string" || secret.trim().length === 0) {
    throw new Error(
      `${name} environment variable is required and cannot be empty.`
    );
  }

  const trimmed = secret.trim();

  if (trimmed.length < MIN_SESSION_SECRET_LENGTH) {
    throw new Error(
      `${name} must be at least ${MIN_SESSION_SECRET_LENGTH} characters long.`
    );
  }

  const lower = trimmed.toLowerCase();
  if (
    INSECURE_SECRETS.has(lower) ||
    lower.includes("replace_with") ||
    lower.includes("your_") ||
    new Set(trimmed).size < 8
  ) {
    throw new Error(
      `${name} is too weak or uses a placeholder value. Generate a strong random secret with a CSPRNG.`
    );
  }

  return trimmed;
};

export const validateSessionSecret = (secret) =>
  validateSecret(secret, "SESSION_SECRET");

/**
 * Shared cookie security settings for express-session.
 */
export const getSessionCookieOptions = (
  isProduction = process.env.NODE_ENV === "production"
) => ({
  httpOnly: true,
  sameSite: "lax",
  secure: Boolean(isProduction),
  maxAge: SESSION_MAX_AGE_MS,
  path: "/",
});

/**
 * Matching cookie options for res.clearCookie() without maxAge/expires.
 */
export const getClearCookieOptions = (
  isProduction = process.env.NODE_ENV === "production"
) => ({
  httpOnly: true,
  sameSite: "lax",
  secure: Boolean(isProduction),
  path: "/",
});

/**
 * Creates a MongoDB-backed MongoStore for express-session.
 * Reuses the active Mongoose client when connected, or falls back to MONGODB_URI.
 */
export const createMongoSessionStore = () => {
  if (mongoose.connection.readyState === 1) {
    return MongoStore.create({
      client: mongoose.connection.getClient(),
      collectionName: "sessions",
      ttl: SESSION_TTL_SECONDS,
      autoRemove: "native",
    });
  }

  const mongoUrl = process.env.MONGODB_URI;
  if (typeof mongoUrl !== "string" || mongoUrl.trim().length === 0) {
    throw new Error(
      "MONGODB_URI environment variable is required to initialize MongoDB session store."
    );
  }

  return MongoStore.create({
    mongoUrl,
    collectionName: "sessions",
    ttl: SESSION_TTL_SECONDS,
    autoRemove: "native",
  });
};

/**
 * Builds the express-session middleware with MongoDB-backed persistence
 * and secure cookie defaults.
 */
export const createSessionMiddleware = ({
  store,
  secret = process.env.SESSION_SECRET,
  isProduction = process.env.NODE_ENV === "production",
} = {}) => {
  const validSecret = validateSessionSecret(secret);
  const sessionStore = store || createMongoSessionStore();

  return session({
    name: SESSION_COOKIE_NAME,
    secret: validSecret,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    rolling: false,
    cookie: getSessionCookieOptions(isProduction),
  });
};
