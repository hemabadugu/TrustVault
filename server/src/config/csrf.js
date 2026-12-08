import crypto from "node:crypto";
import { doubleCsrf } from "csrf-csrf";
import { validateSecret } from "./session.js";

export const DEV_CSRF_COOKIE_NAME = "trustvault.x-csrf-token";
export const PROD_CSRF_COOKIE_NAME = "__Host-trustvault.x-csrf-token";

export const getCsrfCookieName = (
  isProduction = process.env.NODE_ENV === "production"
) => (isProduction ? PROD_CSRF_COOKIE_NAME : DEV_CSRF_COOKIE_NAME);

export const getCsrfCookieOptions = (
  isProduction = process.env.NODE_ENV === "production"
) => ({
  httpOnly: true,
  sameSite: "lax",
  secure: Boolean(isProduction),
  path: "/",
});

export const getCsrfClearCookieOptions = (
  isProduction = process.env.NODE_ENV === "production"
) => ({
  httpOnly: true,
  sameSite: "lax",
  secure: Boolean(isProduction),
  path: "/",
});

/**
 * Uses CSRF_SECRET when configured (validated for minimum length/placeholders).
 * Otherwise derives a domain-separated key from the validated SESSION_SECRET
 * using HMAC-SHA256 so raw SESSION_SECRET is never reused directly.
 */
export const resolveCsrfSecret = ({ csrfSecret, sessionSecret }) => {
  if (csrfSecret !== undefined) {
    return validateSecret(csrfSecret, "CSRF_SECRET");
  }

  const validSessionSecret = validateSecret(sessionSecret, "SESSION_SECRET");
  return crypto
    .createHmac("sha256", validSessionSecret)
    .update("trustvault-csrf-key")
    .digest("hex");
};

/**
 * Configures double-submit cookie CSRF protection bound to the active session.
 * - Authenticated requests bind tokens to req.sessionID so tokens cannot be
 *   reused across sessions or downgraded from pre-auth tokens.
 * - Unauthenticated pre-login/register requests bind to "anonymous" so
 *   GET /api/auth/csrf-token does not create empty session rows in MongoDB.
 */
export const createCsrfProtection = ({
  csrfSecret = process.env.CSRF_SECRET,
  sessionSecret = process.env.SESSION_SECRET,
  isProduction = process.env.NODE_ENV === "production",
} = {}) => {
  const secret = resolveCsrfSecret({ csrfSecret, sessionSecret });

  return doubleCsrf({
    getSecret: () => secret,
    getSessionIdentifier: (req) =>
      req.session?.userId && req.sessionID ? req.sessionID : "anonymous",
    cookieName: getCsrfCookieName(isProduction),
    cookieOptions: getCsrfCookieOptions(isProduction),
    ignoredMethods: ["GET", "HEAD", "OPTIONS"],
    getCsrfTokenFromRequest: (req) => req.headers["x-csrf-token"],
    errorConfig: {
      statusCode: 403,
      message: "Invalid or missing CSRF token.",
      code: "EBADCSRFTOKEN",
    },
  });
};
