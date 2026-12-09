import rateLimit, { ipKeyGenerator } from "express-rate-limit";

/**
 * NOTE ON STORE TYPE:
 * All rate limiters below use express-rate-limit's default per-process
 * in-memory store (MemoryStore). This is suitable for single-instance
 * deployments and local development; multi-instance production scaling
 * should configure a shared external store (such as Redis).
 */

const authenticatedUserOrIpKey = (req) => {
  // Use only the verified server-side user ID attached by requireAuth
  // (never trust user IDs supplied in request params, query, or body).
  if (typeof req.user?.id === "string" && req.user.id.length > 0) {
    return `user:${req.user.id}`;
  }
  return ipKeyGenerator(req.ip || "127.0.0.1");
};

/**
 * Creates a rate limiter for the public registration endpoint
 * to protect against automated account creation and brute-force abuse.
 */
export const createRegisterLimiter = (overrides = {}) =>
  rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 15, // Max 15 registration requests per IP per window
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      message: "Too many registration attempts. Please try again later.",
    },
    ...overrides,
  });

/**
 * Creates a rate limiter for the login endpoint
 * to protect against credential stuffing and brute-force attacks.
 */
export const createLoginLimiter = (overrides = {}) =>
  rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 10, // Max 10 login attempts per IP per window
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      message: "Too many login attempts. Please try again later.",
    },
    ...overrides,
  });

/**
 * Creates a strict rate limiter for authenticated document uploads
 * to mitigate memory/storage exhaustion.
 */
export const createDocumentUploadLimiter = (overrides = {}) =>
  rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 20, // Stricter limit for multipart uploads (20 per 15 min)
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: authenticatedUserOrIpKey,
    message: {
      success: false,
      message: "Too many document upload attempts. Please try again later.",
    },
    ...overrides,
  });

/**
 * Creates a rate limiter for authenticated document listing, viewing,
 * and downloading endpoints.
 */
export const createDocumentReadLimiter = (overrides = {}) =>
  rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 120, // Higher limit for ordinary listing/view/download operations
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: authenticatedUserOrIpKey,
    message: {
      success: false,
      message: "Too many document requests. Please try again later.",
    },
    ...overrides,
  });

/**
 * Creates a rate limiter for authenticated share creation, update, and
 * revocation operations.
 */
export const createShareWriteLimiter = (overrides = {}) =>
  rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 30, // Max 30 share mutations per 15 min per authenticated user
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: authenticatedUserOrIpKey,
    message: {
      success: false,
      message: "Too many sharing requests. Please try again later.",
    },
    ...overrides,
  });

/**
 * Creates a rate limiter for authenticated audit log queries and chain verification.
 */
export const createAuditReadLimiter = (overrides = {}) =>
  rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 60, // Max 60 audit read/verify requests per 15 min per user
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: authenticatedUserOrIpKey,
    message: {
      success: false,
      message: "Too many audit log requests. Please try again later.",
    },
    ...overrides,
  });

export const registerLimiter = createRegisterLimiter();
export const loginLimiter = createLoginLimiter();
export const documentUploadLimiter = createDocumentUploadLimiter();
export const documentReadLimiter = createDocumentReadLimiter();
export const shareWriteLimiter = createShareWriteLimiter();
export const auditReadLimiter = createAuditReadLimiter();
