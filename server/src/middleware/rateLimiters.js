import rateLimit from "express-rate-limit";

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

export const registerLimiter = createRegisterLimiter();
export const loginLimiter = createLoginLimiter();
