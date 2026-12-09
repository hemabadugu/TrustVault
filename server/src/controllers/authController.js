import bcrypt from "bcrypt";
import { matchedData } from "express-validator";
import User from "../models/User.js";
import {
  SESSION_COOKIE_NAME,
  getClearCookieOptions,
} from "../config/session.js";
import {
  getCsrfClearCookieOptions,
  getCsrfCookieName,
} from "../config/csrf.js";

const BCRYPT_SALT_ROUNDS = 12;
// Precomputed valid 60-character 12-round bcrypt hash used when a user is not
// found so login performs a real bcrypt comparison and keeps timing consistent.
export const DUMMY_BCRYPT_HASH =
  "$2b$12$C6UzMDM.H6dfI/f/IKxGhu6N7N4z3B9uP1h7f8L8p0N8B6M9y5lQW";

const formatSafeUser = (user) => ({
  id: user._id ? user._id.toString() : user.id,
  name: user.name,
  email: user.email,
  role: user.role,
});

const regenerateSession = (req) =>
  new Promise((resolve, reject) => {
    req.session.regenerate((err) => (err ? reject(err) : resolve()));
  });

const saveSession = (req) =>
  new Promise((resolve, reject) => {
    req.session.save((err) => (err ? reject(err) : resolve()));
  });

const destroySession = (req) =>
  new Promise((resolve, reject) => {
    req.session.destroy((err) => (err ? reject(err) : resolve()));
  });

export const createAuthController = (auditService) => {
  /**
   * POST /api/auth/register
   * Registers a new standard user ("user" role only) and records USER_REGISTER audit event.
   */
  const registerUser = async (req, res, next) => {
    try {
      // Only extract validated & normalized fields from express-validator
      const { name, email, password } = matchedData(req, {
        locations: ["body"],
        onlyValidData: true,
      });

      // Fail fast before spending CPU on bcrypt if email is already registered
      const existingUser = await User.exists({ email });
      if (existingUser) {
        return res.status(409).json({
          success: false,
          message: "An account with this email already exists.",
        });
      }

      const passwordHash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

      // Always use createRegisteredUser() so role is enforced as "user"
      const user = await User.createRegisteredUser({
        name,
        email,
        passwordHash,
      });

      try {
        await auditService.recordEvent({
          action: "USER_REGISTER",
          actorUserId: user._id,
          targetUserId: user._id,
          metadata: { role: user.role },
        });
      } catch {
        console.error("Audit failure during registration; rolling back user.");
        try {
          await User.deleteOne({ _id: user._id });
        } catch {
          console.error("Failed to roll back user after audit failure.");
        }
        return res.status(500).json({
          success: false,
          message: "Registration could not be audited. Please try again.",
        });
      }

      return res.status(201).json({
        success: true,
        message: "User registered successfully.",
        data: {
          user,
        },
      });
    } catch (error) {
      // Handle race-condition duplicate key errors from MongoDB unique email index
      if (error?.code === 11000) {
        return res.status(409).json({
          success: false,
          message: "An account with this email already exists.",
        });
      }

      if (error?.name === "ValidationError") {
        return res.status(400).json({
          success: false,
          message: "Invalid user registration data.",
        });
      }

      return next(error);
    }
  };

  /**
   * POST /api/auth/login
   * Authenticates credentials, audits USER_LOGIN before issuing a session,
   * regenerates the session ID, and persists userId.
   */
  const loginUser = async (req, res, next) => {
    try {
      const { email, password } = matchedData(req, {
        locations: ["body"],
        onlyValidData: true,
      });

      const user = await User.findOne({ email }).select("+passwordHash");

      if (!user) {
        await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
        return res.status(401).json({
          success: false,
          message: "Invalid email or password.",
        });
      }

      const isPasswordValid = await bcrypt.compare(password, user.passwordHash);

      if (!isPasswordValid) {
        return res.status(401).json({
          success: false,
          message: "Invalid email or password.",
        });
      }

      try {
        await auditService.recordEvent({
          action: "USER_LOGIN",
          actorUserId: user._id,
          targetUserId: user._id,
          metadata: { outcome: "success" },
        });
      } catch {
        console.error("Audit failure during login.");
        return res.status(500).json({
          success: false,
          message: "Login could not be completed due to audit logging failure.",
        });
      }

      // Prevent session fixation by rotating the session ID on login
      await regenerateSession(req);

      // Store only the user ID in the session (never password or passwordHash)
      req.session.userId = user._id.toString();

      await saveSession(req);

      // Issue a fresh CSRF token bound to the regenerated authenticated session
      const csrfToken =
        typeof req.csrfToken === "function"
          ? req.csrfToken({ overwrite: true })
          : undefined;

      return res.status(200).json({
        success: true,
        message: "Login successful.",
        data: {
          user: formatSafeUser(user),
          ...(csrfToken ? { csrfToken } : {}),
        },
      });
    } catch (error) {
      return next(error);
    }
  };

  /**
   * GET /api/auth/csrf-token
   * Issues a CSRF token cookie and returns the corresponding token for the
   * client to send in the x-csrf-token header on state-changing requests.
   */
  const getCsrfToken = (req, res) => {
    const csrfToken = req.csrfToken({ overwrite: true });

    res.set("Cache-Control", "no-store");

    return res.status(200).json({
      success: true,
      data: {
        csrfToken,
      },
    });
  };

  /**
   * GET /api/auth/me
   * Returns safe profile information for the currently authenticated user.
   */
  const getCurrentUser = (req, res) => {
    return res.status(200).json({
      success: true,
      data: {
        user: formatSafeUser(req.user),
      },
    });
  };

  /**
   * POST /api/auth/logout
   * Audits USER_LOGOUT before destroying the server-side session and clearing cookies.
   */
  const logoutUser = async (req, res, next) => {
    try {
      try {
        await auditService.recordEvent({
          action: "USER_LOGOUT",
          actorUserId: req.user._id,
          targetUserId: req.user._id,
          metadata: { outcome: "success" },
        });
      } catch {
        console.error("Audit failure during logout.");
        return res.status(500).json({
          success: false,
          message: "Logout could not be completed due to audit logging failure.",
        });
      }

      const isProduction = req.app?.locals?.isProduction;
      await destroySession(req);

      res.clearCookie(SESSION_COOKIE_NAME, getClearCookieOptions(isProduction));
      res.clearCookie(
        getCsrfCookieName(isProduction),
        getCsrfClearCookieOptions(isProduction)
      );

      return res.status(200).json({
        success: true,
        message: "Logged out successfully.",
      });
    } catch (error) {
      return next(error);
    }
  };

  return {
    registerUser,
    loginUser,
    getCsrfToken,
    getCurrentUser,
    logoutUser,
  };
};
