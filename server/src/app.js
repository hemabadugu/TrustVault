import express from "express";
import session from "express-session";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";
import helmet from "helmet";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import connectDB from "./config/db.js";
import {
  createSessionMiddleware,
  validateSecret,
  validateSessionSecret,
} from "./config/session.js";
import { createCsrfProtection } from "./config/csrf.js";
import { validateSupabaseConfig } from "./config/supabase.js";
import { createAuthRoutes } from "./routes/authRoutes.js";
import { createDocumentRoutes } from "./routes/documentRoutes.js";

dotenv.config();

/**
 * Validates all required server startup configuration before connecting to
 * external services or listening for HTTP requests.
 */
export const validateStartupConfig = (env = process.env) => {
  validateSessionSecret(env.SESSION_SECRET);
  if (env.CSRF_SECRET !== undefined) {
    validateSecret(env.CSRF_SECRET, "CSRF_SECRET");
  }
  validateSupabaseConfig(env);
};

/**
 * Builds and configures the Express application.
 * In normal runtime, enforces SESSION_SECRET validation and MongoDB-backed sessions.
 */
export const createApp = ({
  sessionStore,
  sessionSecret = process.env.SESSION_SECRET,
  csrfSecret = process.env.CSRF_SECRET,
  isProduction = process.env.NODE_ENV === "production",
  registerLimiter,
  loginLimiter,
  documentUploadLimiter,
  documentReadLimiter,
  shareWriteLimiter,
  storageService,
} = {}) => {
  const app = express();
  app.locals.isProduction = Boolean(isProduction);

  if (isProduction) {
    // Required so secure cookies and rate limiting respect reverse-proxy TLS headers
    app.set("trust proxy", 1);
  }

  // Set defensive HTTP security headers
  app.use(helmet());

  // Parse incoming JSON request bodies with a strict size limit
  app.use(express.json({ limit: "16kb" }));

  // Parse cookies for double-submit CSRF validation
  app.use(cookieParser());

  // Server-side session management (MongoDB-backed by default)
  app.use(
    createSessionMiddleware({
      store: sessionStore,
      secret: sessionSecret,
      isProduction,
    })
  );

  // Double-submit cookie CSRF protection for all state-changing routes
  // (registration, login, logout, and upcoming upload/share/revoke/delete routes)
  const { doubleCsrfProtection, invalidCsrfTokenError } = createCsrfProtection({
    csrfSecret,
    sessionSecret,
    isProduction,
  });
  app.use(doubleCsrfProtection);

  // Health check endpoint
  app.get("/api/health", (req, res) => {
    res.status(200).json({
      success: true,
      message: "TrustVault backend is running",
    });
  });

  // Authentication routes
  app.use(
    "/api/auth",
    createAuthRoutes({ registerLimiter, loginLimiter })
  );

  // Document storage & sharing routes
  app.use(
    "/api/documents",
    createDocumentRoutes({
      storageService,
      uploadLimiter: documentUploadLimiter,
      readLimiter: documentReadLimiter,
      shareLimiter: shareWriteLimiter,
    })
  );

  // Safe global error handler (never leaks stack traces or request secrets)
  app.use((err, _req, res, _next) => {
    if (err?.code === "EBADCSRFTOKEN" || err === invalidCsrfTokenError) {
      return res.status(403).json({
        success: false,
        message: "Invalid or missing CSRF token.",
      });
    }

    if (err?.type === "entity.parse.failed") {
      return res.status(400).json({
        success: false,
        message: "Invalid JSON payload.",
      });
    }

    if (err?.type === "entity.too.large") {
      return res.status(413).json({
        success: false,
        message: "Request payload too large.",
      });
    }

    console.error("Unhandled error:", err?.message || "Unknown error");
    return res.status(500).json({
      success: false,
      message: "Internal server error.",
    });
  });

  return app;
};

// Default app instance for test imports without live MongoDB;
// startServer() and direct createApp() calls always enforce SESSION_SECRET + MongoStore.
const isMainModule =
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

const defaultApp =
  !isMainModule && process.env.NODE_ENV === "test"
    ? createApp({
        sessionStore: new session.MemoryStore(),
        sessionSecret:
          process.env.SESSION_SECRET ||
          "jest-default-test-session-secret-32-chars",
        isProduction: false,
      })
    : undefined;

if (isMainModule) {
  const startServer = async () => {
    try {
      // Fail safely before connecting or listening if required configuration is missing/invalid
      validateStartupConfig(process.env);

      await connectDB();

      const app = createApp();
      const PORT = process.env.PORT || 5000;

      app.listen(PORT, () => {
        console.log(
          `TrustVault backend listening on http://localhost:${PORT}`
        );
      });
    } catch (error) {
      console.error("Server startup failed:", error.message);
      process.exit(1);
    }
  };

  startServer();
}

export default defaultApp;
