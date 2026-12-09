import express from "express";
import session from "express-session";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";
import helmet from "helmet";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import connectDB from "./config/db.js";
import { validateAuditConfig } from "./config/audit.js";
import {
  createSessionMiddleware,
  validateSecret,
  validateSessionSecret,
} from "./config/session.js";
import { createCsrfProtection } from "./config/csrf.js";
import { validateSupabaseConfig } from "./config/supabase.js";
import AuditLog from "./models/AuditLog.js";
import { createAuditService } from "./services/auditService.js";
import { createAuthRoutes } from "./routes/authRoutes.js";
import { createAuditRoutes } from "./routes/auditRoutes.js";
import { createDocumentRoutes } from "./routes/documentRoutes.js";

dotenv.config();

const TEST_AUDIT_SECRET_FALLBACK =
  "test-only-audit-hmac-secret-minimum-32-chars-123456";

/**
 * Isolated in-memory audit store used ONLY when createApp() runs in NODE_ENV=test
 * without an explicit auditService or live MongoDB connection.
 */
export const createInMemoryAuditStore = () => {
  const entries = [];

  return {
    entries,
    async appendInTransaction(buildNextRecord) {
      const sorted = [...entries].sort((a, b) => a.sequence - b.sequence);
      let latest = sorted[sorted.length - 1] || null;

      if (!latest) {
        const genesisDoc = new AuditLog(buildNextRecord(null, true));
        await genesisDoc.validate();
        entries.push(genesisDoc);
        latest = genesisDoc;
      }

      const nextDoc = new AuditLog(buildNextRecord(latest, false));
      await nextDoc.validate();
      if (entries.some((e) => e.sequence === nextDoc.sequence)) {
        const dup = new Error("E11000 duplicate key error");
        dup.code = 11000;
        throw dup;
      }
      entries.push(nextDoc);
      return nextDoc;
    },
    async findRecords({ filter = {}, page = 1, limit = 20 }) {
      const matchesFilter = (entry, cond) => {
        if (!cond || typeof cond !== "object") return true;

        if (Array.isArray(cond.$and)) {
          return cond.$and.every((sub) => matchesFilter(entry, sub));
        }

        if (Array.isArray(cond.$or)) {
          return cond.$or.some((sub) => matchesFilter(entry, sub));
        }

        for (const [key, expected] of Object.entries(cond)) {
          if (key === "$and" || key === "$or") continue;
          const actual = entry[key];
          if (expected === null) {
            if (actual !== null && actual !== undefined) return false;
          } else if (actual === null || actual === undefined) {
            return false;
          } else if (actual.toString() !== expected.toString()) {
            return false;
          }
        }

        return true;
      };

      const matches = entries
        .filter((entry) => matchesFilter(entry, filter))
        .sort((a, b) => b.sequence - a.sequence);

      const start = (page - 1) * limit;
      return {
        records: matches.slice(start, start + limit),
        total: matches.length,
      };
    },
    async findAllOrdered() {
      return [...entries].sort((a, b) => a.sequence - b.sequence);
    },
  };
};

/**
 * Validates all required server startup configuration before connecting to
 * external services or listening for HTTP requests.
 */
export const validateStartupConfig = (env = process.env) => {
  validateSessionSecret(env.SESSION_SECRET);
  if (env.CSRF_SECRET !== undefined) {
    validateSecret(env.CSRF_SECRET, "CSRF_SECRET");
  }
  validateAuditConfig(env);
  validateSupabaseConfig(env);
};

/**
 * Builds and configures the Express application.
 * In normal runtime, enforces SESSION_SECRET and AUDIT_HMAC_SECRET validation
 * with MongoDB-backed sessions and transactional audit logging.
 */
export const createApp = ({
  sessionStore,
  sessionSecret = process.env.SESSION_SECRET,
  csrfSecret = process.env.CSRF_SECRET,
  auditHmacSecret = process.env.AUDIT_HMAC_SECRET,
  isProduction = process.env.NODE_ENV === "production",
  registerLimiter,
  loginLimiter,
  documentUploadLimiter,
  documentReadLimiter,
  shareWriteLimiter,
  auditReadLimiter,
  storageService,
  auditService,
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
  const { doubleCsrfProtection, invalidCsrfTokenError } = createCsrfProtection({
    csrfSecret,
    sessionSecret,
    isProduction,
  });
  app.use(doubleCsrfProtection);

  const effectiveAuditService =
    auditService ||
    (process.env.NODE_ENV === "test"
      ? createAuditService({
          hmacSecret: auditHmacSecret || TEST_AUDIT_SECRET_FALLBACK,
          store: createInMemoryAuditStore(),
        })
      : createAuditService({ hmacSecret: auditHmacSecret }));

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
    createAuthRoutes({
      registerLimiter,
      loginLimiter,
      auditService: effectiveAuditService,
    })
  );

  // Document storage & sharing routes
  app.use(
    "/api/documents",
    createDocumentRoutes({
      storageService,
      auditService: effectiveAuditService,
      uploadLimiter: documentUploadLimiter,
      readLimiter: documentReadLimiter,
      shareLimiter: shareWriteLimiter,
    })
  );

  // Audit log query & integrity verification routes
  app.use(
    "/api/audit",
    createAuditRoutes({
      auditService: effectiveAuditService,
      readLimiter: auditReadLimiter,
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
// startServer() and direct createApp() calls always enforce full secret validation.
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
