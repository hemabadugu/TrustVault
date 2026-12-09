import { Router } from "express";
import { createAuditController } from "../controllers/auditController.js";
import { validateAuditQuery } from "../middleware/auditValidation.js";
import { auditReadLimiter as defaultAuditReadLimiter } from "../middleware/rateLimiters.js";
import requireAuth from "../middleware/requireAuth.js";

export const createAuditRoutes = ({
  auditService,
  readLimiter = defaultAuditReadLimiter,
} = {}) => {
  const router = Router();
  const { listAuditLogs, verifyAuditChain } =
    createAuditController(auditService);

  router.get("/", requireAuth, readLimiter, validateAuditQuery, listAuditLogs);
  router.get("/verify", requireAuth, readLimiter, verifyAuditChain);

  return router;
};
