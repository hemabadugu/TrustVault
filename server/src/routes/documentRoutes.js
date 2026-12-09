import { Router } from "express";
import { createDocumentController } from "../controllers/documentController.js";
import { createShareController } from "../controllers/shareController.js";
import {
  documentReadLimiter as defaultDocumentReadLimiter,
  documentUploadLimiter as defaultDocumentUploadLimiter,
  shareWriteLimiter as defaultShareWriteLimiter,
} from "../middleware/rateLimiters.js";
import requireAuth from "../middleware/requireAuth.js";
import {
  validateCreateShare,
  validateUpdateShare,
} from "../middleware/shareValidation.js";
import { uploadSingleDocument } from "../middleware/uploadMiddleware.js";
import { defaultStorageService } from "../services/storageService.js";

export const createDocumentRoutes = ({
  storageService = defaultStorageService,
  auditService,
  uploadLimiter = defaultDocumentUploadLimiter,
  readLimiter = defaultDocumentReadLimiter,
  shareLimiter = defaultShareWriteLimiter,
} = {}) => {
  const router = Router();
  const {
    uploadDocument,
    listDocuments,
    listSharedDocuments,
    viewDocument,
    downloadDocument,
  } = createDocumentController(storageService, auditService);
  const { createShare, listDocumentShares, updateSharePermission, revokeShare } =
    createShareController(auditService);

  router.post(
    "/upload",
    requireAuth,
    uploadLimiter,
    uploadSingleDocument,
    uploadDocument
  );
  router.get("/", requireAuth, readLimiter, listDocuments);
  router.get("/shared", requireAuth, readLimiter, listSharedDocuments);
  router.get("/:id/view", requireAuth, readLimiter, viewDocument);
  router.get("/:id/download", requireAuth, readLimiter, downloadDocument);

  // Document sharing routes (owner-only, CSRF-protected, rate-limited)
  router.post(
    "/:id/shares",
    requireAuth,
    shareLimiter,
    validateCreateShare,
    createShare
  );
  router.get("/:id/shares", requireAuth, readLimiter, listDocumentShares);
  router.patch(
    "/:id/shares/:shareId",
    requireAuth,
    shareLimiter,
    validateUpdateShare,
    updateSharePermission
  );
  router.delete(
    "/:id/shares/:shareId",
    requireAuth,
    shareLimiter,
    revokeShare
  );

  return router;
};
