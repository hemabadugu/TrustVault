import { Router } from "express";
import { createDocumentController } from "../controllers/documentController.js";
import {
  documentReadLimiter as defaultDocumentReadLimiter,
  documentUploadLimiter as defaultDocumentUploadLimiter,
} from "../middleware/rateLimiters.js";
import requireAuth from "../middleware/requireAuth.js";
import { uploadSingleDocument } from "../middleware/uploadMiddleware.js";
import { defaultStorageService } from "../services/storageService.js";

export const createDocumentRoutes = ({
  storageService = defaultStorageService,
  uploadLimiter = defaultDocumentUploadLimiter,
  readLimiter = defaultDocumentReadLimiter,
} = {}) => {
  const router = Router();
  const { uploadDocument, listDocuments, viewDocument, downloadDocument } =
    createDocumentController(storageService);

  router.post(
    "/upload",
    requireAuth,
    uploadLimiter,
    uploadSingleDocument,
    uploadDocument
  );
  router.get("/", requireAuth, readLimiter, listDocuments);
  router.get("/:id/view", requireAuth, readLimiter, viewDocument);
  router.get("/:id/download", requireAuth, readLimiter, downloadDocument);

  return router;
};

export default createDocumentRoutes();
