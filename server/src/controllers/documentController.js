import mongoose from "mongoose";
import Document from "../models/Document.js";
import Share from "../models/Share.js";
import { defaultStorageService } from "../services/storageService.js";
import {
  buildContentDisposition,
  generateStoragePath,
  validateUploadedFile,
} from "../utils/fileSecurity.js";

/**
 * Factory creating document controllers backed by the configured storage service.
 */
export const createDocumentController = (
  storageService = defaultStorageService
) => {
  /**
   * POST /api/documents/upload
   * Validates uploaded file content, uploads to private Supabase bucket,
   * stores metadata in MongoDB, and cleans up the object if metadata save fails.
   */
  const uploadDocument = async (req, res) => {
    const validation = validateUploadedFile(req.file);
    if (!validation.valid) {
      return res.status(validation.status || 400).json({
        success: false,
        message: validation.message,
      });
    }

    const storagePath = generateStoragePath(req.user.id, validation.mimeType);

    try {
      await storageService.uploadPrivateObject({
        storagePath,
        buffer: req.file.buffer,
        contentType: validation.mimeType,
      });
    } catch {
      console.error("Private storage upload failed for document.");
      return res.status(502).json({
        success: false,
        message: "Failed to upload document to storage.",
      });
    }

    try {
      const document = await Document.create({
        ownerId: req.user._id,
        originalFilename: validation.sanitizedFilename,
        storagePath,
        mimeType: validation.mimeType,
        size: validation.size,
      });

      return res.status(201).json({
        success: true,
        message: "Document uploaded successfully.",
        data: {
          document,
        },
      });
    } catch {
      console.error("Document metadata creation failed; cleaning up object.");
      try {
        await storageService.deletePrivateObject(storagePath);
      } catch {
        console.error("Failed to clean up orphaned storage object.");
      }

      return res.status(500).json({
        success: false,
        message: "Failed to save document metadata.",
      });
    }
  };

  /**
   * GET /api/documents
   * Lists only documents owned by the currently authenticated user.
   */
  const listDocuments = async (req, res, next) => {
    try {
      const documents = await Document.find({ ownerId: req.user._id }).sort({
        createdAt: -1,
      });

      return res.status(200).json({
        success: true,
        data: {
          documents,
        },
      });
    } catch (error) {
      return next(error);
    }
  };

  /**
   * Shared authorized handler for viewing (inline) and downloading (attachment)
   * private documents via backend streaming/buffering.
   * Grants access to the document owner or a recipient with an active Share
   * matching the requested permission ('view' or 'download').
   */
  const serveAuthorizedDocument = async (req, res, { disposition }) => {
    const { id } = req.params;

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({
        success: false,
        message: "Document not found.",
      });
    }

    let doc;
    try {
      // Explicitly select storagePath since the Document schema sets select: false
      doc = await Document.findById(id).select("+storagePath");
    } catch {
      return res.status(500).json({
        success: false,
        message: "Failed to retrieve document.",
      });
    }

    if (!doc) {
      return res.status(404).json({
        success: false,
        message: "Document not found.",
      });
    }

    const isOwner = doc.ownerId.toString() === req.user.id;

    if (!isOwner) {
      let activeShare;
      try {
        activeShare = await Share.findOne({
          documentId: doc._id,
          recipientId: req.user._id,
          revokedAt: null,
        });
      } catch {
        return res.status(500).json({
          success: false,
          message: "Failed to verify document access.",
        });
      }

      if (!activeShare) {
        return res.status(403).json({
          success: false,
          message: "Access denied.",
        });
      }

      if (disposition === "attachment" && activeShare.permission !== "download") {
        return res.status(403).json({
          success: false,
          message: "Download permission required.",
        });
      }
    }

    let fileBuffer;
    try {
      fileBuffer = await storageService.downloadPrivateObject(doc.storagePath);
    } catch {
      console.error("Private storage download failed for document.");
      return res.status(502).json({
        success: false,
        message: "Failed to retrieve document from storage.",
      });
    }

    const contentType =
      doc.mimeType === "text/plain"
        ? "text/plain; charset=utf-8"
        : doc.mimeType;

    // PDFs may contain embedded JavaScript/actions and built-in PDF viewers
    // are incompatible with CSP sandbox; prefer attachment delivery for PDFs.
    const effectiveDisposition =
      doc.mimeType === "application/pdf" ? "attachment" : disposition;

    const cspHeader =
      doc.mimeType === "text/plain" || doc.mimeType === "application/pdf"
        ? "default-src 'none'; frame-ancestors 'none'; sandbox"
        : "default-src 'none'; frame-ancestors 'none'";

    res.set({
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Content-Security-Policy": cspHeader,
      "Content-Type": contentType,
      "Content-Disposition": buildContentDisposition(
        effectiveDisposition,
        doc.originalFilename
      ),
      "Content-Length": String(fileBuffer.length),
    });

    return res.status(200).send(fileBuffer);
  };

  const viewDocument = (req, res) =>
    serveAuthorizedDocument(req, res, { disposition: "inline" });

  const downloadDocument = (req, res) =>
    serveAuthorizedDocument(req, res, { disposition: "attachment" });

  return {
    uploadDocument,
    listDocuments,
    viewDocument,
    downloadDocument,
  };
};
