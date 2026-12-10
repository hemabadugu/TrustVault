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
 * Factory creating document controllers backed by the configured storage and audit services.
 */
export const createDocumentController = (
  storageService = defaultStorageService,
  auditService
) => {
  /**
   * POST /api/documents/upload
   * Validates uploaded file content, uploads to private Supabase bucket,
   * stores metadata in MongoDB, records DOCUMENT_UPLOAD audit event, and cleans up
   * both DB metadata and storage object if persistence or auditing fails.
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

    let document = null;
    try {
      document = await Document.create({
        ownerId: req.user._id,
        originalFilename: validation.sanitizedFilename,
        storagePath,
        mimeType: validation.mimeType,
        size: validation.size,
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

    try {
      await auditService.recordEvent({
        action: "DOCUMENT_UPLOAD",
        actorUserId: req.user._id,
        documentId: document._id,
        documentOwnerId: req.user._id,
        metadata: {
          mimeType: validation.mimeType,
          size: validation.size,
        },
      });
    } catch {
      console.error("Audit failure during document upload; rolling back.");
      try {
        await Document.deleteOne({ _id: document._id });
      } catch {
        console.error("Failed to roll back document metadata after audit failure.");
      }
      try {
        await storageService.deletePrivateObject(storagePath);
      } catch {
        console.error("Failed to clean up storage object after audit failure.");
      }

      return res.status(500).json({
        success: false,
        message: "Document upload could not be audited.",
      });
    }

    return res.status(201).json({
      success: true,
      message: "Document uploaded successfully.",
      data: {
        document,
      },
    });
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
   * GET /api/documents/shared
   * Lists only active (non-revoked) documents shared with the currently
   * authenticated recipient, including safe document metadata and owner info.
   */
  const listSharedDocuments = async (req, res, next) => {
    try {
      const shares = await Share.find({
        recipientId: req.user._id,
        revokedAt: null,
      })
        .sort({ createdAt: -1 })
        .populate([
          {
            path: "documentId",
            select: "originalFilename mimeType size createdAt",
          },
          {
            path: "ownerId",
            select: "name email",
          },
        ]);

      const documents = shares
        .filter(
          (share) =>
            share &&
            share.revokedAt === null &&
            share.documentId &&
            share.documentId._id &&
            share.ownerId &&
            share.ownerId._id
        )
        .map((share) => ({
          shareId: share._id.toString(),
          permission: share.permission,
          createdAt: share.createdAt,
          document: {
            id: share.documentId._id.toString(),
            originalFilename: share.documentId.originalFilename,
            mimeType: share.documentId.mimeType,
            size: share.documentId.size,
            createdAt: share.documentId.createdAt,
          },
          owner: {
            name: share.ownerId.name,
            email: share.ownerId.email,
          },
        }));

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
    let activeShare = null;

    if (!isOwner) {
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
        try {
          await auditService.recordEvent({
            action: "ACCESS_DENIED",
            actorUserId: req.user._id,
            documentId: doc._id,
            documentOwnerId: doc.ownerId,
            metadata: {
              reason: "not_shared_or_revoked",
              attemptedAction:
                disposition === "attachment"
                  ? "DOCUMENT_DOWNLOAD"
                  : "DOCUMENT_VIEW",
            },
          });
        } catch {
          return res.status(500).json({
            success: false,
            message: "Access verification could not be audited.",
          });
        }

        return res.status(403).json({
          success: false,
          message: "Access denied.",
        });
      }

      if (disposition === "attachment" && activeShare.permission !== "download") {
        try {
          await auditService.recordEvent({
            action: "ACCESS_DENIED",
            actorUserId: req.user._id,
            documentId: doc._id,
            documentOwnerId: doc.ownerId,
            metadata: {
              reason: "download_permission_required",
              attemptedAction: "DOCUMENT_DOWNLOAD",
            },
          });
        } catch {
          return res.status(500).json({
            success: false,
            message: "Access verification could not be audited.",
          });
        }

        return res.status(403).json({
          success: false,
          message: "Download permission required.",
        });
      }

      if (doc.mimeType === "application/pdf" && activeShare.permission !== "download") {
        try {
          await auditService.recordEvent({
            action: "ACCESS_DENIED",
            actorUserId: req.user._id,
            documentId: doc._id,
            documentOwnerId: doc.ownerId,
            metadata: {
              reason: "pdf_requires_download_permission",
              attemptedAction: "DOCUMENT_VIEW",
            },
          });
        } catch {
          return res.status(500).json({
            success: false,
            message: "Access verification could not be audited.",
          });
        }

        return res.status(403).json({
          success: false,
          message:
            "PDF preview requires download permission. Ask the document owner to grant download access.",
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

    try {
      await auditService.recordEvent({
        action:
          disposition === "attachment" ? "DOCUMENT_DOWNLOAD" : "DOCUMENT_VIEW",
        actorUserId: req.user._id,
        documentId: doc._id,
        documentOwnerId: doc.ownerId,
        metadata: {
          mimeType: doc.mimeType,
          size: doc.size,
          accessRole: isOwner ? "owner" : activeShare.permission,
        },
      });
    } catch {
      console.error("Audit failure during document access.");
      return res.status(500).json({
        success: false,
        message: "Document access could not be audited.",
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
    listSharedDocuments,
    viewDocument,
    downloadDocument,
  };
};
