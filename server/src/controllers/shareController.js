import mongoose from "mongoose";
import { matchedData } from "express-validator";
import Document from "../models/Document.js";
import Share from "../models/Share.js";
import User from "../models/User.js";

export const createShareController = (auditService) => {
  /**
   * Loads a document and enforces ownership, auditing unauthorized attempts.
   * Never selects storagePath or exposes internal storage locations.
   */
  const findOwnedDocument = async (
    documentId,
    currentUser,
    attemptedOperation
  ) => {
    if (!mongoose.Types.ObjectId.isValid(documentId)) {
      return { status: 404, message: "Document not found." };
    }

    const doc = await Document.findById(documentId);
    if (!doc) {
      return { status: 404, message: "Document not found." };
    }

    if (doc.ownerId.toString() !== currentUser.id) {
      try {
        await auditService.recordEvent({
          action: "ACCESS_DENIED",
          actorUserId: currentUser._id,
          documentId: doc._id,
          documentOwnerId: doc.ownerId,
          metadata: {
            reason: "not_document_owner",
            attemptedOperation,
          },
        });
      } catch {
        return {
          status: 500,
          message: "Access verification could not be audited.",
        };
      }

      return { status: 403, message: "Access denied." };
    }

    return { doc };
  };

  /**
   * POST /api/documents/:id/shares
   * Shares an owned document with an existing user by email with 'view' or 'download' permission.
   */
  const createShare = async (req, res, next) => {
    try {
      const ownership = await findOwnedDocument(
        req.params.id,
        req.user,
        "SHARE_CREATE"
      );
      if (!ownership.doc) {
        return res.status(ownership.status).json({
          success: false,
          message: ownership.message,
        });
      }

      const { doc } = ownership;
      const { email, permission } = matchedData(req, {
        locations: ["body"],
        onlyValidData: true,
      });

      const recipient = await User.findOne({ email });
      if (!recipient) {
        return res.status(404).json({
          success: false,
          message: "Recipient user not found.",
        });
      }

      if (recipient._id.toString() === req.user.id) {
        return res.status(400).json({
          success: false,
          message: "You cannot share a document with yourself.",
        });
      }

      const existingActiveShare = await Share.findOne({
        documentId: doc._id,
        recipientId: recipient._id,
        revokedAt: null,
      });

      if (existingActiveShare) {
        return res.status(409).json({
          success: false,
          message: "This document is already actively shared with that user.",
        });
      }

      const share = await Share.create({
        documentId: doc._id,
        ownerId: req.user._id,
        recipientId: recipient._id,
        permission,
        revokedAt: null,
      });

      try {
        await auditService.recordEvent({
          action: "SHARE_CREATE",
          actorUserId: req.user._id,
          documentId: doc._id,
          documentOwnerId: doc.ownerId,
          targetUserId: recipient._id,
          metadata: {
            permission,
            shareId: share._id.toString(),
          },
        });
      } catch {
        console.error("Audit failure during share creation; rolling back.");
        try {
          await Share.deleteOne({ _id: share._id });
        } catch {
          console.error("Failed to roll back share after audit failure.");
        }
        return res.status(500).json({
          success: false,
          message: "Share creation could not be audited.",
        });
      }

      const safeShare = share.toJSON();
      safeShare.recipient = {
        id: recipient._id.toString(),
        name: recipient.name,
        email: recipient.email,
      };

      return res.status(201).json({
        success: true,
        message: "Document shared successfully.",
        data: {
          share: safeShare,
        },
      });
    } catch (error) {
      if (error?.code === 11000) {
        return res.status(409).json({
          success: false,
          message: "This document is already actively shared with that user.",
        });
      }

      return next(error);
    }
  };

  /**
   * GET /api/documents/:id/shares
   * Lists shares for a document owned by the current user.
   * Defaults to active shares (`revokedAt: null`); pass `?includeRevoked=true`
   * to view both active and revoked shares.
   */
  const listDocumentShares = async (req, res, next) => {
    try {
      const ownership = await findOwnedDocument(
        req.params.id,
        req.user,
        "SHARE_LIST"
      );
      if (!ownership.doc) {
        return res.status(ownership.status).json({
          success: false,
          message: ownership.message,
        });
      }

      const includeRevoked =
        req.query?.includeRevoked === "true" ||
        req.query?.includeRevoked === "1";

      const filter = {
        documentId: ownership.doc._id,
        ownerId: req.user._id,
      };
      if (!includeRevoked) {
        filter.revokedAt = null;
      }

      const shares = await Share.find(filter)
        .sort({ createdAt: -1 })
        .populate("recipientId", "name email");

      return res.status(200).json({
        success: true,
        data: {
          shares,
        },
      });
    } catch (error) {
      return next(error);
    }
  };

  /**
   * PATCH /api/documents/:id/shares/:shareId
   * Updates the permission ('view' or 'download') of an active share owned by the user.
   */
  const updateSharePermission = async (req, res, next) => {
    try {
      const ownership = await findOwnedDocument(
        req.params.id,
        req.user,
        "SHARE_UPDATE"
      );
      if (!ownership.doc) {
        return res.status(ownership.status).json({
          success: false,
          message: ownership.message,
        });
      }

      const { shareId } = req.params;
      if (!mongoose.Types.ObjectId.isValid(shareId)) {
        return res.status(404).json({
          success: false,
          message: "Share not found.",
        });
      }

      const share = await Share.findOne({
        _id: shareId,
        documentId: ownership.doc._id,
        ownerId: req.user._id,
      });

      if (!share) {
        return res.status(404).json({
          success: false,
          message: "Share not found.",
        });
      }

      if (share.revokedAt !== null) {
        return res.status(409).json({
          success: false,
          message: "Cannot update a revoked share.",
        });
      }

      const { permission } = matchedData(req, {
        locations: ["body"],
        onlyValidData: true,
      });

      const previousPermission = share.permission;
      share.permission = permission;
      await share.save();

      try {
        await auditService.recordEvent({
          action: "SHARE_UPDATE",
          actorUserId: req.user._id,
          documentId: ownership.doc._id,
          documentOwnerId: ownership.doc.ownerId,
          targetUserId: share.recipientId,
          metadata: {
            previousPermission,
            permission,
            shareId: share._id.toString(),
          },
        });
      } catch {
        console.error("Audit failure during share update; rolling back.");
        try {
          share.permission = previousPermission;
          await share.save();
        } catch {
          console.error("Failed to roll back share permission after audit failure.");
        }
        return res.status(500).json({
          success: false,
          message: "Share update could not be audited.",
        });
      }

      return res.status(200).json({
        success: true,
        message: "Share permission updated.",
        data: {
          share,
        },
      });
    } catch (error) {
      return next(error);
    }
  };

  /**
   * DELETE /api/documents/:id/shares/:shareId
   * Immediately revokes an active share for a document owned by the current user.
   */
  const revokeShare = async (req, res, next) => {
    try {
      const ownership = await findOwnedDocument(
        req.params.id,
        req.user,
        "SHARE_REVOKE"
      );
      if (!ownership.doc) {
        return res.status(ownership.status).json({
          success: false,
          message: ownership.message,
        });
      }

      const { shareId } = req.params;
      if (!mongoose.Types.ObjectId.isValid(shareId)) {
        return res.status(404).json({
          success: false,
          message: "Share not found.",
        });
      }

      const share = await Share.findOne({
        _id: shareId,
        documentId: ownership.doc._id,
        ownerId: req.user._id,
      });

      if (!share) {
        return res.status(404).json({
          success: false,
          message: "Share not found.",
        });
      }

      if (share.revokedAt !== null) {
        return res.status(409).json({
          success: false,
          message: "Share has already been revoked.",
        });
      }

      share.revokedAt = new Date();
      await share.save();

      try {
        await auditService.recordEvent({
          action: "SHARE_REVOKE",
          actorUserId: req.user._id,
          documentId: ownership.doc._id,
          documentOwnerId: ownership.doc.ownerId,
          targetUserId: share.recipientId,
          metadata: {
            permission: share.permission,
            shareId: share._id.toString(),
          },
        });
      } catch {
        console.error("Audit failure during share revocation; rolling back.");
        try {
          share.revokedAt = null;
          await share.save();
        } catch {
          console.error("Failed to roll back share revocation after audit failure.");
        }
        return res.status(500).json({
          success: false,
          message: "Share revocation could not be audited.",
        });
      }

      return res.status(200).json({
        success: true,
        message: "Share access revoked.",
        data: {
          share,
        },
      });
    } catch (error) {
      return next(error);
    }
  };

  return {
    createShare,
    listDocumentShares,
    updateSharePermission,
    revokeShare,
  };
};
