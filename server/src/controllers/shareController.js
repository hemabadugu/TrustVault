import mongoose from "mongoose";
import { matchedData } from "express-validator";
import Document from "../models/Document.js";
import Share from "../models/Share.js";
import User from "../models/User.js";

/**
 * Loads a document and enforces that the currently authenticated user is its owner.
 * Never selects storagePath or exposes internal storage locations.
 */
const findOwnedDocument = async (documentId, currentUserId) => {
  if (!mongoose.Types.ObjectId.isValid(documentId)) {
    return { status: 404, message: "Document not found." };
  }

  const doc = await Document.findById(documentId);
  if (!doc) {
    return { status: 404, message: "Document not found." };
  }

  if (doc.ownerId.toString() !== currentUserId) {
    return { status: 403, message: "Access denied." };
  }

  return { doc };
};

/**
 * POST /api/documents/:id/shares
 * Shares an owned document with an existing user by email with 'view' or 'download' permission.
 */
export const createShare = async (req, res, next) => {
  try {
    const ownership = await findOwnedDocument(req.params.id, req.user.id);
    if (ownership.error || !ownership.doc) {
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
 * Lists active shares for a document owned by the current user.
 */
export const listDocumentShares = async (req, res, next) => {
  try {
    const ownership = await findOwnedDocument(req.params.id, req.user.id);
    if (!ownership.doc) {
      return res.status(ownership.status).json({
        success: false,
        message: ownership.message,
      });
    }

    const shares = await Share.find({
      documentId: ownership.doc._id,
      ownerId: req.user._id,
      revokedAt: null,
    })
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
export const updateSharePermission = async (req, res, next) => {
  try {
    const ownership = await findOwnedDocument(req.params.id, req.user.id);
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

    share.permission = permission;
    await share.save();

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
export const revokeShare = async (req, res, next) => {
  try {
    const ownership = await findOwnedDocument(req.params.id, req.user.id);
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
