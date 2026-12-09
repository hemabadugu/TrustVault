import mongoose from "mongoose";

export const SHARE_PERMISSIONS = ["view", "download"];

const sanitizeShareTransform = (_doc, ret) => {
  ret.id = ret._id ? ret._id.toString() : ret.id;
  delete ret._id;
  delete ret.__v;

  // Normalize populated or unpopulated recipientId cleanly without leaking sensitive fields
  if (ret.recipientId && typeof ret.recipientId === "object" && ret.recipientId._id) {
    ret.recipient = {
      id: ret.recipientId._id.toString(),
      name: ret.recipientId.name,
      email: ret.recipientId.email,
    };
    ret.recipientId = ret.recipientId._id.toString();
  } else if (ret.recipientId) {
    ret.recipientId = ret.recipientId.toString();
  }

  if (ret.documentId && ret.documentId.toString) {
    ret.documentId = ret.documentId.toString();
  }
  if (ret.ownerId && ret.ownerId.toString) {
    ret.ownerId = ret.ownerId.toString();
  }

  return ret;
};

const shareSchema = new mongoose.Schema(
  {
    documentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Document",
      required: [true, "Document ID is required"],
      index: true,
      immutable: true,
    },
    ownerId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: [true, "Owner ID is required"],
      index: true,
      immutable: true,
    },
    recipientId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: [true, "Recipient ID is required"],
      index: true,
      immutable: true,
    },
    permission: {
      type: String,
      required: [true, "Permission is required"],
      enum: {
        values: SHARE_PERMISSIONS,
        message: "Permission must be either 'view' or 'download'",
      },
    },
    revokedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    toJSON: {
      transform: sanitizeShareTransform,
    },
    toObject: {
      transform: sanitizeShareTransform,
    },
  }
);

// Prevent duplicate active shares for the same document and recipient while
// keeping revoked historical records and allowing future re-sharing.
shareSchema.index(
  { documentId: 1, recipientId: 1 },
  {
    unique: true,
    partialFilterExpression: { revokedAt: null },
  }
);

shareSchema.index({ documentId: 1, ownerId: 1, revokedAt: 1, createdAt: -1 });
shareSchema.index({ recipientId: 1, revokedAt: 1, createdAt: -1 });

const Share = mongoose.model("Share", shareSchema);

export default Share;
