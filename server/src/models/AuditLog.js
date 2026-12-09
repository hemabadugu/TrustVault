import mongoose from "mongoose";
import { AUDIT_ACTIONS } from "../config/audit.js";

const sanitizeAuditTransform = (_doc, ret) => {
  ret.id = ret._id ? ret._id.toString() : ret.id;
  delete ret._id;
  delete ret.__v;

  for (const field of [
    "actorUserId",
    "documentId",
    "documentOwnerId",
    "targetUserId",
  ]) {
    if (ret[field] && ret[field].toString) {
      ret[field] = ret[field].toString();
    }
  }

  return ret;
};

const auditLogSchema = new mongoose.Schema(
  {
    sequence: {
      type: Number,
      required: [true, "Sequence number is required"],
      unique: true,
      min: [0, "Sequence number must be non-negative"],
      immutable: true,
    },
    actorUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
      immutable: true,
    },
    action: {
      type: String,
      required: [true, "Audit action is required"],
      enum: {
        values: AUDIT_ACTIONS,
        message: "Unsupported audit action",
      },
      immutable: true,
    },
    documentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Document",
      default: null,
      immutable: true,
    },
    documentOwnerId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
      immutable: true,
    },
    targetUserId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
      immutable: true,
    },
    timestamp: {
      type: Date,
      required: [true, "Timestamp is required"],
      immutable: true,
    },
    metadata: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
      immutable: true,
    },
    previousHash: {
      type: String,
      required: [true, "Previous hash is required"],
      immutable: true,
    },
    hash: {
      type: String,
      required: [true, "Integrity hash is required"],
      unique: true,
      immutable: true,
    },
  },
  {
    timestamps: false,
    toJSON: {
      transform: sanitizeAuditTransform,
    },
    toObject: {
      transform: sanitizeAuditTransform,
    },
  }
);

auditLogSchema.index({ documentOwnerId: 1, sequence: -1 });
auditLogSchema.index({ documentId: 1, sequence: -1 });
auditLogSchema.index({ actorUserId: 1, sequence: -1 });
auditLogSchema.index({ action: 1, sequence: -1 });

// Enforce append-only semantics at the Mongoose layer
const blockAuditMutation = function () {
  throw new Error(
    "Audit log records are append-only and cannot be modified or deleted."
  );
};

auditLogSchema.pre("save", function () {
  if (!this.isNew) {
    blockAuditMutation();
  }
});

for (const hook of [
  "updateOne",
  "updateMany",
  "findOneAndUpdate",
  "findByIdAndUpdate",
  "replaceOne",
  "findOneAndReplace",
  "deleteOne",
  "deleteMany",
  "findOneAndDelete",
  "findByIdAndDelete",
]) {
  auditLogSchema.pre(hook, blockAuditMutation);
}

const AuditLog = mongoose.model("AuditLog", auditLogSchema);

export default AuditLog;
