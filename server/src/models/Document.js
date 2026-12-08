import mongoose from "mongoose";
import { ALLOWED_MIME_TYPES, MAX_FILE_SIZE_BYTES } from "../utils/fileSecurity.js";

const sanitizeDocumentTransform = (_doc, ret) => {
  ret.id = ret._id ? ret._id.toString() : ret.id;
  delete ret._id;
  delete ret.__v;
  // Never expose internal storage object paths in serialized API responses
  delete ret.storagePath;
  return ret;
};

const documentSchema = new mongoose.Schema(
  {
    ownerId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: [true, "Owner ID is required"],
      index: true,
      immutable: true,
    },
    originalFilename: {
      type: String,
      required: [true, "Original filename is required"],
      trim: true,
      minlength: [1, "Filename cannot be empty"],
      maxlength: [255, "Filename cannot exceed 255 characters"],
    },
    storagePath: {
      type: String,
      required: [true, "Storage path is required"],
      unique: true,
      immutable: true,
      select: false,
    },
    mimeType: {
      type: String,
      required: [true, "MIME type is required"],
      enum: {
        values: ALLOWED_MIME_TYPES,
        message: "Unsupported document MIME type",
      },
    },
    size: {
      type: Number,
      required: [true, "File size is required"],
      min: [1, "File cannot be empty"],
      max: [
        MAX_FILE_SIZE_BYTES,
        `File size cannot exceed ${MAX_FILE_SIZE_BYTES} bytes`,
      ],
    },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    toJSON: {
      transform: sanitizeDocumentTransform,
    },
    toObject: {
      transform: sanitizeDocumentTransform,
    },
  }
);

documentSchema.index({ ownerId: 1, createdAt: -1 });

const Document = mongoose.model("Document", documentSchema);

export default Document;
