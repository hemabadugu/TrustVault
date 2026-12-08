import multer from "multer";
import {
  ALLOWED_MIME_TYPES,
  MAX_FILE_SIZE_BYTES,
} from "../utils/fileSecurity.js";

const allowedMimeSet = new Set(ALLOWED_MIME_TYPES);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_FILE_SIZE_BYTES,
    files: 1,
    fields: 5,
  },
  fileFilter: (_req, file, cb) => {
    const mime = typeof file?.mimetype === "string" ? file.mimetype.toLowerCase() : "";
    if (!allowedMimeSet.has(mime)) {
      const err = new Error(
        "Unsupported file type. Allowed types: PDF, PNG, JPEG, TXT, MP4, WebM."
      );
      err.code = "INVALID_FILE_TYPE";
      err.status = 400;
      return cb(err);
    }
    return cb(null, true);
  },
});

const singleFileMiddleware = upload.single("file");

const isMalformedMultipartError = (err) => {
  if (!err || typeof err !== "object") return false;
  if (err.status === 400 || err.statusCode === 400) return true;
  const msg = typeof err.message === "string" ? err.message : "";
  return /multipart|boundary|unexpected end of (form|multipart)|malformed/i.test(
    msg
  );
};

/**
 * Parses a single multipart file under the "file" field and maps Multer and
 * Busboy multipart parser errors to safe HTTP status codes without leaking internals.
 */
export const uploadSingleDocument = (req, res, next) => {
  singleFileMiddleware(req, res, (err) => {
    if (!err) {
      return next();
    }

    if (err instanceof multer.MulterError) {
      if (err.code === "LIMIT_FILE_SIZE") {
        return res.status(413).json({
          success: false,
          message: "File exceeds the maximum allowed size of 10 MB.",
        });
      }

      if (err.code === "LIMIT_FILE_COUNT" || err.code === "LIMIT_UNEXPECTED_FILE") {
        return res.status(400).json({
          success: false,
          message: "Upload a single file under the 'file' form field.",
        });
      }

      return res.status(400).json({
        success: false,
        message: "Invalid multipart file upload.",
      });
    }

    if (err.code === "INVALID_FILE_TYPE") {
      return res.status(400).json({
        success: false,
        message: err.message,
      });
    }

    if (isMalformedMultipartError(err)) {
      return res.status(400).json({
        success: false,
        message: "Malformed multipart upload request.",
      });
    }

    return next(err);
  });
};
