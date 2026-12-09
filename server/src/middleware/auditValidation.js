import { query } from "express-validator";
import { AUDIT_ACTIONS } from "../config/audit.js";
import { handleValidationErrors } from "./authValidation.js";

const ALLOWED_AUDIT_QUERY_PARAMS = new Set([
  "page",
  "limit",
  "action",
  "documentId",
  "actorUserId",
]);

export const rejectUnexpectedAuditQueryParams = (req, res, next) => {
  const unexpected = Object.keys(req.query || {}).filter(
    (key) => !ALLOWED_AUDIT_QUERY_PARAMS.has(key)
  );

  if (unexpected.length > 0) {
    return res.status(400).json({
      success: false,
      message: `Unexpected query parameter(s): ${unexpected.join(", ")}`,
    });
  }

  return next();
};

export const validateAuditQuery = [
  rejectUnexpectedAuditQueryParams,

  query("page")
    .optional()
    .isInt({ min: 1, max: 100000 })
    .withMessage("Page must be a positive integer")
    .toInt(),

  query("limit")
    .optional()
    .isInt({ min: 1, max: 100 })
    .withMessage("Limit must be an integer between 1 and 100")
    .toInt(),

  query("action")
    .optional()
    .isString()
    .withMessage("Action must be a string")
    .bail()
    .isIn(AUDIT_ACTIONS)
    .withMessage("Unsupported audit action filter"),

  query("documentId")
    .optional()
    .isMongoId()
    .withMessage("documentId must be a valid MongoDB ID"),

  query("actorUserId")
    .optional()
    .isMongoId()
    .withMessage("actorUserId must be a valid MongoDB ID"),

  handleValidationErrors,
];
