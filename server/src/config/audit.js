import { validateSecret } from "./session.js";

export const AUDIT_ACTIONS = [
  "GENESIS",
  "USER_REGISTER",
  "USER_LOGIN",
  "USER_LOGOUT",
  "DOCUMENT_UPLOAD",
  "DOCUMENT_VIEW",
  "DOCUMENT_DOWNLOAD",
  "SHARE_CREATE",
  "SHARE_UPDATE",
  "SHARE_REVOKE",
  "ACCESS_DENIED",
];

export const GENESIS_PREVIOUS_HASH = "0".repeat(64);

/**
 * Validates AUDIT_HMAC_SECRET independently from SESSION_SECRET.
 * Never logs or prints the secret value.
 */
export const resolveAuditHmacSecret = (
  secret = process.env.AUDIT_HMAC_SECRET
) => validateSecret(secret, "AUDIT_HMAC_SECRET");

export const validateAuditConfig = (env = process.env) =>
  resolveAuditHmacSecret(env.AUDIT_HMAC_SECRET);
