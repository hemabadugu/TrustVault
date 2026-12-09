import crypto from "node:crypto";
import mongoose from "mongoose";
import {
  GENESIS_PREVIOUS_HASH,
  resolveAuditHmacSecret,
} from "../config/audit.js";
import AuditLog from "../models/AuditLog.js";

const MAX_WRITE_RETRIES = 5;
const MAX_METADATA_STRING_LENGTH = 200;

const FORBIDDEN_METADATA_KEYS = new Set([
  "password",
  "passwordhash",
  "secret",
  "token",
  "csrftoken",
  "x-csrf-token",
  "sessionid",
  "sid",
  "cookie",
  "cookies",
  "authorization",
  "storagepath",
  "supabaseurl",
  "servicerolekey",
  "buffer",
  "file",
  "content",
]);

const scrubMetadataString = (value) =>
  value
    .slice(0, MAX_METADATA_STRING_LENGTH)
    .replace(/https?:\/\/[^\s"']+/gi, "[REDACTED_URL]")
    .replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+/g, "[REDACTED_TOKEN]")
    .replace(/sb_(?:secret|publishable)_[A-Za-z0-9_-]+/g, "[REDACTED_KEY]")
    .replace(/[\r\n]+/g, " ")
    .trim();

/**
 * Strips forbidden secret/credential/path keys and scrubs string values
 * so audit metadata never captures sensitive information.
 */
export const sanitizeAuditMetadata = (input) => {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return {};
  }

  const clean = {};
  for (const [key, value] of Object.entries(input)) {
    if (FORBIDDEN_METADATA_KEYS.has(key.toLowerCase())) {
      continue;
    }

    if (value === null || typeof value === "boolean" || typeof value === "number") {
      if (typeof value === "number" && !Number.isFinite(value)) continue;
      clean[key] = value;
    } else if (typeof value === "string") {
      clean[key] = scrubMetadataString(value);
    } else if (value instanceof mongoose.Types.ObjectId) {
      clean[key] = value.toString();
    } else if (typeof value === "object" && !Array.isArray(value)) {
      clean[key] = sanitizeAuditMetadata(value);
    }
  }

  return clean;
};

const sortCanonicalValue = (value) => {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(sortCanonicalValue);
  }
  const sorted = {};
  for (const key of Object.keys(value).sort()) {
    if (value[key] !== undefined) {
      sorted[key] = sortCanonicalValue(value[key]);
    }
  }
  return sorted;
};

/**
 * Produces a deterministic canonical JSON representation of an audit record
 * for HMAC-SHA256 integrity hashing and verification.
 */
export const buildCanonicalAuditPayload = (record) => {
  const normalizeId = (val) => (val ? val.toString() : null);
  const normalizeDate = (val) =>
    val instanceof Date ? val.toISOString() : new Date(val).toISOString();

  return JSON.stringify({
    action: record.action,
    actorUserId: normalizeId(record.actorUserId),
    documentId: normalizeId(record.documentId),
    documentOwnerId: normalizeId(record.documentOwnerId),
    metadata: sortCanonicalValue(record.metadata || {}),
    previousHash: record.previousHash,
    sequence: Number(record.sequence),
    targetUserId: normalizeId(record.targetUserId),
    timestamp: normalizeDate(record.timestamp),
  });
};

/**
 * Computes the SHA-256 HMAC digest for an audit record using AUDIT_HMAC_SECRET.
 */
export const computeAuditHmac = (record, hmacSecret) => {
  const canonical = buildCanonicalAuditPayload(record);
  return crypto
    .createHmac("sha256", hmacSecret)
    .update(canonical, "utf8")
    .digest("hex");
};

const isTransientConflictError = (error) => {
  if (!error) return false;
  if (error.code === 11000 || error.code === 112) return true;
  if (
    typeof error.hasErrorLabel === "function" &&
    (error.hasErrorLabel("TransientTransactionError") ||
      error.hasErrorLabel("UnknownTransactionCommitResult"))
  ) {
    return true;
  }
  if (
    Array.isArray(error.errorLabels) &&
    (error.errorLabels.includes("TransientTransactionError") ||
      error.errorLabels.includes("UnknownTransactionCommitResult"))
  ) {
    return true;
  }
  return false;
};

/**
 * Default MongoDB-backed audit persistence adapter using multi-document
 * transactions for atomic read-latest -> append-next operations.
 */
export const createMongoAuditStore = () => ({
  async appendInTransaction(buildNextRecord) {
    const session = await mongoose.startSession();
    try {
      let createdRecord;
      await session.withTransaction(async () => {
        let latest = await AuditLog.findOne({})
          .sort({ sequence: -1 })
          .session(session);

        if (!latest) {
          const genesisDraft = buildNextRecord(null, true);
          const [createdGenesis] = await AuditLog.create([genesisDraft], {
            session,
          });
          latest = createdGenesis;
        }

        const nextDraft = buildNextRecord(latest, false);
        const [created] = await AuditLog.create([nextDraft], { session });
        createdRecord = created;
      });
      return createdRecord;
    } finally {
      await session.endSession();
    }
  },

  async findRecords({ filter = {}, page = 1, limit = 20 }) {
    const skip = (page - 1) * limit;
    const [records, total] = await Promise.all([
      AuditLog.find(filter)
        .sort({ sequence: -1 })
        .skip(skip)
        .limit(limit),
      AuditLog.countDocuments(filter),
    ]);
    return { records, total };
  },

  async findAllOrdered() {
    return AuditLog.find({}).sort({ sequence: 1 });
  },
});

/**
 * Builds the tamper-evident Audit Service with global sequence ordering,
 * SHA-256 HMAC chaining, genesis record creation, in-process serialization,
 * and transaction write-conflict retries.
 */
export const createAuditService = ({
  hmacSecret = process.env.AUDIT_HMAC_SECRET,
  store = createMongoAuditStore(),
} = {}) => {
  const validHmacSecret = resolveAuditHmacSecret(hmacSecret);

  // Serialize writes within this Node process to prevent local sequence races
  let writeQueue = Promise.resolve();

  const buildGenesisRecord = () => {
    const base = {
      sequence: 0,
      actorUserId: null,
      action: "GENESIS",
      documentId: null,
      documentOwnerId: null,
      targetUserId: null,
      timestamp: new Date(),
      metadata: { note: "TrustVault audit chain genesis" },
      previousHash: GENESIS_PREVIOUS_HASH,
    };
    return {
      ...base,
      hash: computeAuditHmac(base, validHmacSecret),
    };
  };

  const buildEventRecord = (previousRecord, eventInput) => {
    const base = {
      sequence: previousRecord.sequence + 1,
      actorUserId: eventInput.actorUserId ?? null,
      action: eventInput.action,
      documentId: eventInput.documentId ?? null,
      documentOwnerId: eventInput.documentOwnerId ?? null,
      targetUserId: eventInput.targetUserId ?? null,
      timestamp: new Date(),
      metadata: sanitizeAuditMetadata(eventInput.metadata),
      previousHash: previousRecord.hash,
    };
    return {
      ...base,
      hash: computeAuditHmac(base, validHmacSecret),
    };
  };

  const appendWithRetry = async (eventInput) => {
    let lastError;

    for (let attempt = 0; attempt < MAX_WRITE_RETRIES; attempt += 1) {
      try {
        return await store.appendInTransaction((previousRecord, isGenesis) =>
          isGenesis
            ? buildGenesisRecord()
            : buildEventRecord(previousRecord, eventInput)
        );
      } catch (error) {
        lastError = error;
        if (!isTransientConflictError(error) || attempt === MAX_WRITE_RETRIES - 1) {
          throw error;
        }
      }
    }

    throw lastError;
  };

  /**
   * Appends a tamper-evident audit event. Never silently swallows failures.
   */
  const recordEvent = (eventInput) => {
    const operation = writeQueue.then(() => appendWithRetry(eventInput));
    // Keep queue alive for subsequent requests even if one write fails
    writeQueue = operation.catch(() => {});
    return operation;
  };

  /**
   * Queries audit records scoped by caller permissions and validated pagination.
   */
  const queryEvents = async ({ filter, page, limit }) =>
    store.findRecords({ filter, page, limit });

  /**
   * Verifies the entire audit hash chain from genesis (sequence 0) onward.
   * Detects modified records, missing/deleted records, duplicate sequences,
   * and reordered records.
   */
  const verifyChain = async () => {
    const records = await store.findAllOrdered();

    if (records.length === 0) {
      return {
        valid: true,
        checkedCount: 0,
        latestSequence: null,
        issues: [],
      };
    }

    const issues = [];

    for (let i = 0; i < records.length; i += 1) {
      const record = records[i];
      const expectedSequence = i;

      if (i === 0) {
        if (record.sequence !== 0 || record.action !== "GENESIS") {
          issues.push({
            sequence: record.sequence,
            reason: "MISSING_GENESIS",
          });
        }
        if (record.previousHash !== GENESIS_PREVIOUS_HASH) {
          issues.push({
            sequence: record.sequence,
            reason: "INVALID_GENESIS_PREVIOUS_HASH",
          });
        }
      } else {
        const prev = records[i - 1];
        if (record.sequence === prev.sequence) {
          issues.push({
            sequence: record.sequence,
            reason: "DUPLICATE_SEQUENCE",
          });
        } else if (record.sequence !== prev.sequence + 1) {
          issues.push({
            sequence: record.sequence,
            expectedSequence,
            reason: "SEQUENCE_GAP",
          });
        }

        if (record.previousHash !== prev.hash) {
          issues.push({
            sequence: record.sequence,
            reason: "PREVIOUS_HASH_MISMATCH",
          });
        }

        if (new Date(record.timestamp).getTime() < new Date(prev.timestamp).getTime()) {
          issues.push({
            sequence: record.sequence,
            reason: "TIMESTAMP_OUT_OF_ORDER",
          });
        }
      }

      const recomputedHash = computeAuditHmac(record, validHmacSecret);
      const actualBuf = Buffer.from(String(record.hash || ""), "hex");
      const expectedBuf = Buffer.from(recomputedHash, "hex");

      if (
        actualBuf.length !== expectedBuf.length ||
        !crypto.timingSafeEqual(actualBuf, expectedBuf)
      ) {
        issues.push({
          sequence: record.sequence,
          reason: "HMAC_MISMATCH",
        });
      }
    }

    return {
      valid: issues.length === 0,
      checkedCount: records.length,
      latestSequence: records[records.length - 1].sequence,
      issues,
    };
  };

  return {
    recordEvent,
    queryEvents,
    verifyChain,
  };
};
