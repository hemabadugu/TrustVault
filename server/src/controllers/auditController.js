import mongoose from "mongoose";
import { matchedData } from "express-validator";
import Document from "../models/Document.js";
import User from "../models/User.js";

const buildOwnerAuditScope = (userObjectId) => ({
  $or: [
    { documentOwnerId: userObjectId },
    {
      documentId: null,
      documentOwnerId: null,
      actorUserId: userObjectId,
    },
  ],
});

const serializeAuditRecord = (record) =>
  typeof record?.toJSON === "function" ? record.toJSON() : { ...record };

/**
 * Resolves safe display details (actor name/email and document filename) strictly
 * for records already scoped to the authenticated user's own account/documents.
 */
const enrichScopedAuditRecords = async (records) => {
  const userCache = new Map();
  const docCache = new Map();

  const resolveUser = async (userId) => {
    if (!userId) return null;
    const key = userId.toString();
    if (userCache.has(key)) return userCache.get(key);

    let safeUser = null;
    try {
      const found = await User.findById(key);
      if (found) {
        safeUser = {
          id: found._id ? found._id.toString() : key,
          name: found.name,
          email: found.email,
        };
      }
    } catch {
      safeUser = null;
    }
    userCache.set(key, safeUser);
    return safeUser;
  };

  const resolveDocument = async (documentId) => {
    if (!documentId) return null;
    const key = documentId.toString();
    if (docCache.has(key)) return docCache.get(key);

    let safeDoc = null;
    try {
      const found = await Document.findById(key);
      if (found) {
        safeDoc = {
          id: found._id ? found._id.toString() : key,
          originalFilename: found.originalFilename,
        };
      }
    } catch {
      safeDoc = null;
    }
    docCache.set(key, safeDoc);
    return safeDoc;
  };

  return Promise.all(
    records.map(async (raw) => {
      const record = serializeAuditRecord(raw);
      const [actor, document] = await Promise.all([
        resolveUser(record.actorUserId),
        resolveDocument(record.documentId),
      ]);
      return {
        ...record,
        ...(actor ? { actor } : {}),
        ...(document ? { document } : {}),
      };
    })
  );
};

/**
 * Factory creating read-only Audit API controllers backed by auditService.
 * Every authenticated user has equal privileges and sees only audit records
 * for documents they own and their own account-level events.
 * Clients can never create, modify, or delete audit entries through HTTP routes.
 */
export const createAuditController = (auditService) => {
  /**
   * GET /api/audit
   * Lists audit records strictly scoped to documents owned by the caller
   * plus the caller's own account-level events (register, login, logout, own denials).
   */
  const listAuditLogs = async (req, res, next) => {
    try {
      const validated = matchedData(req, {
        locations: ["query"],
        onlyValidData: true,
      });

      const page = validated.page || 1;
      const limit = validated.limit || 20;

      const baseFilter = {};

      if (validated.action) {
        baseFilter.action = validated.action;
      }

      if (validated.documentId) {
        baseFilter.documentId = new mongoose.Types.ObjectId(validated.documentId);
      }

      if (validated.actorUserId) {
        baseFilter.actorUserId = new mongoose.Types.ObjectId(validated.actorUserId);
      }

      const ownerScope = buildOwnerAuditScope(req.user._id);
      const filter =
        Object.keys(baseFilter).length > 0
          ? { $and: [baseFilter, ownerScope] }
          : ownerScope;

      const { records, total } = await auditService.queryEvents({
        filter,
        page,
        limit,
      });

      const enrichedRecords = await enrichScopedAuditRecords(records);

      return res.status(200).json({
        success: true,
        data: {
          records: enrichedRecords,
          pagination: {
            page,
            limit,
            total,
            totalPages: Math.ceil(total / limit) || 1,
          },
        },
      });
    } catch (error) {
      return next(error);
    }
  };

  /**
   * GET /api/audit/verify
   * Safe authenticated audit integrity verification.
   * Verifies the full tamper-evident HMAC hash chain server-side without exposing
   * other users' audit records, counts, IDs, or sequence numbers.
   */
  const verifyAuditChain = async (req, res, next) => {
    try {
      const ownerScope = buildOwnerAuditScope(req.user._id);

      const [fullVerification, ownQuery] = await Promise.all([
        auditService.verifyChain(),
        auditService.queryEvents({
          filter: ownerScope,
          page: 1,
          limit: 1000,
        }),
      ]);

      const ownSequences = new Set(ownQuery.records.map((rec) => rec.sequence));
      const ownIssues = fullVerification.issues
        .filter((issue) => ownSequences.has(issue.sequence))
        .map((issue) => ({
          sequence: issue.sequence,
          reason: issue.reason,
        }));

      const hasExternalViolation =
        !fullVerification.valid &&
        ownIssues.length < fullVerification.issues.length;

      const safeIssues = hasExternalViolation
        ? [
            ...ownIssues,
            {
              sequence: null,
              reason: "CHAIN_INTEGRITY_VIOLATION",
            },
          ]
        : ownIssues;

      return res.status(200).json({
        success: true,
        data: {
          valid: fullVerification.valid,
          checkedCount: ownQuery.total,
          verifiedAt: new Date().toISOString(),
          issues: safeIssues,
        },
      });
    } catch (error) {
      return next(error);
    }
  };

  return {
    listAuditLogs,
    verifyAuditChain,
  };
};
