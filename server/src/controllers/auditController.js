import mongoose from "mongoose";
import { matchedData } from "express-validator";

/**
 * Factory creating read-only Audit API controllers backed by auditService.
 * Clients can never create, modify, or delete audit entries through HTTP routes.
 */
export const createAuditController = (auditService) => {
  /**
   * GET /api/audit
   * - Admins can view all audit records (with optional validated filters).
   * - Standard users can view audit records for documents they own as well as
   *   their own account-level events (register, login, logout, own denials).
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

      let filter = baseFilter;

      // Non-admin users are scoped to documents they own plus their own
      // account-level events (never other users' account events or GENESIS).
      if (req.user.role !== "admin") {
        const nonAdminScope = {
          $or: [
            { documentOwnerId: req.user._id },
            {
              documentId: null,
              documentOwnerId: null,
              actorUserId: req.user._id,
            },
          ],
        };

        filter =
          Object.keys(baseFilter).length > 0
            ? { $and: [baseFilter, nonAdminScope] }
            : nonAdminScope;
      }

      const { records, total } = await auditService.queryEvents({
        filter,
        page,
        limit,
      });

      return res.status(200).json({
        success: true,
        data: {
          records,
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
   * Admin-only full hash-chain integrity verification.
   */
  const verifyAuditChain = async (req, res, next) => {
    try {
      if (req.user.role !== "admin") {
        await auditService.recordEvent({
          action: "ACCESS_DENIED",
          actorUserId: req.user._id,
          metadata: {
            reason: "admin_role_required",
            resource: "/api/audit/verify",
          },
        });

        return res.status(403).json({
          success: false,
          message: "Admin privileges required.",
        });
      }

      const verification = await auditService.verifyChain();

      return res.status(200).json({
        success: true,
        data: verification,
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
