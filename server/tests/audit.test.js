import { jest } from "@jest/globals";
import bcrypt from "bcrypt";
import session from "express-session";
import mongoose from "mongoose";
import request from "supertest";
import { createApp, createInMemoryAuditStore } from "../src/app.js";
import { validateAuditConfig } from "../src/config/audit.js";
import {
  createAuditReadLimiter,
  createDocumentReadLimiter,
  createDocumentUploadLimiter,
  createLoginLimiter,
  createRegisterLimiter,
  createShareWriteLimiter,
} from "../src/middleware/rateLimiters.js";
import AuditLog from "../src/models/AuditLog.js";
import Document from "../src/models/Document.js";
import Share from "../src/models/Share.js";
import User from "../src/models/User.js";
import {
  computeAuditHmac,
  createAuditService,
  createMongoAuditStore,
  sanitizeAuditMetadata,
} from "../src/services/auditService.js";

const TEST_SESSION_SECRET =
  "a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246";
const TEST_CSRF_SECRET =
  "f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f00";
const TEST_AUDIT_HMAC_SECRET =
  "9c8b7a6f5e4d3c2b1a098f7e6d5c4b3a9c8b7a6f5e4d3c2b1a098f7e6d5c4b3a";

const SAMPLE_TXT_BYTES = Buffer.from(
  "TOP_SECRET_FILE_CONTENT_DO_NOT_AUDIT_BYTES",
  "utf8"
);

class InMemorySessionStore extends session.Store {
  constructor() {
    super();
    this.sessions = new Map();
  }

  get(sid, cb) {
    const raw = this.sessions.get(sid);
    cb(null, raw ? JSON.parse(raw) : null);
  }

  set(sid, sess, cb) {
    this.sessions.set(sid, JSON.stringify(sess));
    cb?.(null);
  }

  destroy(sid, cb) {
    this.sessions.delete(sid);
    cb?.(null);
  }
}

const loginAs = async (app, email, password) => {
  const agent = request.agent(app);
  const csrfRes = await agent.get("/api/auth/csrf-token");
  const preAuthCsrf = csrfRes.body.data.csrfToken;

  const loginRes = await agent
    .post("/api/auth/login")
    .set("x-csrf-token", preAuthCsrf)
    .send({ email, password });

  expect(loginRes.status).toBe(200);
  return {
    agent,
    csrfToken: loginRes.body.data.csrfToken,
  };
};

describe("Tamper-Evident Audit Logging System", () => {
  let userStore;
  let docStore;
  let shareStore;
  let objectBucket;
  let mockStorageService;
  let auditStore;
  let auditService;
  let sessionStore;
  let app;
  let aliceId;
  let bobId;
  let adminId;
  const userPassword = "CorrectHorseBatteryStaple!";

  beforeEach(async () => {
    userStore = new Map();
    docStore = new Map();
    shareStore = new Map();
    objectBucket = new Map();
    sessionStore = new InMemorySessionStore();

    aliceId = new mongoose.Types.ObjectId();
    bobId = new mongoose.Types.ObjectId();
    adminId = new mongoose.Types.ObjectId();

    const passwordHash = await bcrypt.hash(userPassword, 4);
    userStore.set("alice@example.com", {
      _id: aliceId,
      name: "Alice Owner",
      email: "alice@example.com",
      passwordHash,
      role: "user",
    });
    userStore.set("bob@example.com", {
      _id: bobId,
      name: "Bob Recipient",
      email: "bob@example.com",
      passwordHash,
      role: "user",
    });
    userStore.set("admin@example.com", {
      _id: adminId,
      name: "TrustVault Admin",
      email: "admin@example.com",
      passwordHash,
      role: "admin",
    });

    jest.spyOn(User, "exists").mockImplementation(async ({ email }) =>
      userStore.has(email) ? { _id: userStore.get(email)._id } : null
    );

    jest.spyOn(User, "create").mockImplementation(async (data) => {
      const doc = new User(data);
      await doc.validate();
      userStore.set(doc.email, {
        _id: doc._id,
        name: doc.name,
        email: doc.email,
        passwordHash: doc.passwordHash,
        role: doc.role,
      });
      return doc;
    });

    jest.spyOn(User, "deleteOne").mockImplementation(async ({ _id }) => {
      for (const [email, rec] of userStore.entries()) {
        if (rec._id.toString() === _id.toString()) {
          userStore.delete(email);
        }
      }
      return { deletedCount: 1 };
    });

    jest.spyOn(User, "findOne").mockImplementation(({ email }) => {
      const execute = async (fields) => {
        const rec = userStore.get(email);
        if (!rec) return null;
        if (fields === "+passwordHash") return { ...rec };
        const { passwordHash: _omitted, ...safe } = rec;
        return safe;
      };
      const promise = execute(undefined);
      promise.select = (fields) => execute(fields);
      return promise;
    });

    jest.spyOn(User, "findById").mockImplementation(async (id) => {
      const target = id?.toString();
      for (const rec of userStore.values()) {
        if (rec._id.toString() === target) {
          const { passwordHash: _omitted, ...safe } = rec;
          return safe;
        }
      }
      return null;
    });

    jest.spyOn(Document, "create").mockImplementation(async (data) => {
      const doc = new Document(data);
      await doc.validate();
      docStore.set(doc._id.toString(), doc);
      return doc;
    });

    jest.spyOn(Document, "deleteOne").mockImplementation(async ({ _id }) => {
      docStore.delete(_id.toString());
      return { deletedCount: 1 };
    });

    jest.spyOn(Document, "findById").mockImplementation((id) => {
      const execute = async (fields) => {
        const stored = docStore.get(id?.toString());
        if (!stored) return null;
        if (fields === "+storagePath") return stored;
        return {
          _id: stored._id,
          id: stored._id.toString(),
          ownerId: stored.ownerId,
          originalFilename: stored.originalFilename,
          mimeType: stored.mimeType,
          size: stored.size,
          createdAt: stored.createdAt,
        };
      };
      const promise = execute(undefined);
      promise.select = (fields) => execute(fields);
      return promise;
    });

    const attachShareSave = (doc) => {
      doc.save = async () => {
        await doc.validate();
        shareStore.set(doc._id.toString(), doc);
        return doc;
      };
      return doc;
    };

    jest.spyOn(Share, "create").mockImplementation(async (data) => {
      const share = attachShareSave(new Share(data));
      await share.validate();
      shareStore.set(share._id.toString(), share);
      return share;
    });

    jest.spyOn(Share, "deleteOne").mockImplementation(async ({ _id }) => {
      shareStore.delete(_id.toString());
      return { deletedCount: 1 };
    });

    jest.spyOn(Share, "findOne").mockImplementation(async (query = {}) => {
      for (const share of shareStore.values()) {
        if (query._id && share._id.toString() !== query._id.toString()) continue;
        if (
          query.documentId &&
          share.documentId.toString() !== query.documentId.toString()
        ) {
          continue;
        }
        if (
          query.ownerId &&
          share.ownerId.toString() !== query.ownerId.toString()
        ) {
          continue;
        }
        if (
          query.recipientId &&
          share.recipientId.toString() !== query.recipientId.toString()
        ) {
          continue;
        }
        if ("revokedAt" in query && share.revokedAt !== query.revokedAt) {
          continue;
        }
        return attachShareSave(share);
      }
      return null;
    });

    mockStorageService = {
      uploadPrivateObject: jest.fn(async ({ storagePath, buffer, contentType }) => {
        objectBucket.set(storagePath, { buffer, contentType });
      }),
      downloadPrivateObject: jest.fn(async (storagePath) => {
        const obj = objectBucket.get(storagePath);
        if (!obj) throw new Error("Object not found");
        return obj.buffer;
      }),
      deletePrivateObject: jest.fn(async (storagePath) => {
        objectBucket.delete(storagePath);
      }),
    };

    auditStore = createInMemoryAuditStore();
    auditService = createAuditService({
      hmacSecret: TEST_AUDIT_HMAC_SECRET,
      store: auditStore,
    });

    app = createApp({
      sessionStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      auditHmacSecret: TEST_AUDIT_HMAC_SECRET,
      isProduction: false,
      registerLimiter: createRegisterLimiter(),
      loginLimiter: createLoginLimiter(),
      documentUploadLimiter: createDocumentUploadLimiter(),
      documentReadLimiter: createDocumentReadLimiter(),
      shareWriteLimiter: createShareWriteLimiter(),
      auditReadLimiter: createAuditReadLimiter(),
      storageService: mockStorageService,
      auditService,
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("validates AUDIT_HMAC_SECRET independently and enforces AuditLog immutability", async () => {
    expect(() => validateAuditConfig({ AUDIT_HMAC_SECRET: "" })).toThrow(
      "AUDIT_HMAC_SECRET"
    );
    expect(() =>
      validateAuditConfig({ AUDIT_HMAC_SECRET: "too-short-secret" })
    ).toThrow("AUDIT_HMAC_SECRET");
    expect(() =>
      validateAuditConfig({
        AUDIT_HMAC_SECRET: "replace_with_a_long_random_audit_hmac_secret",
      })
    ).toThrow("AUDIT_HMAC_SECRET");

    expect(AuditLog.schema.path("sequence").options.unique).toBe(true);
    expect(AuditLog.schema.path("hash").options.unique).toBe(true);
    expect(AuditLog.schema.path("action").options.immutable).toBe(true);

    // Application code cannot update or delete AuditLog entries via Mongoose
    await expect(
      AuditLog.updateOne({ sequence: 1 }, { action: "USER_LOGIN" })
    ).rejects.toThrow("append-only");
    await expect(
      AuditLog.findOneAndUpdate({ sequence: 1 }, { action: "USER_LOGIN" })
    ).rejects.toThrow("append-only");
    await expect(AuditLog.deleteOne({ sequence: 1 })).rejects.toThrow(
      "append-only"
    );
    await expect(AuditLog.findOneAndDelete({ sequence: 1 })).rejects.toThrow(
      "append-only"
    );
  });

  test("records all required audit events with accurate actor, document, timestamp, chain links, and no sensitive leakage", async () => {
    // 1. Registration
    const regAgent = request.agent(app);
    const csrfReg = (await regAgent.get("/api/auth/csrf-token")).body.data
      .csrfToken;
    const regRes = await regAgent
      .post("/api/auth/register")
      .set("x-csrf-token", csrfReg)
      .send({
        name: "New User",
        email: "newuser@example.com",
        password: userPassword,
      });
    expect(regRes.status).toBe(201);

    // 2. Login (Alice & Bob)
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    // 3. Upload
    const uploadRes = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "audit-note.txt",
        contentType: "text/plain",
      });
    expect(uploadRes.status).toBe(201);
    const docId = uploadRes.body.data.document.id;

    // 4. Owner view & download
    expect((await alice.agent.get(`/api/documents/${docId}/view`)).status).toBe(
      200
    );
    expect(
      (await alice.agent.get(`/api/documents/${docId}/download`)).status
    ).toBe(200);

    // 5. Denied access (Bob before share)
    expect((await bob.agent.get(`/api/documents/${docId}/view`)).status).toBe(
      403
    );

    // 6. Share create (view), denied download, update to download, download, revoke, denied after revoke
    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect(shareRes.status).toBe(201);
    const shareId = shareRes.body.data.share.id;

    expect((await bob.agent.get(`/api/documents/${docId}/download`)).status).toBe(
      403
    );

    expect(
      (
        await alice.agent
          .patch(`/api/documents/${docId}/shares/${shareId}`)
          .set("x-csrf-token", alice.csrfToken)
          .send({ permission: "download" })
      ).status
    ).toBe(200);

    expect((await bob.agent.get(`/api/documents/${docId}/download`)).status).toBe(
      200
    );

    expect(
      (
        await alice.agent
          .delete(`/api/documents/${docId}/shares/${shareId}`)
          .set("x-csrf-token", alice.csrfToken)
      ).status
    ).toBe(200);

    expect((await bob.agent.get(`/api/documents/${docId}/view`)).status).toBe(
      403
    );

    // 7. Logout
    expect(
      (
        await bob.agent
          .post("/api/auth/logout")
          .set("x-csrf-token", bob.csrfToken)
      ).status
    ).toBe(200);

    const actions = auditStore.entries.map((e) => e.action);
    expect(actions).toEqual([
      "GENESIS",
      "USER_REGISTER",
      "USER_LOGIN",
      "USER_LOGIN",
      "DOCUMENT_UPLOAD",
      "DOCUMENT_VIEW",
      "DOCUMENT_DOWNLOAD",
      "ACCESS_DENIED",
      "SHARE_CREATE",
      "ACCESS_DENIED",
      "SHARE_UPDATE",
      "DOCUMENT_DOWNLOAD",
      "SHARE_REVOKE",
      "ACCESS_DENIED",
      "USER_LOGOUT",
    ]);

    // Verify chain links, server timestamps, and absence of secrets
    for (let i = 0; i < auditStore.entries.length; i += 1) {
      const entry = auditStore.entries[i];
      expect(entry.sequence).toBe(i);
      expect(entry.timestamp).toBeInstanceOf(Date);
      if (i > 0) {
        expect(entry.previousHash).toBe(auditStore.entries[i - 1].hash);
      }
    }

    const serialized = JSON.stringify(auditStore.entries);
    expect(serialized).not.toContain(userPassword);
    expect(serialized).not.toContain("TOP_SECRET_FILE_CONTENT_DO_NOT_AUDIT_BYTES");
    expect(serialized).not.toContain("storagePath");
    expect(serialized).not.toContain(TEST_SESSION_SECRET);
    expect(serialized).not.toContain(TEST_AUDIT_HMAC_SECRET);
    expect(serialized).not.toContain(alice.csrfToken);

    // Full server-side cryptographic chain verification covers all entries,
    // while GET /api/audit/verify scopes checkedCount strictly to the caller's own records.
    const fullCheck = await auditService.verifyChain();
    expect(fullCheck).toMatchObject({
      valid: true,
      checkedCount: auditStore.entries.length,
      issues: [],
    });

    const aliceAuditSummary = await alice.agent.get("/api/audit?limit=100");
    const verifyRes = await alice.agent.get("/api/audit/verify");
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.data).toMatchObject({
      valid: true,
      checkedCount: aliceAuditSummary.body.data.pagination.total,
      issues: [],
    });
    expect(verifyRes.body.data.checkedCount).toBeLessThan(
      auditStore.entries.length
    );
  });

  test("detects modified, deleted, reordered, and duplicate sequence records in chain verification", async () => {
    await auditService.recordEvent({
      action: "USER_LOGIN",
      actorUserId: aliceId,
    });
    await auditService.recordEvent({
      action: "DOCUMENT_UPLOAD",
      actorUserId: aliceId,
      documentId: new mongoose.Types.ObjectId(),
      documentOwnerId: aliceId,
      metadata: { size: 100 },
    });
    await auditService.recordEvent({
      action: "DOCUMENT_VIEW",
      actorUserId: aliceId,
      documentId: new mongoose.Types.ObjectId(),
      documentOwnerId: aliceId,
    });

    // Baseline passes
    expect((await auditService.verifyChain()).valid).toBe(true);

    // 1. Modified record detection (alter metadata directly in DB store)
    const snapshot = auditStore.entries.map((e) => e.toObject());
    auditStore.entries[2].metadata = { size: 999999 };
    const modCheck = await auditService.verifyChain();
    expect(modCheck.valid).toBe(false);
    expect(modCheck.issues.some((i) => i.reason === "HMAC_MISMATCH")).toBe(true);

    // Restore metadata
    auditStore.entries[2].metadata = snapshot[2].metadata;
    expect((await auditService.verifyChain()).valid).toBe(true);

    // 2. Deleted middle record detection
    const removed = auditStore.entries.splice(2, 1)[0];
    const delCheck = await auditService.verifyChain();
    expect(delCheck.valid).toBe(false);
    expect(delCheck.issues.some((i) => i.reason === "SEQUENCE_GAP")).toBe(true);
    expect(
      delCheck.issues.some((i) => i.reason === "PREVIOUS_HASH_MISMATCH")
    ).toBe(true);

    // Restore deleted record
    auditStore.entries.splice(2, 0, removed);
    expect((await auditService.verifyChain()).valid).toBe(true);

    // 3. Reordered records detection (swap sequences 1 and 2)
    const seq1 = auditStore.entries[1];
    const seq2 = auditStore.entries[2];
    seq1.sequence = 2;
    seq2.sequence = 1;
    const reorderCheck = await auditService.verifyChain();
    expect(reorderCheck.valid).toBe(false);
    expect(
      reorderCheck.issues.some((i) => i.reason === "HMAC_MISMATCH")
    ).toBe(true);

    // Restore sequences
    seq1.sequence = 1;
    seq2.sequence = 2;
    expect((await auditService.verifyChain()).valid).toBe(true);

    // 4. Duplicate sequence detection (and write rejection)
    await expect(
      auditStore.appendInTransaction(() => ({
        ...auditStore.entries[1].toObject(),
        _id: new mongoose.Types.ObjectId(),
        hash: "a".repeat(64),
      }))
    ).rejects.toThrow();

    auditStore.entries.push({ ...auditStore.entries[1].toObject() });
    const dupCheck = await auditService.verifyChain();
    expect(dupCheck.valid).toBe(false);
    expect(
      dupCheck.issues.some((i) => i.reason === "DUPLICATE_SEQUENCE")
    ).toBe(true);
  });

  test("handles concurrent audit writes safely without sequence forks or duplicates and retries transient MongoDB conflicts", async () => {
    const docId = new mongoose.Types.ObjectId();

    await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        auditService.recordEvent({
          action: "DOCUMENT_VIEW",
          actorUserId: aliceId,
          documentId: docId,
          documentOwnerId: aliceId,
          metadata: { attempt: idx },
        })
      )
    );

    expect(auditStore.entries).toHaveLength(11); // Genesis + 10 events
    expect(auditStore.entries.map((e) => e.sequence)).toEqual([
      0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    ]);
    expect((await auditService.verifyChain()).valid).toBe(true);

    // Simulate MongoDB WriteConflict (code 112) in createMongoAuditStore transaction
    const mockSession = {
      withTransaction: jest.fn(async (fn) => fn()),
      endSession: jest.fn(async () => {}),
    };
    jest.spyOn(mongoose, "startSession").mockResolvedValue(mockSession);

    const txEntries = [];
    jest.spyOn(AuditLog, "findOne").mockImplementation(() => ({
      sort: () => ({
        session: async () =>
          [...txEntries].sort((a, b) => b.sequence - a.sequence)[0] || null,
      }),
    }));

    let failFirstWrite = true;
    jest.spyOn(AuditLog, "create").mockImplementation(async ([draft]) => {
      if (failFirstWrite && draft.sequence === 1) {
        failFirstWrite = false;
        const conflict = new Error("WriteConflict");
        conflict.code = 112;
        conflict.errorLabels = ["TransientTransactionError"];
        throw conflict;
      }
      const created = new AuditLog(draft);
      txEntries.push(created);
      return [created];
    });

    const mongoAuditService = createAuditService({
      hmacSecret: TEST_AUDIT_HMAC_SECRET,
      store: createMongoAuditStore(),
    });

    const recorded = await mongoAuditService.recordEvent({
      action: "USER_LOGIN",
      actorUserId: aliceId,
    });
    expect(recorded.sequence).toBe(1);
    expect(mockSession.withTransaction).toHaveBeenCalledTimes(2);
    expect(mockSession.endSession).toHaveBeenCalledTimes(2);
  });

  test("enforces GET /api/audit owner isolation (no admin bypass), safe authenticated verify, pagination/filter validation, and read-only HTTP methods", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);
    const legacyAdmin = await loginAs(app, "admin@example.com", userPassword);

    const aliceUpload = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "alice.txt",
        contentType: "text/plain",
      });
    const aliceDocId = aliceUpload.body.data.document.id;

    const bobUpload = await bob.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", bob.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "bob.txt",
        contentType: "text/plain",
      });
    const bobDocId = bobUpload.body.data.document.id;

    // Share Alice's doc with Bob and have Bob view it so Alice can audit who accessed it
    const shareRes = await alice.agent
      .post(`/api/documents/${aliceDocId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect(shareRes.status).toBe(201);
    expect((await bob.agent.get(`/api/documents/${aliceDocId}/view`)).status).toBe(
      200
    );

    // Unauthenticated rejected
    expect((await request(app).get("/api/audit")).status).toBe(401);
    expect((await request(app).get("/api/audit/verify")).status).toBe(401);

    // Alice sees audit logs for documents she owns (including Bob's view with actor details)
    // and her own account events — never Bob's documents, Bob's account events, or GENESIS
    const aliceAudit = await alice.agent.get("/api/audit?page=1&limit=20");
    expect(aliceAudit.status).toBe(200);
    expect(aliceAudit.body.data.records.length).toBeGreaterThan(0);
    for (const rec of aliceAudit.body.data.records) {
      expect(rec.action).not.toBe("GENESIS");
      const isOwnedDocEvent = rec.documentOwnerId === aliceId.toString();
      const isOwnAccountEvent =
        rec.documentId === null &&
        rec.documentOwnerId === null &&
        rec.actorUserId === aliceId.toString();
      expect(isOwnedDocEvent || isOwnAccountEvent).toBe(true);
    }

    const bobViewAudit = aliceAudit.body.data.records.find(
      (rec) =>
        rec.action === "DOCUMENT_VIEW" &&
        rec.actorUserId === bobId.toString() &&
        rec.documentId === aliceDocId
    );
    expect(bobViewAudit).toBeDefined();
    expect(bobViewAudit.actor).toEqual({
      id: bobId.toString(),
      name: "Bob Recipient",
      email: "bob@example.com",
    });
    expect(bobViewAudit.document).toEqual({
      id: aliceDocId,
      originalFilename: "alice.txt",
    });

    // Alice querying Bob's documentId or Bob's actorUserId cannot see Bob's own doc/login logs
    const crossOwner = await alice.agent.get(
      `/api/audit?documentId=${bobDocId}`
    );
    expect(crossOwner.status).toBe(200);
    expect(crossOwner.body.data.records).toHaveLength(0);

    const bobLoginLeak = await alice.agent.get(
      `/api/audit?action=USER_LOGIN&actorUserId=${bobId.toString()}`
    );
    expect(bobLoginLeak.status).toBe(200);
    expect(bobLoginLeak.body.data.records).toHaveLength(0);

    // Even a legacy role:"admin" user has equal privileges and CANNOT access Alice's/Bob's or GENESIS audit logs
    const legacyAdminAudit = await legacyAdmin.agent.get("/api/audit?limit=50");
    expect(legacyAdminAudit.status).toBe(200);
    expect(
      legacyAdminAudit.body.data.records.some((r) => r.action === "GENESIS")
    ).toBe(false);
    expect(
      legacyAdminAudit.body.data.records.some(
        (r) => r.documentId === aliceDocId || r.documentId === bobDocId
      )
    ).toBe(false);

    // Every authenticated user can safely verify audit integrity without seeing other users' records
    const aliceVerify = await alice.agent.get("/api/audit/verify");
    expect(aliceVerify.status).toBe(200);
    expect(aliceVerify.body.success).toBe(true);
    expect(aliceVerify.body.data).toMatchObject({
      valid: true,
      checkedCount: aliceAudit.body.data.pagination.total,
      verifiedAt: expect.any(String),
      issues: [],
    });
    expect(aliceVerify.body.data.latestSequence).toBeUndefined();

    // Tampering with Bob's audit record makes Alice's verify fail safely WITHOUT leaking Bob's sequence number
    const bobOnlyEntry = auditStore.entries.find(
      (entry) => entry.documentId?.toString() === bobDocId
    );
    expect(bobOnlyEntry).toBeDefined();
    const originalAction = bobOnlyEntry.action;
    bobOnlyEntry.action = "USER_LOGOUT";

    const tamperedVerify = await alice.agent.get("/api/audit/verify");
    expect(tamperedVerify.status).toBe(200);
    expect(tamperedVerify.body.data.valid).toBe(false);
    expect(tamperedVerify.body.data.issues).toEqual([
      { sequence: null, reason: "CHAIN_INTEGRITY_VIOLATION" },
    ]);
    expect(
      tamperedVerify.body.data.issues.map((issue) => issue.sequence)
    ).not.toContain(bobOnlyEntry.sequence);
    expect(JSON.stringify(tamperedVerify.body)).not.toContain(bobDocId);
    bobOnlyEntry.action = originalAction;

    // Invalid pagination/filter queries rejected with 400
    expect((await alice.agent.get("/api/audit?page=0")).status).toBe(400);
    expect((await alice.agent.get("/api/audit?limit=500")).status).toBe(400);
    expect((await alice.agent.get("/api/audit?action=FAKE_ACTION")).status).toBe(
      400
    );
    expect((await alice.agent.get("/api/audit?documentId=invalid")).status).toBe(
      400
    );
    expect((await alice.agent.get("/api/audit?unexpected=1")).status).toBe(400);

    // Clients can never create, modify, or delete audit entries
    expect(
      (
        await alice.agent
          .post("/api/audit")
          .set("x-csrf-token", alice.csrfToken)
          .send({ action: "USER_LOGIN" })
      ).status
    ).toBe(404);
    expect(
      (
        await alice.agent
          .patch("/api/audit/1")
          .set("x-csrf-token", alice.csrfToken)
          .send({ action: "USER_LOGIN" })
      ).status
    ).toBe(404);
    expect(
      (
        await alice.agent
          .delete("/api/audit/1")
          .set("x-csrf-token", alice.csrfToken)
      ).status
    ).toBe(404);
  });

  test("fails closed and cleans up if audit persistence fails across auth, upload, download, and sharing flows", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);

    // Normal upload and share setup first
    const okUpload = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "safe.txt",
        contentType: "text/plain",
      });
    const docId = okUpload.body.data.document.id;

    const okShare = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    const shareId = okShare.body.data.share.id;

    const errSpy = jest.spyOn(console, "error").mockImplementation(() => {});
    const recordSpy = jest
      .spyOn(auditService, "recordEvent")
      .mockRejectedValue(new Error("Audit DB unavailable"));

    // 1. Registration fails & rolls back user
    const regAgent = request.agent(app);
    const regCsrf = (await regAgent.get("/api/auth/csrf-token")).body.data
      .csrfToken;
    const failedReg = await regAgent
      .post("/api/auth/register")
      .set("x-csrf-token", regCsrf)
      .send({
        name: "Temp User",
        email: "temp-rollback@example.com",
        password: userPassword,
      });
    expect(failedReg.status).toBe(500);
    expect(userStore.has("temp-rollback@example.com")).toBe(false);

    // 2. Login fails & issues no session cookie
    const loginAgent = request.agent(app);
    const loginCsrf = (await loginAgent.get("/api/auth/csrf-token")).body.data
      .csrfToken;
    const failedLogin = await loginAgent
      .post("/api/auth/login")
      .set("x-csrf-token", loginCsrf)
      .send({ email: "bob@example.com", password: userPassword });
    expect(failedLogin.status).toBe(500);
    expect(
      (failedLogin.headers["set-cookie"] || []).some((c) =>
        c.startsWith("trustvault.sid=")
      )
    ).toBe(false);

    // 3. Upload fails & rolls back both Document metadata and Supabase storage object
    const beforeDocCount = docStore.size;
    const beforeBucketCount = objectBucket.size;
    const failedUpload = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "rollback.txt",
        contentType: "text/plain",
      });
    expect(failedUpload.status).toBe(500);
    expect(docStore.size).toBe(beforeDocCount);
    expect(objectBucket.size).toBe(beforeBucketCount);

    // 4. View fails without returning file contents
    const failedView = await alice.agent.get(`/api/documents/${docId}/view`);
    expect(failedView.status).toBe(500);
    expect(failedView.text).not.toContain("TOP_SECRET_FILE_CONTENT");

    // 5. Share update fails & rolls back permission
    const failedShareUpdate = await alice.agent
      .patch(`/api/documents/${docId}/shares/${shareId}`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ permission: "download" });
    expect(failedShareUpdate.status).toBe(500);
    expect(shareStore.get(shareId).permission).toBe("view");

    // 6. Share revocation fails & rolls back revokedAt
    const failedRevoke = await alice.agent
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set("x-csrf-token", alice.csrfToken);
    expect(failedRevoke.status).toBe(500);
    expect(shareStore.get(shareId).revokedAt).toBeNull();

    // 7. Logout fails & preserves active session
    const failedLogout = await alice.agent
      .post("/api/auth/logout")
      .set("x-csrf-token", alice.csrfToken);
    expect(failedLogout.status).toBe(500);
    expect((await alice.agent.get("/api/auth/me")).status).toBe(200);

    recordSpy.mockRestore();
    errSpy.mockRestore();
  });

  test("sanitizeAuditMetadata removes secrets, storage paths, tokens, and URLs", () => {
    const cleaned = sanitizeAuditMetadata({
      permission: "view",
      password: "secret",
      passwordHash: "$2b$12$...",
      csrfToken: "abc",
      sessionId: "sid",
      storagePath: "documents/u1/uuid.pdf",
      nested: {
        token: "secret-token",
        note: "Call failed at https://evil.supabase.co with eyJhbGciOiJIUzI1NiJ9.abc.def",
      },
    });

    expect(cleaned.permission).toBe("view");
    expect(cleaned.password).toBeUndefined();
    expect(cleaned.passwordHash).toBeUndefined();
    expect(cleaned.csrfToken).toBeUndefined();
    expect(cleaned.sessionId).toBeUndefined();
    expect(cleaned.storagePath).toBeUndefined();
    expect(cleaned.nested.token).toBeUndefined();
    expect(cleaned.nested.note).not.toContain("evil.supabase.co");
    expect(cleaned.nested.note).not.toContain("eyJhbGciOiJIUzI1NiJ9");
  });

  test("successful login creates a USER_LOGIN record visible through GET /api/audit without leaking other users' logins or GENESIS", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    await loginAs(app, "bob@example.com", userPassword);

    const aliceAudit = await alice.agent.get("/api/audit");
    expect(aliceAudit.status).toBe(200);
    expect(aliceAudit.body.success).toBe(true);
    expect(aliceAudit.body.data.pagination.total).toBe(1);
    expect(aliceAudit.body.data.records).toHaveLength(1);
    expect(aliceAudit.body.data.records[0]).toMatchObject({
      action: "USER_LOGIN",
      actorUserId: aliceId.toString(),
      targetUserId: aliceId.toString(),
      documentId: null,
      documentOwnerId: null,
    });

    // Filtering explicitly by action=USER_LOGIN also works and stays isolated to Alice
    const filtered = await alice.agent.get("/api/audit?action=USER_LOGIN");
    expect(filtered.status).toBe(200);
    expect(filtered.body.data.records).toHaveLength(1);
    expect(filtered.body.data.records[0].actorUserId).toBe(aliceId.toString());
  });
});
