import { jest } from "@jest/globals";
import bcrypt from "bcrypt";
import session from "express-session";
import mongoose from "mongoose";
import request from "supertest";
import { createApp } from "../src/app.js";
import {
  createDocumentReadLimiter,
  createDocumentUploadLimiter,
  createLoginLimiter,
  createShareWriteLimiter,
} from "../src/middleware/rateLimiters.js";
import Document from "../src/models/Document.js";
import Share from "../src/models/Share.js";
import User from "../src/models/User.js";

const TEST_SESSION_SECRET =
  "a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246";
const TEST_CSRF_SECRET =
  "f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f00";

const SAMPLE_TXT_BYTES = Buffer.from("Confidential TrustVault shared file.", "utf8");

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

describe("GET /api/documents/shared (Shared with Me)", () => {
  let userStore;
  let docStore;
  let shareStore;
  let objectBucket;
  let mockStorageService;
  let sessionStore;
  let populateSpySpecs;
  let app;
  let aliceId;
  let bobId;
  let charlieId;
  const userPassword = "CorrectHorseBatteryStaple!";

  beforeEach(async () => {
    userStore = new Map();
    docStore = new Map();
    shareStore = new Map();
    objectBucket = new Map();
    populateSpySpecs = [];
    sessionStore = new InMemorySessionStore();

    aliceId = new mongoose.Types.ObjectId();
    bobId = new mongoose.Types.ObjectId();
    charlieId = new mongoose.Types.ObjectId();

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
    userStore.set("charlie@example.com", {
      _id: charlieId,
      name: "Charlie Outsider",
      email: "charlie@example.com",
      passwordHash,
      role: "user",
    });

    const findUserByIdRaw = (id) => {
      const target = id?.toString();
      for (const record of userStore.values()) {
        if (record._id.toString() === target) {
          return record;
        }
      }
      return null;
    };

    jest.spyOn(User, "findOne").mockImplementation(({ email }) => {
      const execute = async (selectFields) => {
        const record = userStore.get(email);
        if (!record) return null;
        if (selectFields === "+passwordHash") return { ...record };
        const { passwordHash: _omitted, ...safe } = record;
        return safe;
      };

      const promise = execute(undefined);
      promise.select = (fields) => execute(fields);
      return promise;
    });

    jest.spyOn(User, "findById").mockImplementation(async (id) => {
      const record = findUserByIdRaw(id);
      if (!record) return null;
      const { passwordHash: _omitted, ...safe } = record;
      return safe;
    });

    jest.spyOn(Document, "create").mockImplementation(async (data) => {
      const doc = new Document(data);
      await doc.validate();
      if (!doc.createdAt) {
        doc.createdAt = new Date();
      }
      docStore.set(doc._id.toString(), doc);
      return doc;
    });

    jest.spyOn(Document, "findById").mockImplementation((id) => {
      const execute = async (fields) => {
        const stored = docStore.get(id?.toString());
        if (!stored) return null;
        if (fields === "+storagePath") {
          return stored;
        }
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

    const attachSave = (doc) => {
      doc.save = async () => {
        await doc.validate();
        shareStore.set(doc._id.toString(), doc);
        return doc;
      };
      return doc;
    };

    jest.spyOn(Share, "create").mockImplementation(async (data) => {
      const share = attachSave(new Share(data));
      await share.validate();
      if (!share.createdAt) {
        share.createdAt = new Date();
      }
      shareStore.set(share._id.toString(), share);
      return share;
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
        return attachSave(share);
      }
      return null;
    });

    jest.spyOn(Share, "find").mockImplementation((query = {}) => ({
      sort: () => ({
        populate: async (pathOrSpecs, select) => {
          const specs = Array.isArray(pathOrSpecs)
            ? pathOrSpecs
            : [{ path: pathOrSpecs, select }];
          populateSpySpecs.push(specs);

          const matches = [...shareStore.values()]
            .filter((share) => {
              if (
                query.documentId &&
                share.documentId.toString() !== query.documentId.toString()
              ) {
                return false;
              }
              if (
                query.ownerId &&
                share.ownerId.toString() !== query.ownerId.toString()
              ) {
                return false;
              }
              if (
                query.recipientId &&
                share.recipientId.toString() !== query.recipientId.toString()
              ) {
                return false;
              }
              if ("revokedAt" in query && share.revokedAt !== query.revokedAt) {
                return false;
              }
              return true;
            })
            .reverse();

          const pickSelectedFields = (source, selectStr) => {
            if (!source) return null;
            if (!selectStr) return source;
            const fields = selectStr.split(/\s+/).filter(Boolean);
            const result = { _id: source._id };
            for (const field of fields) {
              if (source[field] !== undefined) {
                result[field] = source[field];
              }
            }
            return result;
          };

          return matches.map((share) => {
            const hydrated = {
              _id: share._id,
              documentId: share.documentId,
              ownerId: share.ownerId,
              recipientId: share.recipientId,
              permission: share.permission,
              revokedAt: share.revokedAt,
              createdAt: share.createdAt,
            };

            for (const spec of specs) {
              if (spec.path === "documentId") {
                const rawDoc = docStore.get(share.documentId.toString()) || null;
                hydrated.documentId = pickSelectedFields(rawDoc, spec.select);
              } else if (spec.path === "ownerId") {
                const rawOwner = findUserByIdRaw(share.ownerId);
                hydrated.ownerId = pickSelectedFields(rawOwner, spec.select);
              } else if (spec.path === "recipientId") {
                const rawRecipient = findUserByIdRaw(share.recipientId);
                hydrated.recipientId = pickSelectedFields(
                  rawRecipient,
                  spec.select
                );
              }
            }

            return hydrated;
          });
        },
      }),
    }));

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

    app = createApp({
      sessionStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      isProduction: false,
      loginLimiter: createLoginLimiter(),
      documentUploadLimiter: createDocumentUploadLimiter(),
      documentReadLimiter: createDocumentReadLimiter(),
      shareWriteLimiter: createShareWriteLimiter(),
      storageService: mockStorageService,
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  const uploadDoc = async (sessionCtx, filename = "report.txt") => {
    const uploadRes = await sessionCtx.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", sessionCtx.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename,
        contentType: "text/plain",
      });
    expect(uploadRes.status).toBe(201);
    return uploadRes.body.data.document;
  };

  it("returns active shared documents for the logged-in recipient with owner and metadata", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    const doc1 = await uploadDoc(alice, "view-only-brief.txt");
    const doc2 = await uploadDoc(alice, "downloadable-spec.txt");

    const share1Res = await alice.agent
      .post(`/api/documents/${doc1.id}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect(share1Res.status).toBe(201);

    const share2Res = await alice.agent
      .post(`/api/documents/${doc2.id}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "download" });
    expect(share2Res.status).toBe(201);

    const sharedRes = await bob.agent.get("/api/documents/shared");
    expect(sharedRes.status).toBe(200);
    expect(sharedRes.body.success).toBe(true);
    expect(sharedRes.body.data.documents).toHaveLength(2);

    const byDocId = new Map(
      sharedRes.body.data.documents.map((item) => [item.document.id, item])
    );

    const first = byDocId.get(doc1.id);
    expect(first).toEqual(
      expect.objectContaining({
        shareId: share1Res.body.data.share.id,
        permission: "view",
        createdAt: expect.any(String),
        document: {
          id: doc1.id,
          originalFilename: "view-only-brief.txt",
          mimeType: "text/plain",
          size: SAMPLE_TXT_BYTES.length,
          createdAt: expect.any(String),
        },
        owner: {
          name: "Alice Owner",
          email: "alice@example.com",
        },
      })
    );

    const second = byDocId.get(doc2.id);
    expect(second.permission).toBe("download");
    expect(second.document.originalFilename).toBe("downloadable-spec.txt");
  });

  it("prevents a recipient from seeing another user's shares even with client-supplied recipientId", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const charlie = await loginAs(app, "charlie@example.com", userPassword);

    const doc = await uploadDoc(alice, "bobs-only.txt");
    await alice.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "download" });

    // Charlie queries normally and also tries to spoof recipientId query param
    const charlieRes = await charlie.agent.get(
      `/api/documents/shared?recipientId=${bobId.toString()}`
    );
    expect(charlieRes.status).toBe(200);
    expect(charlieRes.body.data.documents).toEqual([]);
  });

  it("excludes revoked shares immediately", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    const activeDoc = await uploadDoc(alice, "still-active.txt");
    const revokedDoc = await uploadDoc(alice, "will-revoke.txt");

    await alice.agent
      .post(`/api/documents/${activeDoc.id}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });

    const revokeTargetShareRes = await alice.agent
      .post(`/api/documents/${revokedDoc.id}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "download" });
    const shareIdToRevoke = revokeTargetShareRes.body.data.share.id;

    const revokeRes = await alice.agent
      .delete(`/api/documents/${revokedDoc.id}/shares/${shareIdToRevoke}`)
      .set("x-csrf-token", alice.csrfToken);
    expect(revokeRes.status).toBe(200);

    const bobShared = await bob.agent.get("/api/documents/shared");
    expect(bobShared.status).toBe(200);
    expect(bobShared.body.data.documents).toHaveLength(1);
    expect(bobShared.body.data.documents[0].document.id).toBe(activeDoc.id);
  });

  it("rejects unauthenticated requests with 401", async () => {
    const res = await request(app).get("/api/documents/shared");
    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
  });

  it("excludes shares referencing missing or deleted documents", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    const validDoc = await uploadDoc(alice, "valid.txt");
    const deletedDoc = await uploadDoc(alice, "deleted.txt");

    await alice.agent
      .post(`/api/documents/${validDoc.id}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });

    await alice.agent
      .post(`/api/documents/${deletedDoc.id}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });

    // Simulate document deletion while a share record still points to its ID
    docStore.delete(deletedDoc.id);

    const bobShared = await bob.agent.get("/api/documents/shared");
    expect(bobShared.status).toBe(200);
    expect(bobShared.body.data.documents).toHaveLength(1);
    expect(bobShared.body.data.documents[0].document.id).toBe(validDoc.id);
  });

  it("never exposes storagePath, passwordHash, Supabase URLs, or secrets", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    const doc = await uploadDoc(alice, "sensitive.txt");
    await alice.agent
      .post(`/api/documents/${doc.id}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "download" });

    const res = await bob.agent.get("/api/documents/shared");
    expect(res.status).toBe(200);

    const rawText = JSON.stringify(res.body);
    expect(rawText).not.toMatch(/storagePath/i);
    expect(rawText).not.toMatch(/passwordHash/i);
    expect(rawText).not.toMatch(/supabase/i);
    expect(rawText).not.toMatch(/https?:\/\//i);

    const item = res.body.data.documents[0];
    expect(Object.keys(item.document).sort()).toEqual([
      "createdAt",
      "id",
      "mimeType",
      "originalFilename",
      "size",
    ]);
    expect(Object.keys(item.owner).sort()).toEqual(["email", "name"]);

    // Confirm mongoose populate projection never requested storagePath or passwordHash
    const lastSpecs = populateSpySpecs.at(-1);
    const docPopulate = lastSpecs.find((s) => s.path === "documentId");
    const ownerPopulate = lastSpecs.find((s) => s.path === "ownerId");
    expect(docPopulate.select).not.toMatch(/storagePath/i);
    expect(ownerPopulate.select).not.toMatch(/passwordHash/i);
  });

  it("enforces document read rate limiting on GET /api/documents/shared", async () => {
    const tightReadLimiter = createDocumentReadLimiter({
      windowMs: 60 * 1000,
      limit: 2,
    });
    const limitedApp = createApp({
      sessionStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      isProduction: false,
      loginLimiter: createLoginLimiter(),
      documentUploadLimiter: createDocumentUploadLimiter(),
      documentReadLimiter: tightReadLimiter,
      shareWriteLimiter: createShareWriteLimiter(),
      storageService: mockStorageService,
    });

    const bob = await loginAs(limitedApp, "bob@example.com", userPassword);
    expect((await bob.agent.get("/api/documents/shared")).status).toBe(200);
    expect((await bob.agent.get("/api/documents/shared")).status).toBe(200);

    const limitedRes = await bob.agent.get("/api/documents/shared");
    expect(limitedRes.status).toBe(429);
    expect(limitedRes.body.success).toBe(false);
  });
});
