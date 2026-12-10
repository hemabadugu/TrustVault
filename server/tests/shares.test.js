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
const SAMPLE_PDF_BYTES = Buffer.from(
  "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n",
  "ascii"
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

describe("Document Sharing, Permissions, and Revocation", () => {
  let userStore;
  let docStore;
  let shareStore;
  let objectBucket;
  let mockStorageService;
  let sessionStore;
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
      const target = id?.toString();
      for (const record of userStore.values()) {
        if (record._id.toString() === target) {
          const { passwordHash: _omitted, ...safe } = record;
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

    jest.spyOn(Document, "find").mockImplementation((query = {}) => ({
      sort: async () => {
        const docs = [...docStore.values()].filter((stored) => {
          if (
            query.ownerId &&
            stored.ownerId.toString() !== query.ownerId.toString()
          ) {
            return false;
          }
          return true;
        });
        return docs.reverse().map((doc) => doc.toJSON());
      },
    }));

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

      // Enforce partial unique index on active shares { documentId, recipientId } where revokedAt === null
      if (share.revokedAt === null) {
        const dup = [...shareStore.values()].find(
          (existing) =>
            existing.documentId.toString() === share.documentId.toString() &&
            existing.recipientId.toString() === share.recipientId.toString() &&
            existing.revokedAt === null
        );
        if (dup) {
          const dupErr = new Error("E11000 duplicate key error");
          dupErr.code = 11000;
          throw dupErr;
        }
      }

      shareStore.set(share._id.toString(), share);
      return share;
    });

    jest.spyOn(Share, "findOne").mockImplementation(async (query = {}) => {
      for (const share of shareStore.values()) {
        if (
          query._id &&
          share._id.toString() !== query._id.toString()
        ) {
          continue;
        }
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
        populate: async (_path, _select) => {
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
              if ("revokedAt" in query && share.revokedAt !== query.revokedAt) {
                return false;
              }
              return true;
            })
            .reverse();

          return matches.map((share) => {
            const obj = share.toJSON();
            for (const user of userStore.values()) {
              if (user._id.toString() === share.recipientId.toString()) {
                obj.recipient = {
                  id: user._id.toString(),
                  name: user.name,
                  email: user.email,
                };
              }
            }
            return obj;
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

  const uploadAliceDoc = async (alice) => {
    const uploadRes = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "shared-secret.txt",
        contentType: "text/plain",
      });
    expect(uploadRes.status).toBe(201);
    return uploadRes.body.data.document.id;
  };

  test("Share schema defines immutable ownership/recipient fields, permission enum, and partial unique active index", () => {
    expect(Share.schema.path("documentId").options.immutable).toBe(true);
    expect(Share.schema.path("ownerId").options.immutable).toBe(true);
    expect(Share.schema.path("recipientId").options.immutable).toBe(true);
    expect(Share.schema.path("permission").options.enum.values).toEqual([
      "view",
      "download",
    ]);

    const indexes = Share.schema.indexes();
    const activeUniqueIndex = indexes.find(
      ([fields, opts]) =>
        fields.documentId === 1 &&
        fields.recipientId === 1 &&
        opts.unique === true &&
        opts.partialFilterExpression?.revokedAt === null
    );
    expect(activeUniqueIndex).toBeDefined();
  });

  test("rejects unauthenticated and CSRF-missing share requests", async () => {
    const docId = new mongoose.Types.ObjectId().toString();
    const shareId = new mongoose.Types.ObjectId().toString();

    // Missing CSRF on mutations -> 403
    expect(
      (
        await request(app)
          .post(`/api/documents/${docId}/shares`)
          .send({ email: "bob@example.com", permission: "view" })
      ).status
    ).toBe(403);

    expect(
      (
        await request(app)
          .patch(`/api/documents/${docId}/shares/${shareId}`)
          .send({ permission: "download" })
      ).status
    ).toBe(403);

    expect(
      (await request(app).delete(`/api/documents/${docId}/shares/${shareId}`))
        .status
    ).toBe(403);

    // Valid pre-auth CSRF without session -> 401
    const csrfRes = await request(app).get("/api/auth/csrf-token");
    const csrfCookie = csrfRes.headers["set-cookie"][0].split(";")[0];
    const csrfToken = csrfRes.body.data.csrfToken;

    expect(
      (
        await request(app)
          .post(`/api/documents/${docId}/shares`)
          .set("Cookie", csrfCookie)
          .set("x-csrf-token", csrfToken)
          .send({ email: "bob@example.com", permission: "view" })
      ).status
    ).toBe(401);

    expect((await request(app).get(`/api/documents/${docId}/shares`)).status).toBe(
      401
    );
  });

  test("only the document owner can create, list, update, or revoke shares", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);
    const charlie = await loginAs(app, "charlie@example.com", userPassword);
    const docId = await uploadAliceDoc(alice);

    // Alice shares with Bob with 'download' permission
    const createRes = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "download" });
    expect(createRes.status).toBe(201);
    const shareId = createRes.body.data.share.id;

    // Even Bob (who has 'download' access) cannot manage shares for Alice's document
    const bobCreate = await bob.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", bob.csrfToken)
      .send({ email: "charlie@example.com", permission: "view" });
    expect(bobCreate.status).toBe(403);

    const bobList = await bob.agent.get(`/api/documents/${docId}/shares`);
    expect(bobList.status).toBe(403);

    const bobUpdate = await bob.agent
      .patch(`/api/documents/${docId}/shares/${shareId}`)
      .set("x-csrf-token", bob.csrfToken)
      .send({ permission: "view" });
    expect(bobUpdate.status).toBe(403);

    const bobRevoke = await bob.agent
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set("x-csrf-token", bob.csrfToken);
    expect(bobRevoke.status).toBe(403);

    // Outsider Charlie also receives 403
    const charlieShare = await charlie.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", charlie.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect(charlieShare.status).toBe(403);
  });

  test("rejects nonexistent recipient, invalid permissions, and client-supplied ownerId/recipientId fields", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const docId = await uploadAliceDoc(alice);

    const missingUser = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "nonexistent@example.com", permission: "view" });
    expect(missingUser.status).toBe(404);

    const badPerm = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "admin" });
    expect(badPerm.status).toBe(400);

    const spoofOwner = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({
        email: "bob@example.com",
        permission: "view",
        ownerId: bobId.toString(),
      });
    expect(spoofOwner.status).toBe(400);

    const spoofRecipient = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({
        email: "bob@example.com",
        permission: "view",
        recipientId: charlieId.toString(),
      });
    expect(spoofRecipient.status).toBe(400);
  });

  test("prevents self-sharing and duplicate active shares", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const docId = await uploadAliceDoc(alice);

    const selfShare = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "  ALICE@Example.com ", permission: "view" });
    expect(selfShare.status).toBe(400);
    expect(selfShare.body.message).toContain("yourself");

    const firstShare = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "BOB@example.com", permission: "view" });
    expect(firstShare.status).toBe(201);

    const dupShare = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "download" });
    expect(dupShare.status).toBe(409);

    // Concurrent race condition hitting unique index 11000 also returns 409
    Share.findOne.mockResolvedValueOnce(null);
    const raceShare = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect(raceShare.status).toBe(409);
  });

  test("enforces 'view' vs 'download' permissions, permission updates, and blocks outsiders", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);
    const charlie = await loginAs(app, "charlie@example.com", userPassword);
    const docId = await uploadAliceDoc(alice);

    // Grant Bob view-only permission
    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect(shareRes.status).toBe(201);
    const shareId = shareRes.body.data.share.id;
    expect(shareRes.text).not.toContain("storagePath");
    expect(shareRes.text).not.toContain("supabase");
    expect(shareRes.text).not.toContain("passwordHash");

    // Bob can view but CANNOT download
    const bobView1 = await bob.agent.get(`/api/documents/${docId}/view`);
    expect(bobView1.status).toBe(200);
    expect(bobView1.headers["x-content-type-options"]).toBe("nosniff");
    expect(bobView1.headers["content-disposition"]).toMatch(/^inline;/);

    const bobDownload1 = await bob.agent.get(`/api/documents/${docId}/download`);
    expect(bobDownload1.status).toBe(403);

    // Charlie (not shared) is blocked from both
    expect((await charlie.agent.get(`/api/documents/${docId}/view`)).status).toBe(
      403
    );
    expect(
      (await charlie.agent.get(`/api/documents/${docId}/download`)).status
    ).toBe(403);

    // Upgrade Bob to 'download'
    const upgradeRes = await alice.agent
      .patch(`/api/documents/${docId}/shares/${shareId}`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ permission: "download" });
    expect(upgradeRes.status).toBe(200);
    expect(upgradeRes.body.data.share.permission).toBe("download");

    const bobDownload2 = await bob.agent.get(`/api/documents/${docId}/download`);
    expect(bobDownload2.status).toBe(200);
    expect(bobDownload2.headers["content-disposition"]).toMatch(/^attachment;/);

    // Downgrade Bob back to 'view'
    const downgradeRes = await alice.agent
      .patch(`/api/documents/${docId}/shares/${shareId}`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ permission: "view" });
    expect(downgradeRes.status).toBe(200);

    expect((await bob.agent.get(`/api/documents/${docId}/download`)).status).toBe(
      403
    );
  });

  test("revocation immediately blocks recipient access, hides from active list, and allows re-sharing later", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);
    const docId = await uploadAliceDoc(alice);

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "download" });
    const shareId = shareRes.body.data.share.id;

    // List shares shows 1 active share with safe recipient info and no storage paths
    const listBefore = await alice.agent.get(`/api/documents/${docId}/shares`);
    expect(listBefore.status).toBe(200);
    expect(listBefore.body.data.shares).toHaveLength(1);
    expect(listBefore.body.data.shares[0].recipient.email).toBe("bob@example.com");
    expect(listBefore.text).not.toContain("storagePath");
    expect(listBefore.text).not.toContain("supabase");
    expect(listBefore.text).not.toContain("passwordHash");

    // Bob can access before revocation
    expect((await bob.agent.get(`/api/documents/${docId}/view`)).status).toBe(200);
    expect((await bob.agent.get(`/api/documents/${docId}/download`)).status).toBe(
      200
    );

    // Alice revokes Bob's share
    const revokeRes = await alice.agent
      .delete(`/api/documents/${docId}/shares/${shareId}`)
      .set("x-csrf-token", alice.csrfToken);
    expect(revokeRes.status).toBe(200);
    expect(revokeRes.body.data.share.revokedAt).toBeTruthy();

    // Immediate revocation: Bob is blocked from both view and download
    expect((await bob.agent.get(`/api/documents/${docId}/view`)).status).toBe(403);
    expect((await bob.agent.get(`/api/documents/${docId}/download`)).status).toBe(
      403
    );

    // Active shares list is now empty, while ?includeRevoked=true preserves full share history
    const listAfter = await alice.agent.get(`/api/documents/${docId}/shares`);
    expect(listAfter.status).toBe(200);
    expect(listAfter.body.data.shares).toHaveLength(0);

    const listHistory = await alice.agent.get(
      `/api/documents/${docId}/shares?includeRevoked=true`
    );
    expect(listHistory.status).toBe(200);
    expect(listHistory.body.data.shares).toHaveLength(1);
    expect(listHistory.body.data.shares[0].revokedAt).toBeTruthy();
    expect(listHistory.body.data.shares[0].recipient.email).toBe(
      "bob@example.com"
    );

    // Updating or re-revoking a revoked share is rejected
    expect(
      (
        await alice.agent
          .patch(`/api/documents/${docId}/shares/${shareId}`)
          .set("x-csrf-token", alice.csrfToken)
          .send({ permission: "view" })
      ).status
    ).toBe(409);

    expect(
      (
        await alice.agent
          .delete(`/api/documents/${docId}/shares/${shareId}`)
          .set("x-csrf-token", alice.csrfToken)
      ).status
    ).toBe(409);

    // Re-sharing with Bob after revocation creates a fresh active share cleanly
    const reShare = await alice.agent
      .post(`/api/documents/${docId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect(reShare.status).toBe(201);
    expect((await bob.agent.get(`/api/documents/${docId}/view`)).status).toBe(200);
  });

  test("two ordinary users independently own documents and cannot manage each other's documents", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    const aliceDocId = await uploadAliceDoc(alice);

    const bobUpload = await bob.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", bob.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "bob-private.txt",
        contentType: "text/plain",
      });
    expect(bobUpload.status).toBe(201);
    const bobDocId = bobUpload.body.data.document.id;

    // Each owner lists only their own uploaded documents
    const aliceList = await alice.agent.get("/api/documents");
    expect(aliceList.body.data.documents.map((d) => d.id)).toEqual([aliceDocId]);

    const bobList = await bob.agent.get("/api/documents");
    expect(bobList.body.data.documents.map((d) => d.id)).toEqual([bobDocId]);

    // Cross-management is denied even when Bob shares his document with Alice
    const shareWithAlice = await bob.agent
      .post(`/api/documents/${bobDocId}/shares`)
      .set("x-csrf-token", bob.csrfToken)
      .send({ email: "alice@example.com", permission: "download" });
    expect(shareWithAlice.status).toBe(201);
    const bobShareId = shareWithAlice.body.data.share.id;

    // Alice can download Bob's shared document, but NEVER manage or revoke shares on it
    expect((await alice.agent.get(`/api/documents/${bobDocId}/download`)).status).toBe(
      200
    );
    expect((await alice.agent.get(`/api/documents/${bobDocId}/shares`)).status).toBe(
      403
    );
    expect(
      (
        await alice.agent
          .patch(`/api/documents/${bobDocId}/shares/${bobShareId}`)
          .set("x-csrf-token", alice.csrfToken)
          .send({ permission: "view" })
      ).status
    ).toBe(403);
    expect(
      (
        await alice.agent
          .delete(`/api/documents/${bobDocId}/shares/${bobShareId}`)
          .set("x-csrf-token", alice.csrfToken)
      ).status
    ).toBe(403);
  });

  test("blocks view-only recipients from receiving PDF bytes on both /view and /download while allowing download-authorized recipients and non-PDF views", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    const pdfUpload = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "board-brief.pdf",
        contentType: "application/pdf",
      });
    expect(pdfUpload.status).toBe(201);
    const pdfDocId = pdfUpload.body.data.document.id;

    // Owner retains PDF /view and /download access
    expect((await alice.agent.get(`/api/documents/${pdfDocId}/view`)).status).toBe(
      200
    );
    expect(
      (await alice.agent.get(`/api/documents/${pdfDocId}/download`)).status
    ).toBe(200);

    // Share PDF with Bob as view-only
    const shareRes = await alice.agent
      .post(`/api/documents/${pdfDocId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect(shareRes.status).toBe(201);
    const shareId = shareRes.body.data.share.id;

    mockStorageService.downloadPrivateObject.mockClear();

    const bobPdfView = await bob.agent.get(`/api/documents/${pdfDocId}/view`);
    expect(bobPdfView.status).toBe(403);
    expect(bobPdfView.body.success).toBe(false);
    expect(bobPdfView.body.message).toMatch(/download permission/i);
    expect(bobPdfView.text).not.toContain("%PDF-");

    const bobPdfDownload = await bob.agent.get(
      `/api/documents/${pdfDocId}/download`
    );
    expect(bobPdfDownload.status).toBe(403);
    expect(bobPdfDownload.text).not.toContain("%PDF-");

    // Storage service should never be called for blocked PDF access
    expect(mockStorageService.downloadPrivateObject).not.toHaveBeenCalled();

    // Non-PDF view-only sharing continues to succeed on /view
    const txtDocId = await uploadAliceDoc(alice);
    await alice.agent
      .post(`/api/documents/${txtDocId}/shares`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ email: "bob@example.com", permission: "view" });
    expect((await bob.agent.get(`/api/documents/${txtDocId}/view`)).status).toBe(
      200
    );

    // Upgrading PDF share to download allows both /download and /view
    const upgradeRes = await alice.agent
      .patch(`/api/documents/${pdfDocId}/shares/${shareId}`)
      .set("x-csrf-token", alice.csrfToken)
      .send({ permission: "download" });
    expect(upgradeRes.status).toBe(200);

    const allowedDownload = await bob.agent.get(
      `/api/documents/${pdfDocId}/download`
    );
    expect(allowedDownload.status).toBe(200);
    expect(Buffer.from(allowedDownload.body).toString("ascii")).toContain("%PDF-");

    const allowedView = await bob.agent.get(`/api/documents/${pdfDocId}/view`);
    expect(allowedView.status).toBe(200);
  });
});
