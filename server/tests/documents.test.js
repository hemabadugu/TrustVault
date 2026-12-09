import { jest } from "@jest/globals";
import bcrypt from "bcrypt";
import session from "express-session";
import mongoose from "mongoose";
import request from "supertest";
import { createApp, validateStartupConfig } from "../src/app.js";
import { validateSupabaseConfig } from "../src/config/supabase.js";
import {
  createDocumentReadLimiter,
  createDocumentUploadLimiter,
  createLoginLimiter,
} from "../src/middleware/rateLimiters.js";
import Document from "../src/models/Document.js";
import Share from "../src/models/Share.js";
import User from "../src/models/User.js";
import {
  MAX_FILE_SIZE_BYTES,
  buildContentDisposition,
} from "../src/utils/fileSecurity.js";

const TEST_SESSION_SECRET =
  "a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246";
const TEST_CSRF_SECRET =
  "f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f00";

const SAMPLE_PDF_BYTES = Buffer.from("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n", "ascii");
const SAMPLE_PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
]);
const SAMPLE_JPEG_BYTES = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
const SAMPLE_TXT_BYTES = Buffer.from("Hello TrustVault secure note.\n", "utf8");
const SAMPLE_MP4_BYTES = Buffer.from([
  0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d,
]);
const SAMPLE_WEBM_BYTES = Buffer.concat([
  Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x82, 0x84]),
  Buffer.from("webm", "ascii"),
]);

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

describe("Documents & Private Supabase Storage Integration", () => {
  let userStore;
  let docStore;
  let objectBucket;
  let mockStorageService;
  let sessionStore;
  let app;
  let userAId;
  let userBId;
  const userPassword = "CorrectHorseBatteryStaple!";

  beforeEach(async () => {
    userStore = new Map();
    docStore = new Map();
    objectBucket = new Map();
    sessionStore = new InMemorySessionStore();

    userAId = new mongoose.Types.ObjectId();
    userBId = new mongoose.Types.ObjectId();

    const passwordHash = await bcrypt.hash(userPassword, 4);
    userStore.set("alice@example.com", {
      _id: userAId,
      name: "Alice Owner",
      email: "alice@example.com",
      passwordHash,
      role: "user",
    });
    userStore.set("bob@example.com", {
      _id: userBId,
      name: "Bob User",
      email: "bob@example.com",
      passwordHash,
      role: "user",
    });

    jest.spyOn(User, "findOne").mockImplementation(({ email }) => ({
      select: async (fields) => {
        const record = userStore.get(email);
        if (!record) return null;
        if (fields === "+passwordHash") return { ...record };
        const { passwordHash: _omitted, ...safe } = record;
        return safe;
      },
    }));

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
        const targetOwner = query.ownerId?.toString();
        return [...docStore.values()]
          .filter((doc) => doc.ownerId.toString() === targetOwner)
          .reverse();
      },
    }));

    jest.spyOn(Document, "findById").mockImplementation((id) => ({
      select: async (fields) => {
        const stored = docStore.get(id?.toString());
        if (!stored) return null;
        if (fields === "+storagePath") {
          return stored;
        }
        const safeCopy = stored.toObject();
        return safeCopy;
      },
    }));

    jest.spyOn(Share, "findOne").mockResolvedValue(null);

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
      storageService: mockStorageService,
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("rejects unauthenticated upload, list, view, and download requests", async () => {
    const csrfRes = await request(app).get("/api/auth/csrf-token");
    const csrfCookie = csrfRes.headers["set-cookie"][0].split(";")[0];
    const csrfToken = csrfRes.body.data.csrfToken;

    const uploadWithoutCsrf = await request(app)
      .post("/api/documents/upload")
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "report.pdf",
        contentType: "application/pdf",
      });
    expect(uploadWithoutCsrf.status).toBe(403);

    const uploadWithCsrf = await request(app)
      .post("/api/documents/upload")
      .set("Cookie", csrfCookie)
      .set("x-csrf-token", csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "report.pdf",
        contentType: "application/pdf",
      });
    expect(uploadWithCsrf.status).toBe(401);

    const someId = new mongoose.Types.ObjectId().toString();
    expect((await request(app).get("/api/documents")).status).toBe(401);
    expect((await request(app).get(`/api/documents/${someId}/view`)).status).toBe(401);
    expect((await request(app).get(`/api/documents/${someId}/download`)).status).toBe(401);
  });

  test("rejects invalid MIME types, dangerous extensions, and spoofed file content", async () => {
    const { agent, csrfToken } = await loginAs(app, "alice@example.com", userPassword);

    // Disallowed MIME type (.exe)
    const exeRes = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("file", Buffer.from("MZ\x90\x00"), {
        filename: "malware.exe",
        contentType: "application/x-msdownload",
      });
    expect(exeRes.status).toBe(400);

    // Disallowed HTML extension disguised as text/plain
    const htmlAsTxt = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("file", Buffer.from("<html><script>alert(1)</script></html>"), {
        filename: "payload.html",
        contentType: "text/plain",
      });
    expect(htmlAsTxt.status).toBe(400);

    // Spoofed content: PDF bytes claimed as image/png
    const spoofedPng = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "fake.png",
        contentType: "image/png",
      });
    expect(spoofedPng.status).toBe(400);

    expect(mockStorageService.uploadPrivateObject).not.toHaveBeenCalled();
  });

  test("rejects oversized files (> 10 MB) with HTTP 413", async () => {
    const { agent, csrfToken } = await loginAs(app, "alice@example.com", userPassword);
    const oversizedBuffer = Buffer.concat([
      SAMPLE_PDF_BYTES,
      Buffer.alloc(MAX_FILE_SIZE_BYTES + 1 - SAMPLE_PDF_BYTES.length, 0x20),
    ]);

    const res = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("file", oversizedBuffer, {
        filename: "huge.pdf",
        contentType: "application/pdf",
      });

    expect(res.status).toBe(413);
    expect(res.body.success).toBe(false);
    expect(mockStorageService.uploadPrivateObject).not.toHaveBeenCalled();
  });

  test("uploads valid allowed types to private storage with unpredictable paths and saves MongoDB metadata owned by req.user", async () => {
    const { agent, csrfToken } = await loginAs(app, "alice@example.com", userPassword);

    const samples = [
      { buf: SAMPLE_PDF_BYTES, name: "../../secret-report.pdf", type: "application/pdf" },
      { buf: SAMPLE_PNG_BYTES, name: "diagram.png", type: "image/png" },
      { buf: SAMPLE_JPEG_BYTES, name: "photo.jpg", type: "image/jpeg" },
      { buf: SAMPLE_TXT_BYTES, name: "notes.txt", type: "text/plain" },
      { buf: SAMPLE_MP4_BYTES, name: "demo.mp4", type: "video/mp4" },
      { buf: SAMPLE_WEBM_BYTES, name: "clip.webm", type: "video/webm" },
    ];

    for (const sample of samples) {
      const res = await agent
        .post("/api/documents/upload")
        .set("x-csrf-token", csrfToken)
        // Attempted ownerId spoofing must be ignored
        .field("ownerId", userBId.toString())
        .attach("file", sample.buf, {
          filename: sample.name,
          contentType: sample.type,
        });

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.data.document.ownerId).toBe(userAId.toString());
      expect(res.body.data.document.mimeType).toBe(sample.type);
      expect(res.body.data.document.size).toBe(sample.buf.length);
      // Never expose internal storagePath or public URLs
      expect(res.body.data.document.storagePath).toBeUndefined();
      expect(res.text).not.toContain("supabase");
    }

    expect(mockStorageService.uploadPrivateObject).toHaveBeenCalledTimes(samples.length);
    const storedDocs = [...docStore.values()];
    expect(storedDocs).toHaveLength(samples.length);
    // Unpredictable UUID-based path, never containing user-supplied "../" or original name
    expect(storedDocs[0].storagePath).toMatch(
      new RegExp(`^documents/${userAId.toString()}/[0-9a-f-]{36}\\.pdf$`)
    );
    expect(storedDocs[0].originalFilename).toBe("secret-report.pdf");
  });

  test("cleans up uploaded storage object if MongoDB metadata creation fails", async () => {
    const { agent, csrfToken } = await loginAs(app, "alice@example.com", userPassword);
    Document.create.mockRejectedValueOnce(new Error("Simulated DB write failure"));

    const res = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "contract.pdf",
        contentType: "application/pdf",
      });

    expect(res.status).toBe(500);
    expect(res.body).toEqual({
      success: false,
      message: "Failed to save document metadata.",
    });

    expect(mockStorageService.uploadPrivateObject).toHaveBeenCalledTimes(1);
    const uploadedPath =
      mockStorageService.uploadPrivateObject.mock.calls[0][0].storagePath;
    expect(mockStorageService.deletePrivateObject).toHaveBeenCalledWith(
      uploadedPath
    );
    expect(objectBucket.size).toBe(0);
  });

  test("GET /api/documents lists only documents owned by the authenticated user", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "alice-secret.pdf",
        contentType: "application/pdf",
      });

    await bob.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", bob.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "bob-note.txt",
        contentType: "text/plain",
      });

    const aliceList = await alice.agent.get("/api/documents");
    expect(aliceList.status).toBe(200);
    expect(aliceList.body.data.documents).toHaveLength(1);
    expect(aliceList.body.data.documents[0].originalFilename).toBe("alice-secret.pdf");
    expect(aliceList.body.data.documents[0].storagePath).toBeUndefined();

    const bobList = await bob.agent.get("/api/documents");
    expect(bobList.status).toBe(200);
    expect(bobList.body.data.documents).toHaveLength(1);
    expect(bobList.body.data.documents[0].originalFilename).toBe("bob-note.txt");
  });

  test("blocks another user from viewing or downloading a document by guessing its ID", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const bob = await loginAs(app, "bob@example.com", userPassword);

    const uploadRes = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "alice-private.pdf",
        contentType: "application/pdf",
      });

    const docId = uploadRes.body.data.document.id;

    const bobView = await bob.agent.get(`/api/documents/${docId}/view`);
    expect(bobView.status).toBe(403);

    const bobDownload = await bob.agent.get(`/api/documents/${docId}/download`);
    expect(bobDownload.status).toBe(403);

    expect(mockStorageService.downloadPrivateObject).not.toHaveBeenCalled();
  });

  test("returns safe 404 for nonexistent or invalid document IDs", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);
    const missingId = new mongoose.Types.ObjectId().toString();

    const missingView = await alice.agent.get(`/api/documents/${missingId}/view`);
    expect(missingView.status).toBe(404);
    expect(missingView.body).toEqual({
      success: false,
      message: "Document not found.",
    });

    const invalidDownload = await alice.agent.get("/api/documents/not-an-objectid/download");
    expect(invalidDownload.status).toBe(404);
  });

  test("returns safe errors on Supabase upload/download failures without leaking secrets", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);

    mockStorageService.uploadPrivateObject.mockRejectedValueOnce(
      new Error("Secret service_role_key=super_secret_leak_test")
    );

    const failedUpload = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "report.pdf",
        contentType: "application/pdf",
      });
    expect(failedUpload.status).toBe(502);
    expect(failedUpload.text).not.toContain("super_secret_leak_test");
    expect(failedUpload.text).not.toContain("service_role_key");

    const okUpload = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "report.pdf",
        contentType: "application/pdf",
      });
    const docId = okUpload.body.data.document.id;

    mockStorageService.downloadPrivateObject.mockRejectedValueOnce(
      new Error("Upstream https://secret-project.supabase.co failed")
    );

    const failedDownload = await alice.agent.get(`/api/documents/${docId}/download`);
    expect(failedDownload.status).toBe(502);
    expect(failedDownload.text).not.toContain("secret-project.supabase.co");
  });

  test("owner view and download set X-Content-Type-Options: nosniff, safe Content-Disposition, and CSP", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);

    const uploadRes = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: 'evil";\r\n<script>.txt',
        contentType: "text/plain",
      });
    expect(uploadRes.status).toBe(201);
    const docId = uploadRes.body.data.document.id;

    const viewRes = await alice.agent.get(`/api/documents/${docId}/view`);
    expect(viewRes.status).toBe(200);
    expect(viewRes.headers["x-content-type-options"]).toBe("nosniff");
    expect(viewRes.headers["cache-control"]).toBe("no-store");
    expect(viewRes.headers["content-type"]).toContain("text/plain");
    expect(viewRes.headers["content-security-policy"]).toContain("sandbox");
    expect(viewRes.headers["content-disposition"]).toMatch(/^inline; filename="/);
    expect(viewRes.headers["content-disposition"]).not.toContain("\r");
    expect(viewRes.headers["content-disposition"]).not.toContain("\n");
    expect(Buffer.from(viewRes.text, "utf8")).toEqual(SAMPLE_TXT_BYTES);

    const downloadRes = await alice.agent.get(`/api/documents/${docId}/download`);
    expect(downloadRes.status).toBe(200);
    expect(downloadRes.headers["x-content-type-options"]).toBe("nosniff");
    expect(downloadRes.headers["cache-control"]).toBe("no-store");
    expect(downloadRes.headers["content-disposition"]).toMatch(
      /^attachment; filename="/
    );
    expect(Buffer.from(downloadRes.text, "utf8")).toEqual(SAMPLE_TXT_BYTES);
  });

  test("validateSupabaseConfig rejects missing or placeholder env vars without leaking values", () => {
    expect(() =>
      validateSupabaseConfig({
        SUPABASE_URL: "",
        SUPABASE_SERVICE_ROLE_KEY: "real-key-value",
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toThrow("SUPABASE_URL");

    expect(() =>
      validateSupabaseConfig({
        SUPABASE_URL: "https://abcxyz.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY: "your_supabase_service_role_key",
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toThrow("placeholder");

    expect(() =>
      validateSupabaseConfig({
        SUPABASE_URL: "https://abcxyz.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test",
        SUPABASE_BUCKET: "",
      })
    ).toThrow("SUPABASE_BUCKET");

    expect(
      validateSupabaseConfig({
        SUPABASE_URL: "https://abcxyz.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test",
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toEqual({
      url: "https://abcxyz.supabase.co",
      serviceRoleKey: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test",
      bucket: "trustvault-documents",
    });
  });

  test("validateSupabaseConfig rejects paths, queries, fragments, and invalid bucket names, and normalizes trailing slashes", () => {
    const validKey = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test";

    expect(() =>
      validateSupabaseConfig({
        SUPABASE_URL: "https://abcxyz.supabase.co/rest/v1",
        SUPABASE_SERVICE_ROLE_KEY: validKey,
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toThrow("base project origin URL");

    expect(() =>
      validateSupabaseConfig({
        SUPABASE_URL: "https://abcxyz.supabase.co/?apikey=secret",
        SUPABASE_SERVICE_ROLE_KEY: validKey,
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toThrow("base project origin URL");

    expect(() =>
      validateSupabaseConfig({
        SUPABASE_URL: "https://abcxyz.supabase.co/#fragment",
        SUPABASE_SERVICE_ROLE_KEY: validKey,
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toThrow("base project origin URL");

    expect(
      validateSupabaseConfig({
        SUPABASE_URL: "  https://abcxyz.supabase.co/  ",
        SUPABASE_SERVICE_ROLE_KEY: validKey,
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toEqual({
      url: "https://abcxyz.supabase.co",
      serviceRoleKey: validKey,
      bucket: "trustvault-documents",
    });

    for (const badBucket of [
      "trustvault-documents/sub",
      "trustvault\\sub",
      "../trustvault",
    ]) {
      expect(() =>
        validateSupabaseConfig({
          SUPABASE_URL: "https://abcxyz.supabase.co",
          SUPABASE_SERVICE_ROLE_KEY: validKey,
          SUPABASE_BUCKET: badBucket,
        })
      ).toThrow("SUPABASE_BUCKET");
    }
  });

  test("cleanup failure after MongoDB metadata error still returns safe 500 without leaking secrets", async () => {
    const { agent, csrfToken } = await loginAs(app, "alice@example.com", userPassword);
    Document.create.mockRejectedValueOnce(new Error("DB write error"));
    mockStorageService.deletePrivateObject.mockRejectedValueOnce(
      new Error("Supabase cleanup failed https://secret.supabase.co")
    );

    const res = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "contract.pdf",
        contentType: "application/pdf",
      });

    expect(res.status).toBe(500);
    expect(res.body).toEqual({
      success: false,
      message: "Failed to save document metadata.",
    });
    expect(res.text).not.toContain("secret.supabase.co");
    expect(mockStorageService.deletePrivateObject).toHaveBeenCalledTimes(1);
  });

  test("rejects missing upload file, wrong field name, multiple files, zero-byte files, and malformed multipart bodies with HTTP 400", async () => {
    const { agent, csrfToken } = await loginAs(app, "alice@example.com", userPassword);

    // Missing file
    const missingFile = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .field("note", "no file attached");
    expect(missingFile.status).toBe(400);

    // Wrong field name
    const wrongField = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("avatar", SAMPLE_PNG_BYTES, {
        filename: "pic.png",
        contentType: "image/png",
      });
    expect(wrongField.status).toBe(400);

    // Multiple files
    const multiFiles = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("file", SAMPLE_PNG_BYTES, {
        filename: "one.png",
        contentType: "image/png",
      })
      .attach("file", SAMPLE_PNG_BYTES, {
        filename: "two.png",
        contentType: "image/png",
      });
    expect(multiFiles.status).toBe(400);

    // Zero-byte file
    const zeroByte = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .attach("file", Buffer.alloc(0), {
        filename: "empty.txt",
        contentType: "text/plain",
      });
    expect(zeroByte.status).toBe(400);

    // Malformed multipart request (missing boundary / truncated body)
    const malformedMultipart = await agent
      .post("/api/documents/upload")
      .set("x-csrf-token", csrfToken)
      .set("Content-Type", "multipart/form-data; boundary=----brokenboundary")
      .send("not-a-valid-multipart-payload");
    expect(malformedMultipart.status).toBe(400);
    expect(malformedMultipart.body).toEqual({
      success: false,
      message: "Malformed multipart upload request.",
    });

    expect(mockStorageService.uploadPrivateObject).not.toHaveBeenCalled();
  });

  test("enforces stricter rate limiting on upload and rate limiting on document reads without trusting client userId", async () => {
    const limitedApp = createApp({
      sessionStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      isProduction: false,
      loginLimiter: createLoginLimiter(),
      documentUploadLimiter: createDocumentUploadLimiter({ limit: 2, windowMs: 60000 }),
      documentReadLimiter: createDocumentReadLimiter({ limit: 3, windowMs: 60000 }),
      storageService: mockStorageService,
    });

    const alice = await loginAs(limitedApp, "alice@example.com", userPassword);

    // Two uploads succeed; third (even with spoofed userId query) is rate limited (429)
    for (let i = 0; i < 2; i += 1) {
      const ok = await alice.agent
        .post("/api/documents/upload")
        .set("x-csrf-token", alice.csrfToken)
        .attach("file", SAMPLE_TXT_BYTES, {
          filename: `note-${i}.txt`,
          contentType: "text/plain",
        });
      expect(ok.status).toBe(201);
    }

    const blockedUpload = await alice.agent
      .post(`/api/documents/upload?userId=${userBId.toString()}`)
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_TXT_BYTES, {
        filename: "note-3.txt",
        contentType: "text/plain",
      });
    expect(blockedUpload.status).toBe(429);
    expect(blockedUpload.body.success).toBe(false);

    // Three document reads succeed; fourth is rate limited (429)
    for (let i = 0; i < 3; i += 1) {
      expect((await alice.agent.get("/api/documents")).status).toBe(200);
    }
    const blockedRead = await alice.agent.get(
      `/api/documents?userId=${userBId.toString()}`
    );
    expect(blockedRead.status).toBe(429);
    expect(blockedRead.body.success).toBe(false);
  });

  test("prefers attachment delivery and CSP sandbox for PDF on /view, while keeping inline for safe image/text", async () => {
    const alice = await loginAs(app, "alice@example.com", userPassword);

    const pdfUpload = await alice.agent
      .post("/api/documents/upload")
      .set("x-csrf-token", alice.csrfToken)
      .attach("file", SAMPLE_PDF_BYTES, {
        filename: "statement.pdf",
        contentType: "application/pdf",
      });
    const pdfId = pdfUpload.body.data.document.id;

    const pdfView = await alice.agent.get(`/api/documents/${pdfId}/view`);
    expect(pdfView.status).toBe(200);
    expect(pdfView.headers["x-content-type-options"]).toBe("nosniff");
    expect(pdfView.headers["content-security-policy"]).toContain("sandbox");
    expect(pdfView.headers["content-disposition"]).toMatch(
      /^attachment; filename="statement\.pdf"/
    );
  });

  test("Document storagePath has select: false and ASCII Content-Disposition fallback strips leading dots", () => {
    expect(Document.schema.path("storagePath").options.select).toBe(false);

    expect(buildContentDisposition("attachment", "😀.txt")).toBe(
      'attachment; filename="document.txt"; filename*=UTF-8\'\'%F0%9F%98%80.txt'
    );
    expect(buildContentDisposition("attachment", "___")).toBe(
      'attachment; filename="document"; filename*=UTF-8\'\'___'
    );
    expect(buildContentDisposition("inline", "..hidden.png")).toBe(
      'inline; filename="hidden.png"; filename*=UTF-8\'\'hidden.png'
    );
  });

  test("validateStartupConfig fails safely when Supabase, audit, or session env vars are missing/invalid without leaking secrets", () => {
    const validAuditSecret =
      "audit-hmac-secret-at-least-32-characters-long-123456";

    expect(() =>
      validateStartupConfig({
        SESSION_SECRET: TEST_SESSION_SECRET,
        AUDIT_HMAC_SECRET: "",
        SUPABASE_URL: "https://abcxyz.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY: "super-secret-value-never-leak",
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toThrow("AUDIT_HMAC_SECRET");

    expect(() =>
      validateStartupConfig({
        SESSION_SECRET: TEST_SESSION_SECRET,
        AUDIT_HMAC_SECRET: validAuditSecret,
        SUPABASE_URL: "",
        SUPABASE_SERVICE_ROLE_KEY: "super-secret-value-never-leak",
        SUPABASE_BUCKET: "trustvault-documents",
      })
    ).toThrow("SUPABASE_URL");

    let errMsg = "";
    try {
      validateStartupConfig({
        SESSION_SECRET: TEST_SESSION_SECRET,
        AUDIT_HMAC_SECRET: validAuditSecret,
        SUPABASE_URL: "https://your-project-id.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY: "super-secret-value-never-leak",
        SUPABASE_BUCKET: "trustvault-documents",
      });
    } catch (err) {
      errMsg = err.message;
    }
    expect(errMsg).toContain("SUPABASE_URL");
    expect(errMsg).not.toContain("super-secret-value-never-leak");
  });
});
