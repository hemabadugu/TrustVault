import { jest } from "@jest/globals";
import bcrypt from "bcrypt";
import cookieParser from "cookie-parser";
import express from "express";
import session from "express-session";
import mongoose from "mongoose";
import request from "supertest";
import { createApp } from "../src/app.js";
import {
  createCsrfProtection,
  getCsrfCookieName,
  resolveCsrfSecret,
} from "../src/config/csrf.js";
import { createSessionMiddleware } from "../src/config/session.js";
import { createLoginLimiter, createRegisterLimiter } from "../src/middleware/rateLimiters.js";
import requireAuth from "../src/middleware/requireAuth.js";
import User from "../src/models/User.js";

const TEST_SESSION_SECRET =
  "a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246";
const TEST_CSRF_SECRET =
  "f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f00";

class MemoryMapStore extends session.Store {
  constructor() {
    super();
    this.sessions = new Map();
  }

  get(sid, cb) {
    const data = this.sessions.get(sid);
    cb(null, data ? JSON.parse(data) : null);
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

describe("CSRF Protection", () => {
  let userStore;
  let sessionStore;
  let testApp;
  let sampleUserId;
  const samplePassword = "CorrectHorseBatteryStaple!";

  beforeEach(async () => {
    userStore = new Map();
    sessionStore = new MemoryMapStore();
    sampleUserId = new mongoose.Types.ObjectId();

    const passwordHash = await bcrypt.hash(samplePassword, 4);
    userStore.set("alice@example.com", {
      _id: sampleUserId,
      name: "Alice Example",
      email: "alice@example.com",
      passwordHash,
      role: "user",
    });

    jest.spyOn(User, "exists").mockImplementation(async ({ email }) => {
      return userStore.has(email) ? { _id: userStore.get(email)._id } : null;
    });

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

    jest.spyOn(User, "findOne").mockImplementation(({ email }) => ({
      select: async (selectFields) => {
        const record = userStore.get(email);
        if (!record) return null;
        if (selectFields === "+passwordHash") return { ...record };
        const { passwordHash: _omitted, ...safe } = record;
        return safe;
      },
    }));

    jest.spyOn(User, "findById").mockImplementation(async (id) => {
      for (const record of userStore.values()) {
        if (record._id.toString() === id?.toString()) {
          const { passwordHash: _omitted, ...safe } = record;
          return safe;
        }
      }
      return null;
    });

    testApp = createApp({
      sessionStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      isProduction: false,
      registerLimiter: createRegisterLimiter(),
      loginLimiter: createLoginLimiter(),
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("GET /api/auth/csrf-token returns token, sets HttpOnly cookie, and does not create an empty session", async () => {
    const res = await request(testApp).get("/api/auth/csrf-token");

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(typeof res.body.data.csrfToken).toBe("string");
    expect(res.body.data.csrfToken.length).toBeGreaterThan(20);

    const csrfCookie = (res.headers["set-cookie"] || []).find((c) =>
      c.startsWith(`${getCsrfCookieName(false)}=`)
    );
    expect(csrfCookie).toBeDefined();
    expect(csrfCookie).toContain("HttpOnly");
    expect(csrfCookie).toContain("SameSite=Lax");

    // Ensure unauthenticated CSRF token fetch does not bloat MongoDB sessions
    expect(sessionStore.sessions.size).toBe(0);
  });

  test("GET /api/auth/csrf-token returns Cache-Control: no-store header", async () => {
    const res = await request(testApp).get("/api/auth/csrf-token");

    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
  });

  test("rejects missing CSRF token on registration, login, and logout with HTTP 403", async () => {
    const regRes = await request(testApp).post("/api/auth/register").send({
      name: "Bob Example",
      email: "bob@example.com",
      password: "ValidPassword123",
    });
    expect(regRes.status).toBe(403);
    expect(regRes.body).toEqual({
      success: false,
      message: "Invalid or missing CSRF token.",
    });

    const loginRes = await request(testApp).post("/api/auth/login").send({
      email: "alice@example.com",
      password: samplePassword,
    });
    expect(loginRes.status).toBe(403);

    const logoutRes = await request(testApp).post("/api/auth/logout");
    expect(logoutRes.status).toBe(403);
  });

  test("rejects invalid or tampered CSRF token header with HTTP 403", async () => {
    const agent = request.agent(testApp);
    await agent.get("/api/auth/csrf-token");

    const badTokenRes = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", "tampered.invalid.token")
      .send({
        email: "alice@example.com",
        password: samplePassword,
      });

    expect(badTokenRes.status).toBe(403);
    expect(badTokenRes.body.success).toBe(false);
  });

  test("rejects CSRF header without matching CSRF cookie with HTTP 403", async () => {
    const tokenRes = await request(testApp).get("/api/auth/csrf-token");
    const csrfToken = tokenRes.body.data.csrfToken;

    // Send header without sending the cookie
    const res = await request(testApp)
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: samplePassword,
      });

    expect(res.status).toBe(403);
  });

  test("blocks pre-login anonymous CSRF token on authenticated POST /api/auth/logout", async () => {
    const agent = request.agent(testApp);
    const preAuthCsrfRes = await agent.get("/api/auth/csrf-token");
    const preAuthToken = preAuthCsrfRes.body.data.csrfToken;
    const preAuthCookie = (preAuthCsrfRes.headers["set-cookie"] || []).find(
      (c) => c.startsWith(`${getCsrfCookieName(false)}=`)
    );

    // Log in with the pre-auth CSRF token
    const loginRes = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", preAuthToken)
      .send({
        email: "alice@example.com",
        password: samplePassword,
      });
    expect(loginRes.status).toBe(200);

    // Attempt to reuse the pre-login anonymous CSRF token+cookie on an authenticated route
    const sessionCookie = (loginRes.headers["set-cookie"] || []).find((c) =>
      c.startsWith("trustvault.sid=")
    );
    const downgradeAttempt = await request(testApp)
      .post("/api/auth/logout")
      .set("Cookie", [sessionCookie, preAuthCookie])
      .set("x-csrf-token", preAuthToken);

    expect(downgradeAttempt.status).toBe(403);
  });

  test("valid CSRF tokens work end-to-end across register, login, and future state-changing authenticated routes", async () => {
    // Demonstrate how upload/share/revoke/delete routes inherit the same CSRF protection
    const appWithDocRoutes = express();
    appWithDocRoutes.use(express.json());
    appWithDocRoutes.use(cookieParser());
    appWithDocRoutes.use(
      createSessionMiddleware({
        store: sessionStore,
        secret: TEST_SESSION_SECRET,
        isProduction: false,
      })
    );
    const { doubleCsrfProtection, invalidCsrfTokenError } = createCsrfProtection({
      csrfSecret: TEST_CSRF_SECRET,
      sessionSecret: TEST_SESSION_SECRET,
      isProduction: false,
    });
    appWithDocRoutes.use(doubleCsrfProtection);
    appWithDocRoutes.get("/api/auth/csrf-token", (req, res) => {
      res.status(200).json({ success: true, data: { csrfToken: req.csrfToken({ overwrite: true }) } });
    });
    appWithDocRoutes.post("/api/test-login", (req, res) => {
      req.session.userId = sampleUserId.toString();
      req.session.save(() => {
        res.status(200).json({
          success: true,
          data: { csrfToken: req.csrfToken({ overwrite: true }) },
        });
      });
    });
    appWithDocRoutes.post("/api/documents/upload", requireAuth, (_req, res) =>
      res.status(201).json({ success: true })
    );
    appWithDocRoutes.patch("/api/documents/1/share", requireAuth, (_req, res) =>
      res.status(200).json({ success: true })
    );
    appWithDocRoutes.delete("/api/documents/1", requireAuth, (_req, res) =>
      res.status(200).json({ success: true })
    );
    appWithDocRoutes.use((err, _req, res, _next) => {
      if (err?.code === "EBADCSRFTOKEN" || err === invalidCsrfTokenError) {
        return res.status(403).json({ success: false, message: "Invalid or missing CSRF token." });
      }
      return res.status(500).json({ success: false });
    });

    const agent = request.agent(appWithDocRoutes);
    const csrf1 = (await agent.get("/api/auth/csrf-token")).body.data.csrfToken;
    const loginRes = await agent
      .post("/api/test-login")
      .set("x-csrf-token", csrf1)
      .send({});
    const sessionCsrfToken = loginRes.body.data.csrfToken;

    // Missing CSRF token on upload/share/delete must be rejected with 403
    expect((await agent.post("/api/documents/upload").send({})).status).toBe(403);
    expect((await agent.patch("/api/documents/1/share").send({})).status).toBe(403);
    expect((await agent.delete("/api/documents/1")).status).toBe(403);

    // Valid session-bound CSRF token succeeds on POST, PATCH, DELETE
    expect(
      (
        await agent
          .post("/api/documents/upload")
          .set("x-csrf-token", sessionCsrfToken)
          .send({})
      ).status
    ).toBe(201);
    expect(
      (
        await agent
          .patch("/api/documents/1/share")
          .set("x-csrf-token", sessionCsrfToken)
          .send({})
      ).status
    ).toBe(200);
    expect(
      (
        await agent
          .delete("/api/documents/1")
          .set("x-csrf-token", sessionCsrfToken)
      ).status
    ).toBe(200);
  });

  test("derives a distinct domain-separated CSRF secret when CSRF_SECRET is omitted, and rejects weak explicit CSRF_SECRET", () => {
    const derived = resolveCsrfSecret({
      csrfSecret: undefined,
      sessionSecret: TEST_SESSION_SECRET,
    });
    expect(derived).not.toBe(TEST_SESSION_SECRET);
    expect(derived).toHaveLength(64);

    expect(() =>
      resolveCsrfSecret({
        csrfSecret: "weak",
        sessionSecret: TEST_SESSION_SECRET,
      })
    ).toThrow();
  });
});
