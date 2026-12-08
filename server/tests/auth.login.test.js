import { jest } from "@jest/globals";
import bcrypt from "bcrypt";
import cookieParser from "cookie-parser";
import express from "express";
import session from "express-session";
import mongoose from "mongoose";
import request from "supertest";
import { createApp } from "../src/app.js";
import {
  SESSION_COOKIE_NAME,
  createMongoSessionStore,
  validateSessionSecret,
} from "../src/config/session.js";
import { createCsrfProtection, getCsrfCookieName } from "../src/config/csrf.js";
import { DUMMY_BCRYPT_HASH } from "../src/controllers/authController.js";
import { createLoginLimiter } from "../src/middleware/rateLimiters.js";
import User from "../src/models/User.js";

const TEST_SESSION_SECRET =
  "a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246a9f3c7e1b5d80246";
const TEST_CSRF_SECRET =
  "f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f00";

/**
 * Minimal session.Store backed by an in-memory Map so tests can inspect
 * stored session IDs and payloads without connecting to MongoDB Atlas.
 */
class InspectableSessionStore extends session.Store {
  constructor() {
    super();
    this.sessions = new Map();
  }

  get(sid, callback) {
    const raw = this.sessions.get(sid);
    if (!raw) return callback(null, null);
    return callback(null, JSON.parse(raw));
  }

  set(sid, sessionData, callback) {
    this.sessions.set(sid, JSON.stringify(sessionData));
    return callback?.(null);
  }

  destroy(sid, callback) {
    this.sessions.delete(sid);
    return callback?.(null);
  }
}

const extractCookiePair = (setCookieHeaders = [], cookieName) => {
  const cookieHeader = setCookieHeaders.find((header) =>
    header.startsWith(`${cookieName}=`)
  );
  if (!cookieHeader) return null;
  return cookieHeader.split(";")[0];
};

const fetchCsrf = async (agentOrApp) => {
  const res = await agentOrApp.get("/api/auth/csrf-token");
  return {
    csrfToken: res.body.data.csrfToken,
    csrfCookie: extractCookiePair(
      res.headers["set-cookie"],
      getCsrfCookieName(false)
    ),
  };
};

describe("Authentication, Sessions, /me, and Logout", () => {
  let userStore;
  let sessionStore;
  let testApp;
  let sampleUserId;
  const samplePassword = "CorrectHorseBatteryStaple!";

  beforeEach(async () => {
    userStore = new Map();
    sessionStore = new InspectableSessionStore();
    sampleUserId = new mongoose.Types.ObjectId();

    const passwordHash = await bcrypt.hash(samplePassword, 4);
    userStore.set("alice@example.com", {
      _id: sampleUserId,
      name: "Alice Example",
      email: "alice@example.com",
      passwordHash,
      role: "user",
    });

    jest.spyOn(User, "findOne").mockImplementation(({ email }) => ({
      select: async (selectFields) => {
        const record = userStore.get(email);
        if (!record) return null;
        if (selectFields === "+passwordHash") {
          return { ...record };
        }
        const { passwordHash: _omitted, ...safeRecord } = record;
        return safeRecord;
      },
    }));

    jest.spyOn(User, "findById").mockImplementation(async (id) => {
      const targetId = id?.toString();
      for (const record of userStore.values()) {
        if (record._id.toString() === targetId) {
          const { passwordHash: _omitted, ...safeRecord } = record;
          return safeRecord;
        }
      }
      return null;
    });

    testApp = createApp({
      sessionStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      isProduction: false,
      loginLimiter: createLoginLimiter(),
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("DUMMY_BCRYPT_HASH is a valid 60-char 12-round bcrypt hash for timing protection", async () => {
    expect(DUMMY_BCRYPT_HASH).toHaveLength(60);
    expect(bcrypt.getRounds(DUMMY_BCRYPT_HASH)).toBe(12);
    await expect(
      bcrypt.compare("any-password", DUMMY_BCRYPT_HASH)
    ).resolves.toBe(false);
  });

  test("logs in successfully, sets HttpOnly/SameSite=Lax cookie, omits passwordHash, and stores only userId in session", async () => {
    const agent = request.agent(testApp);
    const { csrfToken } = await fetchCsrf(agent);

    const res = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "  ALICE@Example.com ",
        password: samplePassword,
      });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.message).toBe("Login successful.");
    expect(res.body.data.user).toEqual({
      id: sampleUserId.toString(),
      name: "Alice Example",
      email: "alice@example.com",
      role: "user",
    });
    expect(typeof res.body.data.csrfToken).toBe("string");
    expect(res.text).not.toContain("passwordHash");
    expect(res.text).not.toContain(samplePassword);

    const setCookie = res.headers["set-cookie"] || [];
    const sessionCookie = setCookie.find((c) =>
      c.startsWith(`${SESSION_COOKIE_NAME}=`)
    );
    expect(sessionCookie).toBeDefined();
    expect(sessionCookie).toContain("HttpOnly");
    expect(sessionCookie).toContain("SameSite=Lax");
    expect(sessionCookie).not.toContain("; Secure");

    // Verify server-side session payload never contains password or passwordHash
    expect(sessionStore.sessions.size).toBe(1);
    const storedSession = JSON.parse([...sessionStore.sessions.values()][0]);
    expect(storedSession.userId).toBe(sampleUserId.toString());
    expect(storedSession.password).toBeUndefined();
    expect(storedSession.passwordHash).toBeUndefined();
  });

  test("sets Secure cookie attribute when running in production mode", async () => {
    const prodApp = createApp({
      sessionStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      isProduction: true,
      loginLimiter: createLoginLimiter(),
    });

    const csrfRes = await request(prodApp)
      .get("/api/auth/csrf-token")
      .set("X-Forwarded-Proto", "https");
    const csrfToken = csrfRes.body.data.csrfToken;
    const csrfCookie = extractCookiePair(
      csrfRes.headers["set-cookie"],
      getCsrfCookieName(true)
    );

    const res = await request(prodApp)
      .post("/api/auth/login")
      .set("X-Forwarded-Proto", "https")
      .set("Cookie", csrfCookie)
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: samplePassword,
      });

    expect(res.status).toBe(200);
    const sessionCookie = (res.headers["set-cookie"] || []).find((c) =>
      c.startsWith(`${SESSION_COOKIE_NAME}=`)
    );
    expect(sessionCookie).toContain("HttpOnly");
    expect(sessionCookie).toContain("SameSite=Lax");
    expect(sessionCookie).toContain("Secure");
  });

  test("rejects incorrect password with generic HTTP 401 and sets no session cookie", async () => {
    const agent = request.agent(testApp);
    const { csrfToken } = await fetchCsrf(agent);

    const res = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: "WrongPassword123!",
      });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({
      success: false,
      message: "Invalid email or password.",
    });
    expect(res.headers["set-cookie"]).toBeUndefined();
    expect(sessionStore.sessions.size).toBe(0);
  });

  test("rejects nonexistent email with identical generic HTTP 401 and sets no session cookie", async () => {
    const agent = request.agent(testApp);
    const { csrfToken } = await fetchCsrf(agent);

    const res = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "nobody@example.com",
        password: samplePassword,
      });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({
      success: false,
      message: "Invalid email or password.",
    });
    expect(res.headers["set-cookie"]).toBeUndefined();
    expect(sessionStore.sessions.size).toBe(0);
  });

  test("rejects missing, malformed, or unexpected fields (like role) on login with HTTP 400", async () => {
    const agent = request.agent(testApp);
    const { csrfToken } = await fetchCsrf(agent);

    const missingPassword = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({ email: "alice@example.com" });
    expect(missingPassword.status).toBe(400);

    const invalidEmail = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({ email: "invalid-email", password: samplePassword });
    expect(invalidEmail.status).toBe(400);

    const nosqlObject = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({ email: { $ne: "" }, password: samplePassword });
    expect(nosqlObject.status).toBe(400);

    const extraRoleField = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: samplePassword,
        role: "admin",
      });
    expect(extraRoleField.status).toBe(400);
  });

  test("regenerates session ID after login to prevent session fixation", async () => {
    const seedStore = new InspectableSessionStore();

    const seededApp = createApp({
      sessionStore: seedStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      isProduction: false,
      loginLimiter: createLoginLimiter(),
    });

    // Attach a pre-login session route sharing the same store and CSRF protection
    const fixationApp = express();
    fixationApp.use(cookieParser());
    fixationApp.use(
      session({
        name: SESSION_COOKIE_NAME,
        secret: TEST_SESSION_SECRET,
        store: seedStore,
        resave: false,
        saveUninitialized: false,
        cookie: { httpOnly: true, sameSite: "lax", secure: false },
      })
    );
    const { doubleCsrfProtection } = createCsrfProtection({
      csrfSecret: TEST_CSRF_SECRET,
      sessionSecret: TEST_SESSION_SECRET,
      isProduction: false,
    });
    fixationApp.use(doubleCsrfProtection);
    fixationApp.get("/pre-session", (req, res) => {
      req.session.fixationMarker = "attacker-controlled";
      req.session.save(() => res.status(200).json({ ok: true }));
    });
    fixationApp.use(seededApp);

    const agent = request.agent(fixationApp);
    const preRes = await agent.get("/pre-session");
    const preCookie = extractCookiePair(
      preRes.headers["set-cookie"],
      SESSION_COOKIE_NAME
    );
    expect(preCookie).toBeDefined();
    const preSids = [...seedStore.sessions.keys()];
    expect(preSids).toHaveLength(1);
    const preSid = preSids[0];

    const { csrfToken } = await fetchCsrf(agent);

    const loginRes = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: samplePassword,
      });

    expect(loginRes.status).toBe(200);
    const postCookie = extractCookiePair(
      loginRes.headers["set-cookie"],
      SESSION_COOKIE_NAME
    );
    expect(postCookie).toBeDefined();
    expect(postCookie).not.toBe(preCookie);

    // Old pre-login session ID must be gone, replaced by a brand-new SID
    const postSids = [...seedStore.sessions.keys()];
    expect(postSids).toHaveLength(1);
    expect(postSids[0]).not.toBe(preSid);
    expect(seedStore.sessions.has(preSid)).toBe(false);

    const newSessionData = JSON.parse(seedStore.sessions.get(postSids[0]));
    expect(newSessionData.userId).toBe(sampleUserId.toString());
    expect(newSessionData.fixationMarker).toBeUndefined();
  });

  test("GET /api/auth/me without a session returns 401 and ignores userId in query/body", async () => {
    const res = await request(testApp)
      .get(`/api/auth/me?userId=${sampleUserId.toString()}`)
      .send({ userId: sampleUserId.toString() });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({
      success: false,
      message: "Authentication required.",
    });
  });

  test("GET /api/auth/me with a valid session returns safe user details", async () => {
    const agent = request.agent(testApp);
    const { csrfToken } = await fetchCsrf(agent);

    const loginRes = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: samplePassword,
      });
    expect(loginRes.status).toBe(200);

    const meRes = await agent.get("/api/auth/me");
    expect(meRes.status).toBe(200);
    expect(meRes.body).toEqual({
      success: true,
      data: {
        user: {
          id: sampleUserId.toString(),
          name: "Alice Example",
          email: "alice@example.com",
          role: "user",
        },
      },
    });
    expect(meRes.text).not.toContain("passwordHash");
  });

  test("POST /api/auth/logout destroys the session, clears cookies, and blocks old session from /api/auth/me", async () => {
    const { csrfToken: preLoginCsrf, csrfCookie: preLoginCsrfCookie } =
      await fetchCsrf(request(testApp));

    const loginRes = await request(testApp)
      .post("/api/auth/login")
      .set("Cookie", preLoginCsrfCookie)
      .set("x-csrf-token", preLoginCsrf)
      .send({
        email: "alice@example.com",
        password: samplePassword,
      });
    expect(loginRes.status).toBe(200);
    expect(sessionStore.sessions.size).toBe(1);

    const sessionCookie = extractCookiePair(
      loginRes.headers["set-cookie"],
      SESSION_COOKIE_NAME
    );
    const authCsrfCookie = extractCookiePair(
      loginRes.headers["set-cookie"],
      getCsrfCookieName(false)
    );
    const authCsrfToken = loginRes.body.data.csrfToken;
    expect(sessionCookie).toBeDefined();
    expect(authCsrfCookie).toBeDefined();
    expect(authCsrfToken).toBeDefined();

    // Confirm cookie works before logout
    const beforeLogoutMe = await request(testApp)
      .get("/api/auth/me")
      .set("Cookie", sessionCookie);
    expect(beforeLogoutMe.status).toBe(200);

    // Logout using authenticated session + session-bound CSRF token
    const logoutRes = await request(testApp)
      .post("/api/auth/logout")
      .set("Cookie", [sessionCookie, authCsrfCookie])
      .set("x-csrf-token", authCsrfToken);
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.body).toEqual({
      success: true,
      message: "Logged out successfully.",
    });

    // Server-side session must be destroyed
    expect(sessionStore.sessions.size).toBe(0);

    // Clear-Cookie headers must match security attributes for session and CSRF
    const clearedSessionCookie = (logoutRes.headers["set-cookie"] || []).find(
      (c) => c.startsWith(`${SESSION_COOKIE_NAME}=`)
    );
    expect(clearedSessionCookie).toBeDefined();
    expect(clearedSessionCookie).toContain("HttpOnly");
    expect(clearedSessionCookie).toContain("SameSite=Lax");
    expect(clearedSessionCookie).toContain("Expires=Thu, 01 Jan 1970");

    const clearedCsrfCookie = (logoutRes.headers["set-cookie"] || []).find((c) =>
      c.startsWith(`${getCsrfCookieName(false)}=`)
    );
    expect(clearedCsrfCookie).toBeDefined();
    expect(clearedCsrfCookie).toContain("Expires=Thu, 01 Jan 1970");

    // Replaying old session cookie must now fail with 401
    const afterLogoutMe = await request(testApp)
      .get("/api/auth/me")
      .set("Cookie", sessionCookie);
    expect(afterLogoutMe.status).toBe(401);
  });

  test("login rate limiter returns HTTP 429 on /api/auth/login when limit is exceeded", async () => {
    const rateLimitedApp = createApp({
      sessionStore,
      sessionSecret: TEST_SESSION_SECRET,
      csrfSecret: TEST_CSRF_SECRET,
      isProduction: false,
      loginLimiter: createLoginLimiter({ limit: 2, windowMs: 60 * 1000 }),
    });

    const agent = request.agent(rateLimitedApp);
    const { csrfToken } = await fetchCsrf(agent);

    const first = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: "WrongPassword1!",
      });
    expect(first.status).toBe(401);

    const second = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: "WrongPassword2!",
      });
    expect(second.status).toBe(401);

    const blocked = await agent
      .post("/api/auth/login")
      .set("x-csrf-token", csrfToken)
      .send({
        email: "alice@example.com",
        password: samplePassword,
      });
    expect(blocked.status).toBe(429);
    expect(blocked.body.success).toBe(false);
  });

  test("fails safely when SESSION_SECRET is missing or insecure, or when MONGODB_URI is missing", () => {
    expect(() => validateSessionSecret(undefined)).toThrow();
    expect(() => validateSessionSecret("")).toThrow();
    expect(() => validateSessionSecret("short-secret")).toThrow();
    expect(() =>
      validateSessionSecret("replace_with_a_long_random_session_secret")
    ).toThrow();
    expect(() =>
      validateSessionSecret("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    ).toThrow();

    expect(() =>
      createApp({
        sessionStore,
        sessionSecret: "too-short",
      })
    ).toThrow();

    const prevUri = process.env.MONGODB_URI;
    delete process.env.MONGODB_URI;
    try {
      expect(() => createMongoSessionStore()).toThrow();
    } finally {
      if (prevUri !== undefined) {
        process.env.MONGODB_URI = prevUri;
      }
    }
  });
});
