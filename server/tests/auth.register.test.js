import { jest } from "@jest/globals";
import bcrypt from "bcrypt";
import express from "express";
import request from "supertest";
import app from "../src/app.js";
import User from "../src/models/User.js";
import { createRegisterLimiter } from "../src/middleware/rateLimiters.js";

const registerWithCsrf = async (targetApp, body) => {
  const agent = request.agent(targetApp);
  const csrfRes = await agent.get("/api/auth/csrf-token");
  const csrfToken = csrfRes.body.data.csrfToken;
  return agent
    .post("/api/auth/register")
    .set("x-csrf-token", csrfToken)
    .send(body);
};

describe("POST /api/auth/register", () => {
  // In-memory store simulating MongoDB User persistence using real Mongoose User docs
  let userStore;
  let existsSpy;
  let createSpy;

  beforeEach(() => {
    userStore = new Map();

    existsSpy = jest.spyOn(User, "exists").mockImplementation(async ({ email }) => {
      return userStore.has(email) ? { _id: userStore.get(email)._id } : null;
    });

    createSpy = jest.spyOn(User, "create").mockImplementation(async (data) => {
      const doc = new User(data);
      await doc.validate();

      if (userStore.has(doc.email)) {
        const dupError = new Error("E11000 duplicate key error");
        dupError.code = 11000;
        throw dupError;
      }

      userStore.set(doc.email, {
        _id: doc._id,
        name: doc.name,
        email: doc.email,
        passwordHash: doc.passwordHash,
        role: doc.role,
      });

      return doc;
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("GET /api/health continues to work", async () => {
    const res = await request(app).get("/api/health");

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      success: true,
      message: "TrustVault backend is running",
    });
  });

  test("registers a valid user, hashes password with bcrypt (12 rounds), assigns role 'user', and omits passwordHash", async () => {
    const plainPassword = "CorrectHorseBatteryStaple!";

    const res = await registerWithCsrf(app, {
      name: "  Alice Example  ",
      email: "  ALICE@Example.COM ",
      password: plainPassword,
    });

    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(res.body.data.user).toMatchObject({
      name: "Alice Example",
      email: "alice@example.com",
      role: "user",
    });

    // Response must never expose passwordHash
    expect(res.body.data.user.passwordHash).toBeUndefined();
    expect(res.text).not.toContain("passwordHash");
    expect(res.text).not.toContain(plainPassword);

    // Stored record must contain a valid 12-round bcrypt hash, not plaintext
    const storedUser = userStore.get("alice@example.com");
    expect(storedUser).toBeDefined();
    expect(storedUser.role).toBe("user");
    expect(storedUser.passwordHash).not.toBe(plainPassword);
    expect(storedUser.passwordHash).toMatch(/^\$2[aby]\$12\$/);
    await expect(
      bcrypt.compare(plainPassword, storedUser.passwordHash)
    ).resolves.toBe(true);

    expect(existsSpy).toHaveBeenCalledTimes(1);
    expect(createSpy).toHaveBeenCalledTimes(1);
  });

  test("rejects duplicate email with HTTP 409", async () => {
    const payload = {
      name: "Alice Example",
      email: "alice@example.com",
      password: "ValidPassword123",
    };

    const first = await registerWithCsrf(app, payload);
    expect(first.status).toBe(201);

    const duplicate = await registerWithCsrf(app, {
      name: "Alice Two",
      email: "ALICE@example.com",
      password: "AnotherValidPassword123",
    });

    expect(duplicate.status).toBe(409);
    expect(duplicate.body.success).toBe(false);
    expect(createSpy).toHaveBeenCalledTimes(1);
  });

  test("handles MongoDB race-condition duplicate key error (code 11000) with HTTP 409", async () => {
    existsSpy.mockResolvedValueOnce(null);
    createSpy.mockRejectedValueOnce(
      Object.assign(new Error("E11000 duplicate key error"), { code: 11000 })
    );

    const res = await registerWithCsrf(app, {
      name: "Race Condition User",
      email: "race@example.com",
      password: "ValidPassword123",
    });

    expect(res.status).toBe(409);
    expect(res.body.success).toBe(false);
  });

  test("rejects invalid email with HTTP 400", async () => {
    const res = await registerWithCsrf(app, {
      name: "Bob User",
      email: "not-a-valid-email",
      password: "ValidPassword123",
    });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
    expect(createSpy).not.toHaveBeenCalled();
  });

  test("rejects short password (< 12 chars) with HTTP 400", async () => {
    const res = await registerWithCsrf(app, {
      name: "Bob User",
      email: "bob@example.com",
      password: "TooShort123",
    });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
    expect(createSpy).not.toHaveBeenCalled();
  });

  test("rejects password exceeding 72 UTF-8 bytes with HTTP 400", async () => {
    // 19 4-byte emojis = 19 characters, but 76 UTF-8 bytes (> 72-byte bcrypt limit)
    const multiBytePassword = "🔒".repeat(19);

    const res = await registerWithCsrf(app, {
      name: "Bob User",
      email: "bob@example.com",
      password: multiBytePassword,
    });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
    expect(res.text).not.toContain(multiBytePassword);
    expect(createSpy).not.toHaveBeenCalled();
  });

  test("rejects unexpected role field (and other extra fields) with HTTP 400", async () => {
    const resWithRole = await registerWithCsrf(app, {
      name: "Mallory",
      email: "mallory@example.com",
      password: "ValidPassword123",
      role: "admin",
    });

    expect(resWithRole.status).toBe(400);
    expect(resWithRole.body.success).toBe(false);

    const resWithExtra = await registerWithCsrf(app, {
      name: "Mallory",
      email: "mallory2@example.com",
      password: "ValidPassword123",
      isAdmin: true,
    });

    expect(resWithExtra.status).toBe(400);
    expect(resWithExtra.body.success).toBe(false);
    expect(createSpy).not.toHaveBeenCalled();
  });

  test("rejects non-string / operator-object injection payloads with HTTP 400", async () => {
    const res = await registerWithCsrf(app, {
      name: "Bob User",
      email: { $ne: "" },
      password: "ValidPassword123",
    });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
    expect(createSpy).not.toHaveBeenCalled();
  });

  test("registration rate limiter returns HTTP 429 when limit is exceeded", async () => {
    const limitedApp = express();
    limitedApp.use(express.json());
    limitedApp.post(
      "/register",
      createRegisterLimiter({ limit: 2, windowMs: 60 * 1000 }),
      (_req, res) => res.status(201).json({ success: true })
    );

    expect((await request(limitedApp).post("/register").send({})).status).toBe(201);
    expect((await request(limitedApp).post("/register").send({})).status).toBe(201);

    const blocked = await request(limitedApp).post("/register").send({});
    expect(blocked.status).toBe(429);
    expect(blocked.body.success).toBe(false);
  });
});
