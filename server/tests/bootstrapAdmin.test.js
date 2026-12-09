import { jest } from "@jest/globals";
import bcrypt from "bcrypt";
import mongoose from "mongoose";
import User from "../src/models/User.js";
import {
  CONFIRM_FLAG,
  bootstrapAdmin,
} from "../src/scripts/bootstrapAdmin.js";

describe("Isolated Local Admin Bootstrap Script", () => {
  let userStore;
  let connectMock;
  let disconnectMock;
  let fakeUserModel;

  beforeEach(() => {
    userStore = [];
    connectMock = jest.fn(async () => {});
    disconnectMock = jest.fn(async () => {});

    fakeUserModel = {
      exists: jest.fn(async (query = {}) => {
        const match = userStore.find((u) => {
          if (query.role && u.role !== query.role) return false;
          if (query.email && u.email !== query.email) return false;
          return true;
        });
        return match ? { _id: match._id } : null;
      }),
      create: jest.fn(async (data) => {
        const doc = new User(data);
        await doc.validate();
        userStore.push({
          _id: doc._id,
          name: doc.name,
          email: doc.email,
          passwordHash: doc.passwordHash,
          role: doc.role,
        });
        return doc;
      }),
    };
  });

  test("refuses execution when NODE_ENV is production without connecting to DB", async () => {
    const promptMock = jest.fn();

    await expect(
      bootstrapAdmin({
        env: { NODE_ENV: "production" },
        argv: [CONFIRM_FLAG],
        connect: connectMock,
        disconnect: disconnectMock,
        userModel: fakeUserModel,
        promptCredentials: promptMock,
      })
    ).rejects.toThrow("production");

    expect(connectMock).not.toHaveBeenCalled();
    expect(promptMock).not.toHaveBeenCalled();
    expect(fakeUserModel.create).not.toHaveBeenCalled();
  });

  test("refuses execution when confirmation flag is missing", async () => {
    const promptMock = jest.fn();

    await expect(
      bootstrapAdmin({
        env: { NODE_ENV: "development" },
        argv: [],
        connect: connectMock,
        disconnect: disconnectMock,
        userModel: fakeUserModel,
        promptCredentials: promptMock,
      })
    ).rejects.toThrow(CONFIRM_FLAG);

    expect(connectMock).not.toHaveBeenCalled();
    expect(promptMock).not.toHaveBeenCalled();
    expect(fakeUserModel.create).not.toHaveBeenCalled();
  });

  test("refuses execution if any admin account already exists and still disconnects cleanly", async () => {
    userStore.push({
      _id: new mongoose.Types.ObjectId(),
      name: "Existing Admin",
      email: "existing-admin@example.com",
      passwordHash: "hash",
      role: "admin",
    });

    const promptMock = jest.fn();

    await expect(
      bootstrapAdmin({
        env: { NODE_ENV: "development" },
        argv: [CONFIRM_FLAG],
        connect: connectMock,
        disconnect: disconnectMock,
        userModel: fakeUserModel,
        promptCredentials: promptMock,
      })
    ).rejects.toThrow("already exists");

    expect(connectMock).toHaveBeenCalledTimes(1);
    expect(disconnectMock).toHaveBeenCalledTimes(1);
    expect(promptMock).not.toHaveBeenCalled();
    expect(fakeUserModel.create).not.toHaveBeenCalled();
  });

  test("rejects invalid name, invalid email, weak/oversized passwords, and duplicate email while disconnecting cleanly", async () => {
    userStore.push({
      _id: new mongoose.Types.ObjectId(),
      name: "Standard User",
      email: "taken@example.com",
      passwordHash: "hash",
      role: "user",
    });

    const invalidInputs = [
      { name: "A", email: "admin@example.com", password: "ValidAdminPassword123!" },
      { name: "Admin User", email: "bad-email", password: "ValidAdminPassword123!" },
      { name: "Admin User", email: "admin@example.com", password: "Short123" },
      { name: "Admin User", email: "admin@example.com", password: "            " },
      { name: "Admin User", email: "admin@example.com", password: "🔒".repeat(19) },
      { name: "Admin User", email: "TAKEN@example.com", password: "ValidAdminPassword123!" },
    ];

    for (const input of invalidInputs) {
      disconnectMock.mockClear();
      await expect(
        bootstrapAdmin({
          env: { NODE_ENV: "development" },
          argv: [CONFIRM_FLAG],
          connect: connectMock,
          disconnect: disconnectMock,
          userModel: fakeUserModel,
          promptCredentials: async () => input,
        })
      ).rejects.toThrow();

      expect(disconnectMock).toHaveBeenCalledTimes(1);
    }

    expect(fakeUserModel.create).not.toHaveBeenCalled();
  });

  test("creates initial admin with 12-round bcrypt hash, preserves role immutability, and disconnects cleanly", async () => {
    const plainPassword = "SuperSecureAdminPass123!";

    const created = await bootstrapAdmin({
      env: { NODE_ENV: "development" },
      argv: [CONFIRM_FLAG],
      connect: connectMock,
      disconnect: disconnectMock,
      userModel: fakeUserModel,
      promptCredentials: async () => ({
        name: "  Local Admin  ",
        email: "  ADMIN@TrustVault.Local ",
        password: plainPassword,
      }),
    });

    expect(connectMock).toHaveBeenCalledTimes(1);
    expect(disconnectMock).toHaveBeenCalledTimes(1);
    expect(created).toMatchObject({
      name: "Local Admin",
      email: "admin@trustvault.local",
      role: "admin",
    });
    expect(created.passwordHash).toBeUndefined();

    expect(userStore).toHaveLength(1);
    const stored = userStore[0];
    expect(stored.role).toBe("admin");
    expect(stored.passwordHash).not.toBe(plainPassword);
    expect(stored.passwordHash).toMatch(/^\$2[aby]\$12\$/);
    await expect(
      bcrypt.compare(plainPassword, stored.passwordHash)
    ).resolves.toBe(true);
    expect(User.schema.path("role").options.immutable).toBe(true);
  });
});
