import bcrypt from "bcrypt";
import dotenv from "dotenv";
import mongoose from "mongoose";
import readline from "node:readline/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import connectDB from "../config/db.js";
import User from "../models/User.js";

export const CONFIRM_FLAG = "--confirm-local-admin-bootstrap";
const BCRYPT_SALT_ROUNDS = 12;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Validates interactive admin bootstrap inputs using the same name, email,
 * and password rules enforced by public registration.
 */
export const validateAdminInput = ({ name, email, password }) => {
  if (typeof name !== "string" || name.trim().length < 2 || name.trim().length > 100) {
    throw new Error("Admin name must be between 2 and 100 characters.");
  }

  if (typeof email !== "string") {
    throw new Error("Admin email is required.");
  }

  const normalizedEmail = email.trim().toLowerCase();
  if (
    normalizedEmail.length === 0 ||
    normalizedEmail.length > 254 ||
    !EMAIL_REGEX.test(normalizedEmail)
  ) {
    throw new Error("Please provide a valid admin email address.");
  }

  if (typeof password !== "string" || password.length === 0) {
    throw new Error("Admin password is required.");
  }

  if (password.trim().length === 0) {
    throw new Error("Admin password cannot be blank or whitespace only.");
  }

  if (password.length < 12) {
    throw new Error("Admin password must be at least 12 characters long.");
  }

  if (Buffer.byteLength(password, "utf8") > 72) {
    throw new Error("Admin password cannot exceed 72 UTF-8 bytes.");
  }

  return {
    name: name.trim(),
    email: normalizedEmail,
    password,
  };
};

const readHiddenPassword = (question) =>
  new Promise((resolvePrompt, rejectPrompt) => {
    const stdin = process.stdin;
    const stdout = process.stdout;

    if (!stdin.isTTY || typeof stdin.setRawMode !== "function") {
      const rl = readline.createInterface({ input: stdin, output: stdout });
      rl.question(question)
        .then((answer) => {
          rl.close();
          resolvePrompt(answer);
        })
        .catch((err) => {
          rl.close();
          rejectPrompt(err);
        });
      return;
    }

    stdout.write(question);
    const wasRaw = Boolean(stdin.isRaw);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");

    let value = "";
    const cleanup = () => {
      stdin.removeListener("data", onData);
      stdin.setRawMode(wasRaw);
      stdin.pause();
    };

    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\u0003") {
          cleanup();
          stdout.write("\n");
          rejectPrompt(new Error("Admin bootstrap aborted by user."));
          return;
        }
        if (ch === "\r" || ch === "\n") {
          cleanup();
          stdout.write("\n");
          resolvePrompt(value);
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (value.length > 0) {
            value = value.slice(0, -1);
          }
          continue;
        }
        value += ch;
      }
    };

    stdin.on("data", onData);
  });

/**
 * Prompts interactively for initial admin name, email, and password.
 */
export const promptAdminCredentials = async () => {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  try {
    const name = await rl.question("Admin name: ");
    const email = await rl.question("Admin email: ");
    rl.close();

    const password = await readHiddenPassword(
      "Admin password (min 12 chars, max 72 UTF-8 bytes): "
    );

    return { name, email, password };
  } catch (error) {
    rl.close();
    throw error;
  }
};

const defaultDisconnect = async () => {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
};

/**
 * Provisions a single initial local administrator account safely.
 * Refuses production environments, missing confirmation flags, or existing admins.
 */
export const bootstrapAdmin = async ({
  env = process.env,
  argv = process.argv.slice(2),
  connect = connectDB,
  disconnect = defaultDisconnect,
  userModel = User,
  promptCredentials = promptAdminCredentials,
} = {}) => {
  if (String(env.NODE_ENV || "").trim().toLowerCase() === "production") {
    throw new Error("Refusing admin bootstrap in production environment.");
  }

  if (!Array.isArray(argv) || !argv.includes(CONFIRM_FLAG)) {
    throw new Error(`Missing required confirmation flag: ${CONFIRM_FLAG}`);
  }

  await connect();

  try {
    const existingAdmin = await userModel.exists({ role: "admin" });
    if (existingAdmin) {
      throw new Error(
        "An administrator account already exists. Aborting bootstrap."
      );
    }

    const rawInput = await promptCredentials();
    const { name, email, password } = validateAdminInput(rawInput);

    const existingEmail = await userModel.exists({ email });
    if (existingEmail) {
      throw new Error("An account with this email already exists.");
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

    const admin = await userModel.create({
      name,
      email,
      passwordHash,
      role: "admin",
    });

    return {
      id: admin._id.toString(),
      name: admin.name,
      email: admin.email,
      role: admin.role,
    };
  } finally {
    await disconnect();
  }
};

const isMainModule =
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const __dirname = dirname(fileURLToPath(import.meta.url));
  dotenv.config({ path: resolve(__dirname, "../../.env") });

  bootstrapAdmin()
    .then((createdAdmin) => {
      console.log(
        `Initial local admin created: ${createdAdmin.email} (${createdAdmin.id})`
      );
      process.exit(0);
    })
    .catch((error) => {
      console.error("Admin bootstrap failed:", error.message);
      process.exit(1);
    });
}
