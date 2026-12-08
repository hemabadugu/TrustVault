import bcrypt from "bcrypt";
import { matchedData } from "express-validator";
import User from "../models/User.js";

const BCRYPT_SALT_ROUNDS = 12;

/**
 * POST /api/auth/register
 * Registers a new standard user ("user" role only).
 */
export const registerUser = async (req, res, next) => {
  try {
    // Only extract validated & normalized fields from express-validator
    const { name, email, password } = matchedData(req, {
      locations: ["body"],
      onlyValidData: true,
    });

    // Fail fast before spending CPU on bcrypt if email is already registered
    const existingUser = await User.exists({ email });
    if (existingUser) {
      return res.status(409).json({
        success: false,
        message: "An account with this email already exists.",
      });
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

    // Always use createRegisteredUser() so role is enforced as "user"
    const user = await User.createRegisteredUser({
      name,
      email,
      passwordHash,
    });

    return res.status(201).json({
      success: true,
      message: "User registered successfully.",
      data: {
        user,
      },
    });
  } catch (error) {
    // Handle race-condition duplicate key errors from MongoDB unique email index
    if (error?.code === 11000) {
      return res.status(409).json({
        success: false,
        message: "An account with this email already exists.",
      });
    }

    if (error?.name === "ValidationError") {
      return res.status(400).json({
        success: false,
        message: "Invalid user registration data.",
      });
    }

    return next(error);
  }
};
