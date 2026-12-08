import mongoose from "mongoose";
import User from "../models/User.js";

/**
 * Authentication middleware that enforces a valid server-side session
 * and attaches a safe user object to req.user.
 */
export const requireAuth = async (req, res, next) => {
  try {
    const sessionUserId = req.session?.userId;

    if (
      typeof sessionUserId !== "string" ||
      !mongoose.Types.ObjectId.isValid(sessionUserId)
    ) {
      return res.status(401).json({
        success: false,
        message: "Authentication required.",
      });
    }

    const user = await User.findById(sessionUserId);

    if (!user) {
      return res.status(401).json({
        success: false,
        message: "Authentication required.",
      });
    }

    // Attach only safe identity fields (never passwordHash)
    req.user = {
      id: user._id.toString(),
      _id: user._id,
      name: user.name,
      email: user.email,
      role: user.role,
    };

    return next();
  } catch (error) {
    return next(error);
  }
};

export default requireAuth;
