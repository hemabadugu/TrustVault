import mongoose from "mongoose";

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const sanitizeUserTransform = (_doc, ret) => {
  delete ret.passwordHash;
  delete ret.__v;
  return ret;
};

const userSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, "Name is required"],
      trim: true,
      minlength: [2, "Name must be at least 2 characters long"],
      maxlength: [100, "Name cannot exceed 100 characters"],
    },
    email: {
      type: String,
      required: [true, "Email is required"],
      trim: true,
      lowercase: true,
      unique: true,
      maxlength: [254, "Email cannot exceed 254 characters"],
      match: [EMAIL_REGEX, "Please provide a valid email address"],
    },
    passwordHash: {
      type: String,
      required: [true, "Password hash is required"],
      select: false,
    },
    role: {
      type: String,
      enum: {
        values: ["user", "admin"],
        message: "Role must be either 'user' or 'admin'",
      },
      default: "user",
      // Prevent role escalation via standard profile or update queries
      immutable: true,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform: sanitizeUserTransform,
    },
    toObject: {
      transform: sanitizeUserTransform,
    },
  }
);

// Explicit index on role alongside the unique email index for role-based queries
userSchema.index({ role: 1 });

/**
 * Safe factory for public user registration.
 * Explicitly picks allowed fields and forces role to "user"
 * so callers cannot mass-assign elevated roles.
 */
userSchema.statics.createRegisteredUser = async function ({
  name,
  email,
  passwordHash,
}) {
  return this.create({
    name,
    email,
    passwordHash,
    role: "user",
  });
};

const User = mongoose.model("User", userSchema);

export default User;
