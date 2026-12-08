import { body, validationResult } from "express-validator";

const ALLOWED_REGISTER_FIELDS = new Set(["name", "email", "password"]);

/**
 * Rejects non-object bodies and any unexpected keys (such as "role")
 * before validation runs so callers cannot mass-assign fields.
 */
export const rejectUnexpectedRegisterFields = (req, res, next) => {
  if (
    !req.body ||
    typeof req.body !== "object" ||
    Array.isArray(req.body)
  ) {
    return res.status(400).json({
      success: false,
      message: "Request body must be a JSON object.",
    });
  }

  const unexpectedFields = Object.keys(req.body).filter(
    (key) => !ALLOWED_REGISTER_FIELDS.has(key)
  );

  if (unexpectedFields.length > 0) {
    return res.status(400).json({
      success: false,
      message: `Unexpected field(s) in request body: ${unexpectedFields.join(", ")}`,
    });
  }

  return next();
};

/**
 * Validation and normalization rules for POST /api/auth/register.
 * Passwords are intentionally NOT trimmed so spaces remain exact,
 * and password values are never echoed in error responses.
 */
export const registerValidationRules = [
  body("name")
    .exists({ values: "undefined" })
    .withMessage("Name is required")
    .bail()
    .isString()
    .withMessage("Name must be a string")
    .bail()
    .trim()
    .isLength({ min: 2, max: 100 })
    .withMessage("Name must be between 2 and 100 characters"),

  body("email")
    .exists({ values: "undefined" })
    .withMessage("Email is required")
    .bail()
    .isString()
    .withMessage("Email must be a string")
    .bail()
    .trim()
    .toLowerCase()
    .isLength({ max: 254 })
    .withMessage("Email cannot exceed 254 characters")
    .bail()
    .isEmail()
    .withMessage("Please provide a valid email address"),

  body("password")
    .exists({ values: "undefined" })
    .withMessage("Password is required")
    .bail()
    .isString()
    .withMessage("Password must be a string")
    .bail()
    .custom((value) => {
      if (value.trim().length === 0) {
        throw new Error("Password cannot be blank or whitespace only");
      }
      if (value.length < 12) {
        throw new Error("Password must be at least 12 characters long");
      }
      // bcrypt silently truncates inputs longer than 72 UTF-8 bytes
      if (Buffer.byteLength(value, "utf8") > 72) {
        throw new Error("Password cannot exceed 72 UTF-8 bytes");
      }
      return true;
    }),
];

/**
 * Formats express-validator failures without leaking sensitive values.
 */
export const handleValidationErrors = (req, res, next) => {
  const errors = validationResult(req);

  if (!errors.isEmpty()) {
    const formattedErrors = errors.array().map((err) => ({
      field: err.path,
      message: err.msg,
    }));

    return res.status(400).json({
      success: false,
      message: formattedErrors[0].message,
      errors: formattedErrors,
    });
  }

  return next();
};

export const validateRegister = [
  rejectUnexpectedRegisterFields,
  ...registerValidationRules,
  handleValidationErrors,
];
