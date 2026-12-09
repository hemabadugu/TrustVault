import { body, validationResult } from "express-validator";

const ALLOWED_REGISTER_FIELDS = new Set(["name", "email", "password"]);
const ALLOWED_LOGIN_FIELDS = new Set(["email", "password"]);

/**
 * Rejects non-object bodies and any unexpected keys outside the allowlist
 * so callers cannot mass-assign fields such as "role".
 */
export const rejectUnexpectedFields = (allowedFields) => (req, res, next) => {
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
    (key) => !allowedFields.has(key)
  );

  if (unexpectedFields.length > 0) {
    return res.status(400).json({
      success: false,
      message: `Unexpected field(s) in request body: ${unexpectedFields.join(", ")}`,
    });
  }

  return next();
};

export const rejectUnexpectedRegisterFields = rejectUnexpectedFields(
  ALLOWED_REGISTER_FIELDS
);

export const rejectUnexpectedLoginFields = rejectUnexpectedFields(
  ALLOWED_LOGIN_FIELDS
);

export const emailValidationRule = () =>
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
    .withMessage("Please provide a valid email address");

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

  emailValidationRule(),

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
 * Validation and normalization rules for POST /api/auth/login.
 * Avoids revealing registration password length policy on login;
 * rejects only missing, non-string, or empty passwords.
 */
export const loginValidationRules = [
  emailValidationRule(),

  body("password")
    .exists({ values: "undefined" })
    .withMessage("Password is required")
    .bail()
    .isString()
    .withMessage("Password must be a string")
    .bail()
    .custom((value) => {
      if (value.length === 0) {
        throw new Error("Password is required");
      }
      if (Buffer.byteLength(value, "utf8") > 1024) {
        throw new Error("Password exceeds maximum allowed length");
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

export const validateLogin = [
  rejectUnexpectedLoginFields,
  ...loginValidationRules,
  handleValidationErrors,
];
