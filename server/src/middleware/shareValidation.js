import { body } from "express-validator";
import { SHARE_PERMISSIONS } from "../models/Share.js";
import {
  emailValidationRule,
  handleValidationErrors,
  rejectUnexpectedFields,
} from "./authValidation.js";

const ALLOWED_CREATE_SHARE_FIELDS = new Set(["email", "permission"]);
const ALLOWED_UPDATE_SHARE_FIELDS = new Set(["permission"]);

const permissionValidationRule = () =>
  body("permission")
    .exists({ values: "undefined" })
    .withMessage("Permission is required")
    .bail()
    .isString()
    .withMessage("Permission must be a string")
    .bail()
    .isIn(SHARE_PERMISSIONS)
    .withMessage("Permission must be either 'view' or 'download'");

export const validateCreateShare = [
  rejectUnexpectedFields(ALLOWED_CREATE_SHARE_FIELDS),
  emailValidationRule(),
  permissionValidationRule(),
  handleValidationErrors,
];

export const validateUpdateShare = [
  rejectUnexpectedFields(ALLOWED_UPDATE_SHARE_FIELDS),
  permissionValidationRule(),
  handleValidationErrors,
];
