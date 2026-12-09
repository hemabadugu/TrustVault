import { Router } from "express";
import { createAuthController } from "../controllers/authController.js";
import {
  validateLogin,
  validateRegister,
} from "../middleware/authValidation.js";
import {
  loginLimiter as defaultLoginLimiter,
  registerLimiter as defaultRegisterLimiter,
} from "../middleware/rateLimiters.js";
import requireAuth from "../middleware/requireAuth.js";

export const createAuthRoutes = ({
  registerLimiter = defaultRegisterLimiter,
  loginLimiter = defaultLoginLimiter,
  auditService,
} = {}) => {
  const router = Router();
  const {
    registerUser,
    loginUser,
    getCsrfToken,
    getCurrentUser,
    logoutUser,
  } = createAuthController(auditService);

  // CSRF token retrieval endpoint for frontend clients
  router.get("/csrf-token", getCsrfToken);

  // Public user registration (rate-limited, strictly validated, role-locked)
  router.post("/register", registerLimiter, validateRegister, registerUser);

  // Public user login (rate-limited, strictly validated, regenerates session)
  router.post("/login", loginLimiter, validateLogin, loginUser);

  // Protected current user endpoint
  router.get("/me", requireAuth, getCurrentUser);

  // Protected logout endpoint (destroys session and clears cookie)
  router.post("/logout", requireAuth, logoutUser);

  return router;
};
