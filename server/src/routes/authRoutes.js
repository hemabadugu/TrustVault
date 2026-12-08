import { Router } from "express";
import { registerUser } from "../controllers/authController.js";
import { validateRegister } from "../middleware/authValidation.js";
import { registerLimiter } from "../middleware/rateLimiters.js";

const router = Router();

// Public user registration (rate-limited, strictly validated, role-locked)
router.post("/register", registerLimiter, validateRegister, registerUser);

export default router;
