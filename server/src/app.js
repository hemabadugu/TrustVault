import express from "express";
import dotenv from "dotenv";
import helmet from "helmet";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import connectDB from "./config/db.js";
import authRoutes from "./routes/authRoutes.js";

dotenv.config();

const app = express();

// Parse incoming JSON request bodies
// Set defensive HTTP security headers
app.use(helmet());

// Parse incoming JSON request bodies with a strict size limit
app.use(express.json({ limit: "16kb" }));

// Health check endpoint
app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "TrustVault backend is running",
  });
});

// Authentication routes
app.use("/api/auth", authRoutes);

// Safe global error handler (never leaks stack traces or request secrets)
app.use((err, _req, res, _next) => {
  if (err?.type === "entity.parse.failed") {
    return res.status(400).json({
      success: false,
      message: "Invalid JSON payload.",
    });
  }

  if (err?.type === "entity.too.large") {
    return res.status(413).json({
      success: false,
      message: "Request payload too large.",
    });
  }

  console.error("Unhandled error:", err?.message || "Unknown error");
  return res.status(500).json({
    success: false,
    message: "Internal server error.",
  });
});

// Start server only when this file is executed directly
const isMainModule =
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const startServer = async () => {
    try {
      await connectDB();

      const PORT = process.env.PORT || 5000;

      app.listen(PORT, () => {
        console.log(
          `TrustVault backend listening on http://localhost:${PORT}`
        );
      });
    } catch (error) {
      console.error("Server startup failed:", error.message);
      process.exit(1);
    }
  };

  startServer();
}
export default app;

