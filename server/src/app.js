import express from "express";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const app = express();

// Parse incoming JSON request bodies
app.use(express.json());

// Health check endpoint to verify the backend server is up
app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "TrustVault backend is running",
  });
});

// Start the HTTP server only when this file is executed directly (not when imported in tests)
const isMainModule =
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const PORT = process.env.PORT || 5000;
  app.listen(PORT, () => {
    console.log(`TrustVault backend listening on http://localhost:${PORT}`);
  });
}

export default app;
