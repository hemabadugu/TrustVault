# TrustVault â€“ AI Prompts & Engineering Log

This document records the AI tools used, development workflow, architectural decisions accepted or rejected, real debugging incidents, and verification methods used while building **TrustVault**.

> **Accuracy Note:** Prompt descriptions below are **paraphrased summaries** of the milestone instructions and debugging requests used during development (not fabricated verbatim quotes). Implementation claims are grounded strictly in the existing repository files and observed test/build outputs.

---

## 1. AI Tools Used & Ownership Boundaries

| Tool | Actual Role in TrustVault | Boundary vs. Developer Decisions & Verification |
| :--- | :--- | :--- |
| **ChatGPT** | Used for milestone planning, security-requirement structuring, threat-thinking prompts, and prompt drafting before executing changes in the workspace. | I defined the security scope, grading priorities, constraints (e.g., preserving `.env` privacy, avoiding mock data, deferring Git commits), and reviewed each architectural trade-off before prompting implementation. |
| **Antigravity (IDE AI Agent)** | Used directly inside the `TrustVault` workspace to inspect files, implement backend/frontend modules, write Jest/Supertest tests, run production builds, perform focused read-only security reviews, and update documentation (`THREATS.md`, `PROMPTS.md`). | I manually controlled `.env` secrets, MongoDB Atlas and Supabase setup, local PowerShell smoke testing, UI/visual acceptance decisions, and requested explicit approval gates before diagnostic fixes or deployment changes. |

---

## 2. AI Prompts and Development Activities

### 2.1 Initial Project Structure & Backend Initialization
- **Paraphrased Prompt Activity:** Requested initial separation of `client/` and `server/`, exclusion rules in `.gitignore` (protecting `.env` while keeping `.env.example`), foundational documentation (`README.md`, `PROMPTS.md`, `THREATS.md`), and later initializing `server/package.json` with ES modules, Express 5, security middleware packages, Jest/Supertest, and a baseline `GET /api/health` endpoint.
- **Outcome:** Created clean frontend/backend separation in `client/` and `server/` without embedding credentials or prematurely building unverified business logic.

### 2.2 MongoDB Connection Diagnosis & User Model
- **Paraphrased Prompt Activity:** Requested diagnosis of a `MongooseServerSelectionError` (`ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR` / SSL alert 80) on MongoDB Atlas without exposing `.env` credentials or disabling TLS verification, followed by designing `server/src/models/User.js`.
- **Outcome:** Implemented `User` schema (`server/src/models/User.js`) with trimmed unique `email`, `passwordHash` (`select: false`), immutable `role` defaulting to `"user"`, safe JSON serialization, and `User.createRegisteredUser()`.

### 2.3 Backend Authentication, Sessions & CSRF Protection
- **Paraphrased Prompt Activity:** Requested secure registration (`POST /api/auth/register`), login/session lifecycle (`POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`) backed by `connect-mongo` and `requireAuth`, and explicit `csrf-csrf` double-submit CSRF protection (`GET /api/auth/csrf-token` with `Cache-Control: no-store`) plus timing-protection checks on `DUMMY_BCRYPT_HASH`.
- **Outcome:** Implemented allowlisted validation (`server/src/middleware/authValidation.js`), 12-round `bcrypt` hashing with a 12-character / 72 UTF-8 byte policy, IP rate limiting (`server/src/middleware/rateLimiters.js`), session ID regeneration + CSRF rotation on login (`server/src/controllers/authController.js`), and `server/src/config/csrf.js` / `session.js`.

### 2.4 Private Document Upload & Supabase Storage Hardening
- **Paraphrased Prompt Activity:** Requested server-side integration with the private `trustvault-documents` Supabase bucket (`POST /api/documents/upload`, `GET /api/documents`, `GET /api/documents/:id/view`, `GET /api/documents/:id/download`), followed by a focused read-only security review and remediation of review findings and upload diagnostics.
- **Outcome:** Built `server/src/config/supabase.js`, `Document.js`, `storageService.js`, `fileSecurity.js`, `uploadMiddleware.js`, and `documentController.js` with `requireAuth` before Multer, 10 MB limit, magic-byte/content inspection, UUID storage paths, `storagePath` `select: false`, `X-Content-Type-Options: nosniff`, CSP headers, startup config validation (`validateStartupConfig`), upload/read rate limiters, and sanitized `logStorageError` diagnostics.

### 2.5 Owner-Based Sharing, Permissions, Revocation & Shared-With-Me
- **Paraphrased Prompt Activity:** Requested user-to-user sharing by email (`view` / `download` permissions), owner-only updates and immediate revocation (`Share.js`, `shareController.js`, `shareValidation.js`), a recipient listing endpoint (`GET /api/documents/shared`), and later a product shift from role-based admin privileges to pure **Owner-Based Access Control** (with active + revoked share visibility via `?includeRevoked=true`).
- **Outcome:** Enforced server-side ownership checks (`findOwnedDocument`), prevented self-sharing and duplicate active shares via partial unique indexing in `Share.js`, removed user-facing admin privilege checks, and exposed `GET /api/documents/shared` cleanly before `/:id/...` routes.

### 2.6 Tamper-Evident Audit Logging
- **Paraphrased Prompt Activity:** Requested an HMAC-SHA256 hash-chained audit system covering auth, document access, sharing, revocation, and access denials with append-only guarantees, transaction retry handling, read-only `GET /api/audit` and `GET /api/audit/verify` endpoints, debugging when live logins appeared missing in `GET /api/audit`, and later replacing admin-only verification with caller-safe owner verification.
- **Outcome:** Built `server/src/models/AuditLog.js` (mutation-blocking hooks), `server/src/services/auditService.js` (genesis record, canonical JSON hashing, `writeQueue`, transaction conflict retries, metadata scrubbing), and `server/src/controllers/auditController.js` (owner-scoped queries enriched with actor/document names and safe chain verification).

### 2.7 Frontend Build, Visual Refinements & Security Review Fixes
- **Paraphrased Prompt Activity:** Requested building the React + Vite + Tailwind CSS v4 frontend (`client/`), replacing the `SharedWithMePage.jsx` placeholder once `GET /api/documents/shared` existed, implementing a dark jet-black / charcoal / cherry-red theme, a real flashlight cursor overlay (`CursorSpotlight.jsx`) with a header `FlashlightToggle.jsx`, a floating glass sidebar (`Layout.jsx`), a background video on auth routes (`AuthLayout.jsx`), borderless dashboard metrics (`DashboardPage.jsx`), and fixing deployment blockers (`PDF` view-only restriction, `client/vercel.json` `/api/*` rewrite, `server/.env.example` `MONGODB_URI` fix).
- **Outcome:** Delivered all routes and controls in `client/src/` with `credentials: "include"`, in-memory CSRF token management (`client/src/services/api.js`), and verified compilation via `vite build`.

### 2.8 Threat Model & Documentation Updates
- **Paraphrased Prompt Activity:** Requested updating `THREATS.md` and `PROMPTS.md` based strictly on actual source code, middleware, and Jest test cases without fabricating tests or implementation status.
- **Outcome:** Replaced initial Day-1 planned notices in `THREATS.md` with mapped threat IDs (`TV-T01`â€“`TV-T11`), trust boundaries, exact test references, and honest limitations.

---

## 3. AI Suggestions Accepted or Rejected

### Accepted Suggestions (and Rationale)
- **Strict Backend Proxying Over Signed/Public Storage URLs:** Accepted storing files in a private Supabase bucket (`trustvault-documents`) with UUID paths and streaming bytes through Express after live MongoDB ownership/share checks, ensuring revoked users lose access immediately.
- **Allowlist Input Validation & Immutable Roles:** Accepted `rejectUnexpectedFields` in `authValidation.js` and `shareValidation.js` plus `immutable: true` on `User.role`, preventing mass-assignment attacks (`role`, `ownerId`, `recipientId`).
- **`DUMMY_BCRYPT_HASH` Timing Protection & `Cache-Control: no-store`:** Accepted running a real 12-round `bcrypt.compare()` for nonexistent emails and disabling caching on `/api/auth/csrf-token` and document responses.
- **Same-Origin Production Routing via Vercel Rewrites:** Accepted adding `client/vercel.json` (`/api/:path*` rewrite to Render placeholder) rather than loosening session/CSRF cookies (`SameSite=Lax`, `__Host-`) for cross-origin cookie sharing.
- **Caller-Safe Audit Verification:** Accepted keeping full server-side HMAC chain verification in `auditService.verifyChain()` while stripping global `latestSequence` and foreign sequence numbers from `GET /api/audit/verify` responses.

### Rejected or Revised After Independent Review
- **View-Only PDF Attachment Fallback (Revised):** Earlier implementation served `application/pdf` as `Content-Disposition: attachment` on `GET /api/documents/:id/view`, and `SharedWithMePage.jsx` triggered a browser download. Our read-only final security review flagged that `view`-only recipients could download PDFs through `/view`. I rejected leaving this permissive fallback and enforced a server-side `403` block for `view`-only PDF `/view` requests (preserving non-PDF views and `download`-authorized PDF access).
- **Admin Dashboard & Admin Bypass in Application Flows (Removed):** Earlier milestones included `isAdmin` UI checks and an admin-only `GET /api/audit` / `GET /api/audit/verify` privilege check. After re-evaluating the product direction toward equal-privilege **Owner-Based Access Control**, I removed all user-facing admin controls and legacy role bypasses while leaving `User.role` schema compatibility and the production-refused `bootstrapAdmin.js` CLI script intact.
- **Fake Placeholder Listing for Shared Documents (Rejected):** Refused generating mock rows in `SharedWithMePage.jsx` before `GET /api/documents/shared` existed; instead shipped an honest notice + real Document ID lookup first, then wired the real endpoint afterward.
- **Over-Opaque Cards & Primary-Pointer Spotlight Suppression (Revised):** Rejected keeping solid/near-opaque `#151515` / `#101010` dashboard card wrappers that hid the background artwork and rejected `(pointer: coarse)` CSS/JS gating that suppressed `CursorSpotlight` on Windows hybrid laptops, switching to `(any-hover: hover) and (any-pointer: fine)`, header `z-[70]` toggle placement, and borderless text-only dashboard summary sections.

---

## 4. Mistakes and Debugging (Verified Incidents)

| Issue Observed | Root Cause | Actual Correction & Evidence |
| :--- | :--- | :--- |
| **Supabase Upload `502` / `StorageApiError` `PGRST125` (`"Invalid path specified in request URL"`) & Silent Logs** | 1) `storageService.js` caught SDK failures and threw a generic `"Storage upload failed"` without logging status/code diagnostics.<br>2) `SUPABASE_URL` accepted non-root pathnames (e.g., `/rest/v1`), causing malformed Storage SDK request paths.<br>3) Duplicate background Node processes had temporarily left an older server instance listening on port `5000`. | 1) Added secret-redacting `logStorageError()` and `sanitizeStorageLogMessage()` in `server/src/services/storageService.js` (+ unit tests in `storageService.test.js`).<br>2) Stopped duplicate Node processes on port `5000`.<br>3) Updated `validateSupabaseConfig()` (`server/src/config/supabase.js`) to reject pathnames/queries/fragments in `SUPABASE_URL`, normalize to `parsedUrl.origin`, and validate `SUPABASE_BUCKET` (+ unit tests in `documents.test.js`). |
| **Live `GET /api/audit` Returned `records: []` After Login** | During live Atlas smoke testing, `POST /api/auth/login` succeeded yet `GET /api/audit` returned `total: 0` because of audit query scoping / login audit flow issues. | Investigated the `USER_LOGIN` -> `auditService` -> MongoDB -> `GET /api/audit` pipeline, aligned owner/account scoping (`{ documentId: null, documentOwnerId: null, actorUserId: req.user._id }` in `auditController.js`), and added a regression test in `server/tests/audit.test.js` proving `USER_LOGIN` records are visible to the logged-in user without leaking others' logins or `GENESIS`. |
| **CSRF Token Rotation & Validation Failures Across Flows** | `POST /api/auth/login` regenerates the Express session ID, invalidating any pre-authentication `"anonymous"` CSRF token for subsequent authenticated mutations (`403 Invalid or missing CSRF token`). Also, malformed or missing `x-csrf-token` headers fail validation cleanly. | Server returns a fresh session-bound `csrfToken` in `POST /api/auth/login` (`authController.js`), and `client/src/services/api.js` updates `csrfTokenMemory` from login responses and refreshes/retries once on CSRF `403` errors. Verified in `server/tests/auth.csrf.test.js` (including pre-login token rejection on logout). |
| **API Integration & Validation Mismatches (`MONGO_URI`, Rate-Limiter `max` vs `limit`, `Document.find` Mock)** | 1) `server/.env.example` documented `MONGO_URI`, whereas `db.js` and `session.js` read `MONGODB_URI`.<br>2) In `sharedDocuments.test.js`, passing `{ max: 2 }` to `createDocumentReadLimiter()` left `express-rate-limit` v8's `limit: 120` active.<br>3) Adding dual-owner tests calling `GET /api/documents` in `shares.test.js` timed out because `Document.find` wasn't mocked there, and `createdAt` wasn't populated by `Model.validate()` alone. | 1) Updated `server/.env.example` to `MONGODB_URI`.<br>2) Changed test override to `{ limit: 2 }` matching `rateLimiters.js`.<br>3) Added `Document.find` mock and `createdAt` fallback in `shares.test.js` / `sharedDocuments.test.js`. *(Note: share-creation request fields `{ email, permission }` are strictly validated via `shareValidation.js`, and tests verify spoofed `ownerId`/`recipientId` payloads are rejected with `400`.)* |
| **Windows `ComSpec` Path Blocking `npm run` Commands & Vite / Test Execution** | In the Windows development shell, `ComSpec` pointed to a MongoDB `bin` path instead of `C:\Windows\System32\cmd.exe`, causing `npm test` and `npm run build` scripts to fail until overridden, and sandboxed socket binding blocked Supertest ephemeral ports (`EACCES 127.0.0.1`). | Set `$env:ComSpec = "C:\Windows\System32\cmd.exe"` when running npm scripts and executed Supertest runs cleanly outside socket restrictions, while keeping Vite dev/build checks clean (`client/dist/`). |

---

## 5. Corrections and Verification

### How Jest & Supertest Verified Backend Security
- The backend suite (`server/tests/*.test.js`) exercises HTTP-level backend application behaviorâ€”Express 5 routing, middleware ordering, validation, rate limiting, `express-session`, `csrf-csrf`, `bcrypt`, `fileSecurity.js`, `storageService.js`, and `auditService.js`â€”via Supertest requests (with mocked persistence and storage, rather than full production end-to-end tests):
  - **9 test suites passed (`9/9`), 84 tests passed (`84/84`)** across `auth.register.test.js` (10), `auth.login.test.js` (12), `auth.csrf.test.js` (8), `documents.test.js` (18), `storageService.test.js` (7), `shares.test.js` (9), `sharedDocuments.test.js` (7), `audit.test.js` (8), and `bootstrapAdmin.test.js` (5).
  - Running the complete suite after every security fix immediately caught regressions (such as updating legacy admin-only audit tests when converting to Owner-Based Access Control, catching the `rateLimiters.js` `limit` key issue, and verifying view-only PDF `403` enforcement).
- **Important Honesty Note on Test Isolation:** Jest tests mock Mongoose models (`User`, `Document`, `Share`), use in-memory session/audit stores (with mocked MongoDB sessions for transaction conflict tests), and mock the Supabase SDK client; they verify application logic rather than live MongoDB Atlas or Supabase network IAM configuration.

### Frontend Build, Git Checks & Manual Verification
- Ran `npm run build` (`vite build`) in `client/` after each frontend milestone and UI fix to verify clean bundle output (`dist/index.html`, CSS, JS, and `client/public/` static media assets) with zero Vite/Rollup errors.
- Performed targeted read-only reviews of `git ls-files`, `git status --short --ignored`, and `git diff` to confirm `server/.env`, keys, and secrets remain untracked and `.env.example` contains placeholders only.
- Live visual checks (such as desktop background brightness/layering, hybrid laptop `CursorSpotlight` behavior, and live MongoDB Atlas + Supabase smoke tests) required manual inspection alongside production build checks.

---

## 6. My Understanding of the Implementation

- **Express as the Single Security Boundary:** The browser (`client/`) never holds database credentials or Supabase keys and never makes authorization decisions. Every request flows through Express middleware (`helmet`, JSON body limit, `cookie-parser`, `express-session`, `csrf-csrf`, `requireAuth`, rate limiters, `express-validator`) before controllers query MongoDB and proxy files from the private Supabase bucket.
- **Session + CSRF Binding Prevents Both Fixation and Cross-Site Forgery:** `POST /api/auth/login` rotates both the MongoDB-backed session ID (`trustvault.sid`, `HttpOnly`, `SameSite=Lax`, `Secure` in production) and the session-bound `x-csrf-token` cookie/header pair. Pre-login anonymous CSRF tokens cannot be reused after authentication, and the frontend keeps tokens strictly in memory.
- **Owner-Based Access Control & Immediate Revocation:** Every uploaded `Document` belongs strictly to `ownerId` (`req.user._id`). Recipients receive scoped `Share` records (`view` or `download`) that are checked live in MongoDB on every `/view`, `/download`, and `/api/documents/shared` requestâ€”never cached via long-lived signed URLsâ€”so revocation (`revokedAt`) takes effect on the very next request, and `view`-only shares cannot bypass `download` restrictions (including via PDF `/view`).
- **Fail-Closed Tamper-Evident Auditing:** Sensitive actions write HMAC-SHA256 chained `AuditLog` records from `GENESIS` before returning success and roll back mutations (users, documents, uploaded Supabase objects, share changes) if audit persistence fails. `GET /api/audit` scopes records strictly to the caller's own documents and account events, and `GET /api/audit/verify` verifies the full chain server-side without exposing foreign sequence numbers or other users' details.

---

## 7. Remaining Limitations

- **No Live MongoDB Atlas / Supabase Integration Test Suite:** The automated Jest/Supertest suite mocks Mongoose models, session/audit stores, and the Supabase SDK client. End-to-end persistence against live MongoDB Atlas and private Supabase Storage relies on manual smoke tests rather than an automated integration suite.
- **No Playwright / Browser End-to-End Automation:** Frontend flows (CSRF refresh on login, session cookies, React Router navigation, blob preview/download, and visual layout) are verified through Vite production builds (`npm run build`) and manual browser testing rather than automated Playwright or Cypress tests.
- **In-Memory `express-rate-limit` `MemoryStore`:** Authentication, document, share, and audit rate limiters currently use `express-rate-limit`'s default in-memory `MemoryStore`, so limits are per-process and reset on restart rather than shared across horizontally scaled instances via Redis.
- **No Antivirus or Malware Scanning:** Uploaded files undergo MIME allowlisting, magic-byte inspection, extension consistency checks, and size enforcement (10 MB), but are not scanned with an antivirus/malware engine (such as ClamAV) prior to storage.
- **No External Audit-Chain Anchoring:** The HMAC-SHA256 hash chain detects tampering after the fact within the stored sequence, but latest chain heads or checkpoints are not anchored to an external immutable ledger, WORM storage, or remote signing service.
- **Database Administrators Can Potentially Modify Underlying Records:** Anyone holding direct administrative access to MongoDB Atlas (and the `AUDIT_HMAC_SECRET`) can alter, truncate, or recompute underlying `AuditLog`, `Document`, or `Share` records outside the Express application boundary.
