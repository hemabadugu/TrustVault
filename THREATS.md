# TrustVault — Security Threat Model & Verification Analysis

> **Document Status:** Updated for TrustVault's implemented **Owner-Based Access Control** architecture across `client/` and `server/`.  
> **Testing Scope Disclosure:** Automated backend checks (`9` Jest suites, `84` tests in `server/tests/*.test.js`) run against the real Express 5 middleware/route/controller/crypto pipeline using **in-memory session/audit stores, mocked Mongoose operations, and a mocked Supabase SDK/storage service**—not live MongoDB Atlas, live Supabase buckets, or a live browser. Live end-to-end persistence and deployment behavior remain subject to manual verification.

---

## 1. Security Assumptions & Trust Boundaries

TrustVault enforces all security invariants on the backend (`server/`). The frontend (`client/`) acts purely as an untrusted presentation layer for UX convenience (hiding disallowed actions, showing file limits, and handling CSRF headers).

```text
+--------------------------------------------------------------------------+
| UNTRUSTED CLIENT BOUNDARY (Browser / React + Vite SPA)                   |
| - Sends requests with credentials: "include" and relative /api/* paths   |
| - Stores CSRF token strictly in JS memory (never localStorage/cookies)   |
| - UI permission checks are non-authoritative                             |
+------------------------------------+-------------------------------------+
                                     | HTTPS (Vercel /api/* rewrite -> Render)
                                     v
+--------------------------------------------------------------------------+
| PRIMARY TRUST BOUNDARY (Express 5 Backend — server/src/app.js)           |
| - Helmet security headers, 16 KB JSON limit, express-rate-limit          |
| - cookie-parser, express-session (trustvault.sid), csrf-csrf double-submit|
| - requireAuth (server-side session -> MongoDB User lookup -> req.user)   |
| - express-validator allowlists + Multer 10 MB memory limit + magic bytes |
| - Server-side ownership & active share verification on every request     |
| - Fail-closed tamper-evident audit logging before reporting success      |
+-------------------+----------------------------------+-------------------+
                    | Mongoose + TLS                   | HTTPS + Service Role
                    v                                  v
+-----------------------------------+  +-----------------------------------+
| DATA BOUNDARY (MongoDB Atlas)     |  | STORAGE BOUNDARY (Supabase)       |
| - Users (bcrypt, role immutable)  |  | - Private bucket:                 |
| - Documents (storagePath          |  |   trustvault-documents            |
|   select: false)                  |  | - Server-side service_role key    |
| - Shares (revokedAt + partial     |  |   only (validated origin URL)     |
|   unique active index)            |  | - UUID object paths; no public or |
| - AuditLog (append-only hooks,    |  |   signed URLs exposed to clients  |
|   HMAC-SHA256 hash chain)         |  |                                   |
| - sessions (connect-mongo)        |  |                                   |
+-----------------------------------+  +-----------------------------------+
```

### Trust Boundaries & Core Assumptions

| Component / Boundary | Trust Level | Key Security Assumptions & Enforcement |
| :--- | :--- | :--- |
| **Browser (`client/`)** | Untrusted | Client code, query params, bodies, MIME headers, and React UI checks can be modified or bypassed via DevTools/`curl`. All authorization, file validation, and ID derivation (`req.user._id`) occur strictly on the server. |
| **Express Backend (`server/`)** | Trusted Enforcement Boundary | Runs behind a single TLS-terminating reverse proxy in production (`app.set("trust proxy", 1)` in `server/src/app.js`). Fails startup via `validateStartupConfig()` (`server/src/app.js`) if secrets or Supabase config are missing, weak, or placeholders. |
| **MongoDB Atlas (`server/src/config/db.js`)** | Trusted Data Store | Connects over TLS (`mongodb+srv://`). Holds `User`, `Document`, `Share`, `AuditLog`, and `sessions` (`connect-mongo`). An attacker with direct Atlas admin credentials could still bypass application-layer hooks (`AuditLog` immutability guards). |
| **Supabase Private Storage (`server/src/config/supabase.js`)** | Trusted Object Store | Bucket `trustvault-documents` is configured private with no public read access. Only the Express backend holds `SUPABASE_SERVICE_ROLE_KEY`; files are proxied as authenticated Express responses rather than returning direct or signed Supabase URLs. |
| **Sessions & Environment Secrets** | Trusted Secrets | Requires CSPRNG-generated `SESSION_SECRET`, independent `AUDIT_HMAC_SECRET`, optional `CSRF_SECRET` (otherwise HMAC-SHA256 domain-separated from `SESSION_SECRET`), `MONGODB_URI`, and `SUPABASE_SERVICE_ROLE_KEY` (>= 32 chars validated for secrets via `validateSecret()` in `server/src/config/session.js`). `server/.env` is excluded by `.gitignore` and untracked in Git. |

---

## 2. Detailed Threat Analysis

### TV-T01 — Unauthorized Document Access & IDOR (`Critical`)

- **Attacker Capability & Attack Scenario:** An unauthenticated visitor calls document endpoints directly, or a malicious authenticated user guesses/enumerates MongoDB `ObjectId` values in `GET /api/documents/:id/view`, `GET /api/documents/:id/download`, or supplies another user's `ownerId`/`recipientId` in query strings or request bodies (`?userId=...`, `?recipientId=...`).
- **Assets & Security Impact:** Unauthorized disclosure of confidential uploaded documents and document metadata across tenant accounts.
- **Existing Implemented Mitigation:**
  - `requireAuth` (`server/src/middleware/requireAuth.js`) validates `req.session.userId`, queries MongoDB `User.findById()`, attaches server-verified `req.user`, and returns `401` if unauthenticated.
  - `listDocuments` (`GET /api/documents`) and `listSharedDocuments` (`GET /api/documents/shared`) in `server/src/controllers/documentController.js` derive identity exclusively from `req.user._id` and ignore any client-supplied IDs.
  - `serveAuthorizedDocument` (`server/src/controllers/documentController.js`) rejects invalid ObjectIds with `404`, queries `Document.findById(id).select("+storagePath")`, grants access only if `doc.ownerId.toString() === req.user.id` or an active `Share` exists (`{ documentId: doc._id, recipientId: req.user._id, revokedAt: null }`), audits denied attempts (`ACCESS_DENIED`), and returns `403`.
- **Automated Test Evidence:**
  - `server/tests/documents.test.js`:
    - `test("rejects unauthenticated upload, list, view, and download requests")`
    - `test("GET /api/documents lists only documents owned by the authenticated user")`
    - `test("blocks another user from viewing or downloading a document by guessing its ID")`
    - `test("returns safe 404 for nonexistent or invalid document IDs")`
  - `server/tests/sharedDocuments.test.js`:
    - `it("prevents a recipient from seeing another user's shares even with client-supplied recipientId")`
    - `it("rejects unauthenticated requests with 401")`
  - `server/tests/auth.login.test.js`:
    - `test("GET /api/auth/me without a session returns 401 and ignores userId in query/body")`
- **Test Status:** **Automated** (mocked Mongoose & storage in Jest/Supertest) + **Manual** (local smoke test against Atlas/Supabase).
- **Residual Risk & Limitations:** MongoDB ObjectIds on single-document lookup return `404` when nonexistent and `403` when existing without authorization, allowing an authenticated caller who guesses a valid `ObjectId` to infer whether a document exists (`403` vs `404`) without accessing its metadata or contents.

---

### TV-T02 — Authentication Attacks, Credential Stuffing & Brute Force (`High`)

- **Attacker Capability & Attack Scenario:** An attacker attempts high-volume password guessing against known or guessed email addresses on `POST /api/auth/login`, spams account creation on `POST /api/auth/register`, submits malformed/NoSQL-operator payloads (`{ "$ne": null }`), or times responses to distinguish registered vs. unregistered emails.
- **Assets & Security Impact:** Account takeover granting full owner control over a victim's vault and shared documents; service abuse via automated account registration.
- **Existing Implemented Mitigation:**
  - `server/src/controllers/authController.js`: hashes passwords using `bcrypt` with `BCRYPT_SALT_ROUNDS = 12`; compares nonexistent-email login attempts against `DUMMY_BCRYPT_HASH` (a valid 60-char 12-round bcrypt hash) so timing remains consistent; returns generic `"Invalid email or password."` (`401`) on both missing user and wrong password.
  - `server/src/middleware/authValidation.js`: enforces strict allowlists (`ALLOWED_REGISTER_FIELDS`, `ALLOWED_LOGIN_FIELDS`), string type checks (rejecting object/operator injection), trimmed lowercased email, and registration password policy (`>= 12` chars, non-whitespace, `<= 72` UTF-8 bytes for bcrypt).
  - `server/src/middleware/rateLimiters.js`: applies `registerLimiter` (15 requests / 15 min per IP) and `loginLimiter` (10 requests / 15 min per IP).
- **Automated Test Evidence:**
  - `server/tests/auth.register.test.js`:
    - `test("registers a valid user, hashes password with bcrypt (12 rounds), assigns role 'user', and omits passwordHash")`
    - `test("rejects short password (< 12 chars) with HTTP 400")`
    - `test("rejects password exceeding 72 UTF-8 bytes with HTTP 400")`
    - `test("rejects non-string / operator-object injection payloads with HTTP 400")`
    - `test("registration rate limiter returns HTTP 429 when limit is exceeded")`
  - `server/tests/auth.login.test.js`:
    - `test("DUMMY_BCRYPT_HASH is a valid 60-char 12-round bcrypt hash for timing protection")`
    - `test("rejects incorrect password with generic HTTP 401 and sets no session cookie")`
    - `test("rejects nonexistent email with identical generic HTTP 401 and sets no session cookie")`
    - `test("login rate limiter returns HTTP 429 on /api/auth/login when limit is exceeded")`
- **Test Status:** **Automated** (Jest/Supertest with in-memory rate-limit store and mocked `User`).
- **Residual Risk & Limitations:** Rate limiters use `express-rate-limit`'s per-process in-memory `MemoryStore` (noted in `server/src/middleware/rateLimiters.js`), which resets on server restart and does not coordinate across horizontal instances; behind multiple proxies without matching `trust proxy`, IP-based limiting could share buckets. No per-account progressive lockout or CAPTCHA exists.

---

### TV-T03 — Session Hijacking, Session Fixation & CSRF (`High`)

- **Attacker Capability & Attack Scenario:** A malicious site tricks an authenticated victim's browser into submitting forged state-changing requests (`POST /api/documents/upload`, `POST /api/documents/:id/shares`, `DELETE /api/documents/:id/shares/:shareId`, `POST /api/auth/logout`), steals cookies via XSS, or replays a pre-authentication session/CSRF token after login.
- **Assets & Security Impact:** Unauthorized document uploads, unauthorized sharing or revocation, account logout DoS, and session hijacking.
- **Existing Implemented Mitigation:**
  - `server/src/config/session.js`: stores sessions in MongoDB via `connect-mongo` (`TTL = 8 hours`), `cookie: { httpOnly: true, sameSite: "lax", secure: Boolean(isProduction) }`, `resave: false`, `saveUninitialized: false`.
  - `server/src/controllers/authController.js`: regenerates the session ID on login (`regenerateSession(req)`), stores only `userId` in the session, rotates the CSRF token bound to the new `req.sessionID`, destroys the server session on logout (`destroySession(req)`), and clears both session and CSRF cookies; sets `Cache-Control: no-store` on `GET /api/auth/csrf-token`.
  - `server/src/config/csrf.js`: configures `csrf-csrf` double-submit cookie (`__Host-trustvault.x-csrf-token` in production) bound to `req.sessionID` when authenticated (or `"anonymous"` before login) and reads `x-csrf-token` header on all non-`GET/HEAD/OPTIONS` routes.
  - `server/src/app.js`: mounts `helmet()` defensive headers; frontend (`client/src/services/api.js`) caches CSRF tokens strictly in JS memory (`csrfTokenMemory`), never `localStorage`.
- **Automated Test Evidence:**
  - `server/tests/auth.login.test.js`:
    - `test("logs in successfully, sets HttpOnly/SameSite=Lax cookie, omits passwordHash, and stores only userId in session")`
    - `test("sets Secure cookie attribute when running in production mode")`
    - `test("regenerates session ID after login to prevent session fixation")`
    - `test("POST /api/auth/logout destroys the session, clears cookies, and blocks old session from /api/auth/me")`
  - `server/tests/auth.csrf.test.js`:
    - `test("GET /api/auth/csrf-token returns token, sets HttpOnly cookie, and does not create an empty session")`
    - `test("GET /api/auth/csrf-token returns Cache-Control: no-store header")`
    - `test("rejects missing CSRF token on registration, login, and logout with HTTP 403")`
    - `test("rejects invalid or tampered CSRF token header with HTTP 403")`
    - `test("rejects CSRF header without matching CSRF cookie with HTTP 403")`
    - `test("blocks pre-login anonymous CSRF token on authenticated POST /api/auth/logout")`
    - `test("valid CSRF tokens work end-to-end across register, login, and future state-changing authenticated routes")`
    - `test("derives a distinct domain-separated CSRF secret when CSRF_SECRET is omitted, and rejects weak explicit CSRF_SECRET")`
- **Test Status:** **Automated** (backend session/CSRF suite) + **Manual** (browser `client/` CSRF rotation & `Vercel -> Render` `/api/*` rewrite architecture not yet verified on live hosts).
- **Residual Risk & Limitations:** `SameSite=Lax` and `__Host-` cookie prefixes require same-origin routing (provided by `client/vercel.json` `/api/:path*` rewrite in production); if deployed on separate origins without a reverse-proxy rewrite, cookies and CORS will block requests (`cors` package is installed in `server/package.json` but intentionally unmounted in `server/src/app.js` for same-origin hosting). `express-session` uses `MemoryStore` only when explicitly injected in tests; production requires live `MONGODB_URI`.

---

### TV-T04 — Unauthorized Share Creation, Modification & Revocation (`Critical`)

- **Attacker Capability & Attack Scenario:** A recipient (even one granted `download` permission) or an outsider sends `POST /api/documents/:id/shares`, `GET /api/documents/:id/shares`, `PATCH /api/documents/:id/shares/:shareId`, or `DELETE /api/documents/:id/shares/:shareId` to add other users, escalate permission, view recipient lists, or revoke shares—or attempts to spoof `ownerId`/`recipientId` in the JSON payload.
- **Assets & Security Impact:** Loss of owner access control, unauthorized redistribution of confidential files, or denial of legitimate access.
- **Existing Implemented Mitigation:**
  - `server/src/controllers/shareController.js`: `findOwnedDocument` strictly verifies `doc.ownerId.toString() === currentUser.id` before every share operation (`createShare`, `listDocumentShares`, `updateSharePermission`, `revokeShare`), records `ACCESS_DENIED` on failure, and returns `403`. `ownerId` is derived from `req.user._id`, and `recipientId` is resolved server-side from validated email lookup. Self-sharing and duplicate active shares (`409` + partial unique index on `{ documentId, recipientId }` where `revokedAt: null` in `server/src/models/Share.js`) are blocked.
  - `server/src/middleware/shareValidation.js`: rejects unexpected fields (`ownerId`, `recipientId`) and restricts `permission` strictly to `"view"` or `"download"`.
  - `server/src/middleware/rateLimiters.js`: applies `shareWriteLimiter` (30 requests / 15 min per user) to share mutations.
- **Automated Test Evidence:**
  - `server/tests/shares.test.js`:
    - `test("Share schema defines immutable ownership/recipient fields, permission enum, and partial unique active index")`
    - `test("rejects unauthenticated and CSRF-missing share requests")`
    - `test("only the document owner can create, list, update, or revoke shares")`
    - `test("rejects nonexistent recipient, invalid permissions, and client-supplied ownerId/recipientId fields")`
    - `test("prevents self-sharing and duplicate active shares")`
    - `test("two ordinary users independently own documents and cannot manage each other's documents")`
- **Test Status:** **Automated** (Jest/Supertest).
- **Residual Risk & Limitations:** Share-mutation rate limiting (`shareWriteLimiter`) is in-memory per process.

---

### TV-T05 — View-Only Users Attempting File Downloads (`High`)

- **Attacker Capability & Attack Scenario:** A recipient granted `view` permission calls `GET /api/documents/:id/download` directly, replays download requests via browser DevTools, or tries `GET /api/documents/:id/view` on a PDF (which the server delivers as an `attachment` for owner/download-authorized users to prevent browser PDF script execution).
- **Assets & Security Impact:** Exfiltration of raw files or local PDF copies when the owner intentionally restricted access to `view`-only.
- **Existing Implemented Mitigation:**
  - `server/src/controllers/documentController.js`: `serveAuthorizedDocument` blocks `disposition === "attachment" && activeShare.permission !== "download"` with `403` (`"Download permission required."`) AND explicitly blocks non-owner PDF `/view` requests when `activeShare.permission !== "download"` with `403` (`"PDF preview requires download permission. Ask the document owner to grant download access."`), recording `ACCESS_DENIED` before fetching any object from Supabase.
  - `client/src/pages/SharedWithMePage.jsx`: hides the **Download** button and modal download action (`allowDownload`) when `permission !== "download"`, warns on view-only PDF rows, and avoids `triggerBlobDownload()` when `permission !== "download"`.
- **Automated Test Evidence:**
  - `server/tests/shares.test.js`:
    - `test("enforces 'view' vs 'download' permissions, permission updates, and blocks outsiders")`
    - `test("blocks view-only recipients from receiving PDF bytes on both /view and /download while allowing download-authorized recipients and non-PDF views")`
- **Test Status:** **Automated** (Jest/Supertest) + **Manual** (browser UI inspection pending).
- **Residual Risk & Limitations:** For supported non-PDF formats (`image/png`, `image/jpeg`, `text/plain`, `video/mp4`, `video/webm`), delivering viewable bytes to the user's browser (`200` on `/view`) inherently allows a technical user to save or screenshot rendered bytes via browser DevTools/OS capture, because TrustVault streams original bytes rather than server-rasterized watermarked images. View-only PDF previews are disallowed rather than rasterized on the server.

---

### TV-T06 — Document Access After Revocation (`Critical`)

- **Attacker Capability & Attack Scenario:** An owner revokes a recipient's share, and the recipient attempts to view/download immediately afterward using a saved Document ID, open browser tab, cached response, or browser history URL.
- **Assets & Security Impact:** Continued unauthorized access to confidential documents after revocation.
- **Existing Implemented Mitigation:**
  - `server/src/controllers/shareController.js`: `revokeShare` sets `share.revokedAt = new Date()` immediately in MongoDB.
  - `server/src/controllers/documentController.js`: every `/view`, `/download`, and `GET /api/documents/shared` request queries MongoDB live for `revokedAt: null`; revoked requests immediately return `403` and log `ACCESS_DENIED`. Responses include `Cache-Control: no-store` to discourage browser/proxy caching of sensitive file bytes.
  - Backend proxies all files instead of issuing long-lived signed Supabase URLs that would survive revocation.
- **Automated Test Evidence:**
  - `server/tests/shares.test.js`:
    - `test("revocation immediately blocks recipient access, hides from active list, and allows re-sharing later")`
  - `server/tests/sharedDocuments.test.js`:
    - `it("excludes revoked shares immediately")`
- **Test Status:** **Automated** (Jest/Supertest) + **Manual** (end-to-end browser refresh behavior).
- **Residual Risk & Limitations:** Content already downloaded or rendered in an already-loaded browser tab before revocation cannot be remotely erased from the client's local memory or disk; revocation blocks all subsequent HTTP requests immediately.

---

### TV-T07 — Public Storage URL Exposure & Service-Role Secret Leakage (`Critical`)

- **Attacker Capability & Attack Scenario:** An attacker inspects API responses, frontend JavaScript bundles, HTML, error responses, or server logs hoping to extract Supabase `service_role` keys, `SUPABASE_URL`, raw `storagePath` keys, or direct public/signed bucket URLs to bypass Express access control.
- **Assets & Security Impact:** Full bypass of Express authorization, sharing rules, revocation, and audit trails; compromise of the entire Supabase bucket.
- **Existing Implemented Mitigation:**
  - `server/src/config/supabase.js`: `validateSupabaseConfig()` enforces origin-only `SUPABASE_URL` (rejecting paths, queries, fragments, and placeholders), single-segment `SUPABASE_BUCKET` (no `/`, `\`, or `..`), and non-placeholder `SUPABASE_SERVICE_ROLE_KEY`, failing startup cleanly via `validateStartupConfig()`. Supabase client runs strictly server-side with `persistSession: false`.
  - `server/src/models/Document.js`: marks `storagePath` with `select: false` and deletes `ret.storagePath` in `toJSON` / `toObject` transforms. `listSharedDocuments` (`documentController.js`) projects only safe fields (`originalFilename mimeType size createdAt`) and never exposes `storagePath`.
  - `server/src/utils/fileSecurity.js`: `generateStoragePath()` uses `documents/${ownerId}/${crypto.randomUUID()}${ext}` (unpredictable UUIDs, never user filenames).
  - `server/src/services/storageService.js`: uses `supabase.storage.from(bucket).upload()` / `.download()` / `.remove()` exclusively (never `getPublicUrl` or `createSignedUrl`); `logStorageError()` and `sanitizeStorageLogMessage()` redact URLs, JWT/eyJ tokens, `sb_secret_`/`sb_publishable_` keys, and sensitive env variable values from logs and errors.
- **Automated Test Evidence:**
  - `server/tests/documents.test.js`:
    - `test("uploads valid allowed types to private storage with unpredictable paths and saves MongoDB metadata owned by req.user")`
    - `test("returns safe errors on Supabase upload/download failures without leaking secrets")`
    - `test("validateSupabaseConfig rejects missing or placeholder env vars without leaking values")`
    - `test("validateSupabaseConfig rejects paths, queries, fragments, and invalid bucket names, and normalizes trailing slashes")`
    - `test("Document storagePath has select: false and ASCII Content-Disposition fallback strips leading dots")`
    - `test("validateStartupConfig fails safely when Supabase, audit, or session env vars are missing/invalid without leaking secrets")`
  - `server/tests/storageService.test.js`:
    - `test("uploads an object privately to the configured bucket without generating public/signed URLs")`
    - `test("logs safe diagnostics on upload failure without leaking URLs, tokens, env values, or file contents")`
    - `test("logs safe diagnostics on download failure and missing data without leaking secrets")`
    - `test("logs safe diagnostics on cleanup deletion failure without leaking secrets")`
    - `test("logStorageError redacts arbitrary env values, URLs, tokens, and long strings")`
  - `server/tests/sharedDocuments.test.js`:
    - `it("never exposes storagePath, passwordHash, Supabase URLs, or secrets")`
- **Test Status:** **Automated** (unit & integration with mocked Supabase SDK) + **Manual** (Supabase bucket privacy & `git status --short --ignored` verification).
- **Residual Risk & Limitations:** Supabase bucket privacy policy itself (`public: false`) is configured in the external Supabase dashboard rather than enforced by Express code; an operational misconfiguration making `trustvault-documents` public would not be caught automatically by Jest unit tests.

---

### TV-T08 — Audit Log Tampering, Deletion & Cross-Owner Leakage (`High`)

- **Attacker Capability & Attack Scenario:** An attacker calls `POST`/`PATCH`/`DELETE /api/audit`, manipulates Mongoose records in app code to erase evidence, races concurrent requests to fork sequence numbers, tampers with stored records in MongoDB, or calls `GET /api/audit` / `GET /api/audit/verify` to read another user's activity, document IDs, or sequence numbers.
- **Assets & Security Impact:** Loss of non-repudiation and forensic audit trail; cross-tenant privacy leakage through audit endpoints.
- **Existing Implemented Mitigation:**
  - `server/src/routes/auditRoutes.js`: exposes read-only `GET /api/audit` and `GET /api/audit/verify` protected by `requireAuth` and `auditReadLimiter` (60 requests / 15 min per user); no write/delete routes exist.
  - `server/src/models/AuditLog.js`: marks all fields `immutable: true`, enforces unique indexes on `sequence` and `hash`, and blocks updates/deletes via `pre("save")` and query pre-hooks (`updateOne`, `updateMany`, `findOneAndUpdate`, `findOneAndDelete`, `deleteOne`, `deleteMany`, etc.).
  - `server/src/services/auditService.js`: chains every event from `GENESIS` (`sequence: 0`) using HMAC-SHA256 over deterministic canonical JSON with independent `AUDIT_HMAC_SECRET`, serializes in-process writes via `writeQueue`, executes DB appends inside MongoDB multi-document transactions with transient conflict retries (`MAX_WRITE_RETRIES = 5`), scrubs sensitive keys/URLs/tokens via `sanitizeAuditMetadata()`, and fails closed across controllers (rolling back user/document/storage/share on audit failure).
  - `server/src/controllers/auditController.js`: enforces `buildOwnerAuditScope(req.user._id)` on every caller equally; `verifyAuditChain` runs full `auditService.verifyChain()` server-side while returning only caller-scoped `checkedCount`, omitting global `latestSequence`, filtering `issues` to caller sequences, and masking external tampering as `{ sequence: null, reason: "CHAIN_INTEGRITY_VIOLATION" }`.
- **Automated Test Evidence:**
  - `server/tests/audit.test.js`:
    - `test("validates AUDIT_HMAC_SECRET independently and enforces AuditLog immutability")`
    - `test("records all required audit events with accurate actor, document, timestamp, chain links, and no sensitive leakage")`
    - `test("detects modified, deleted, reordered, and duplicate sequence records in chain verification")`
    - `test("handles concurrent audit writes safely without sequence forks or duplicates and retries transient MongoDB conflicts")`
    - `test("enforces GET /api/audit owner isolation (no admin bypass), safe authenticated verify, pagination/filter validation, and read-only HTTP methods")`
    - `test("fails closed and cleans up if audit persistence fails across auth, upload, download, and sharing flows")`
    - `test("sanitizeAuditMetadata removes secrets, storage paths, tokens, and URLs")`
    - `test("successful login creates a USER_LOGIN record visible through GET /api/audit without leaking other users' logins or GENESIS")`
- **Test Status:** **Automated** (Jest/Supertest with `createInMemoryAuditStore` and mocked Mongoose session/transactions).
- **Residual Risk & Limitations:**
  - An attacker with full MongoDB Atlas admin privileges and access to `AUDIT_HMAC_SECRET` could rewrite the entire database chain from `GENESIS`; external checkpoint anchoring (e.g., periodic root-hash notarization outside MongoDB) is not implemented.
  - Because the chain is global, `GET /api/audit/verify` leaks a **1-bit integrity signal** (`valid: false` with `CHAIN_INTEGRITY_VIOLATION`) if another user's record is tampered with, though it reveals no foreign sequence numbers, user IDs, document IDs, or metadata.
  - `ownQuery` in `verifyAuditChain` fetches up to `limit: 1000` caller records when mapping own sequences; records beyond a user's 1,000th event fall back to the generic `CHAIN_INTEGRITY_VIOLATION` label on tamper detection.

---

### TV-T09 — Malicious File Uploads, Path Traversal & Active Content Execution (`High`)

- **Attacker Capability & Attack Scenario:** An authenticated attacker uploads an executable (`.exe`, `.sh`), web script (`.html`, `.svg`, `.js`), zip/binary disguised with `text/plain` MIME, oversized file (`> 10 MB`), zero-byte file, malformed multipart boundary, multiple files, or a filename like `../../evil.html"` aiming for DoS, path traversal, stored XSS, or `Content-Disposition` header injection.
- **Assets & Security Impact:** Memory/storage exhaustion (DoS), browser script execution under the app origin (stored XSS / session theft), or header/path manipulation.
- **Existing Implemented Mitigation:**
  - Execution order in `server/src/routes/documentRoutes.js`: `requireAuth` -> `uploadLimiter` (20 uploads / 15 min per user) -> `uploadSingleDocument` -> `uploadDocument` (unauthenticated uploads are rejected before Multer buffers bytes).
  - `server/src/middleware/uploadMiddleware.js`: configures `multer.memoryStorage()` with `fileSize: 10 MB`, `files: 1`, `fields: 5`, MIME allowlist filtering, and maps `LIMIT_FILE_SIZE` (`413`), unexpected fields/multiple files (`400`), and malformed multipart/Busboy boundary errors (`400`) without stack traces.
  - `server/src/utils/fileSecurity.js`: `validateUploadedFile()` enforces non-empty files, `<= 10 MB`, allowed MIME/extension match, explicit blocklist `DISALLOWED_ACTIVE_EXTENSIONS` (`.html`, `.htm`, `.xhtml`, `.svg`, `.js`, `.exe`, `.php`, etc.), and **magic-byte / UTF-8 control-character inspection** (`%PDF-`, PNG, JPEG, ISO BMFF `ftyp` MP4, EBML+`webm`, strict UTF-8 plain text rejecting disguised PE/ELF/ZIP/PDF/control bytes). `sanitizeFilename()` and `buildContentDisposition()` strip path segments, quotes, control chars, and leading dots.
  - `server/src/controllers/documentController.js`: serves files with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Content-Security-Policy` (`default-src 'none'; frame-ancestors 'none'` + `sandbox` for `text/plain` and `application/pdf`), and forces `attachment` for PDFs; cleans up Supabase storage objects if DB metadata or audit logging fails.
- **Automated Test Evidence:**
  - `server/tests/documents.test.js`:
    - `test("rejects invalid MIME types, dangerous extensions, and spoofed file content")`
    - `test("rejects oversized files (> 10 MB) with HTTP 413")`
    - `test("cleans up uploaded storage object if MongoDB metadata creation fails")`
    - `test("cleanup failure after MongoDB metadata error still returns safe 500 without leaking secrets")`
    - `test("rejects missing upload file, wrong field name, multiple files, zero-byte files, and malformed multipart bodies with HTTP 400")`
    - `test("enforces stricter rate limiting on upload and rate limiting on document reads without trusting client userId")`
    - `test("owner view and download set X-Content-Type-Options: nosniff, safe Content-Disposition, and CSP")`
    - `test("prefers attachment delivery and CSP sandbox for PDF on /view, while keeping inline for safe image/text")`
    - `test("Document storagePath has select: false and ASCII Content-Disposition fallback strips leading dots")`
- **Test Status:** **Automated** (Jest/Supertest).
- **Residual Risk & Limitations:** No antivirus/malware signature engine (e.g., ClamAV) scans inside allowed PDF, MP4, WebM, or image containers for embedded exploits; magic-byte checks inspect container headers rather than full file decoding/transcoding. Memory storage (`10 MB` buffer per concurrent upload) assumes bounded upload rate limits.

---

### TV-T10 — Privilege Escalation & Admin-Bypass Attempts (`Critical`)

- **Attacker Capability & Attack Scenario:** A user submits `{ "role": "admin" }` during `POST /api/auth/register` or `POST /api/auth/login`, tries to access admin UI/API routes, attempts to run `bootstrapAdmin.js` against production, or uses a legacy database account marked `role: "admin"` to read other users' documents, shares, or audit logs.
- **Assets & Security Impact:** Full platform compromise, cross-tenant data access, or unauthorized administrative privileges.
- **Existing Implemented Mitigation:**
  - `server/src/middleware/authValidation.js`: `rejectUnexpectedRegisterFields` and `rejectUnexpectedLoginFields` reject any key outside `["name", "email", "password"]` / `["email", "password"]` with `400`.
  - `server/src/models/User.js`: marks `role` `immutable: true` with default `"user"`, and `User.createRegisteredUser()` hardcodes `role: "user"`.
  - Owner-Based Access Control across `server/src/controllers/documentController.js`, `shareController.js`, and `auditController.js`: no route or controller grants elevated access based on `req.user.role === "admin"`, so legacy admin accounts cannot access other users' documents, shares, or audit entries. `client/` removed all `isAdmin` flags and admin UI controls.
  - `server/src/scripts/bootstrapAdmin.js`: isolated CLI script never imported into `app.js`, refuses execution when `NODE_ENV === "production"`, requires `--confirm-local-admin-bootstrap`, and aborts if an admin record exists.
- **Automated Test Evidence:**
  - `server/tests/auth.register.test.js`:
    - `test("rejects unexpected role field (and other extra fields) with HTTP 400")`
  - `server/tests/auth.login.test.js`:
    - `test("rejects missing, malformed, or unexpected fields (like role) on login with HTTP 400")`
  - `server/tests/bootstrapAdmin.test.js`:
    - `test("refuses execution when NODE_ENV is production without connecting to DB")`
    - `test("refuses execution when confirmation flag is missing")`
    - `test("refuses execution if any admin account already exists and still disconnects cleanly")`
    - `test("rejects invalid name, invalid email, weak/oversized passwords, and duplicate email while disconnecting cleanly")`
    - `test("creates initial admin with 12-round bcrypt hash, preserves role immutability, and disconnects cleanly")`
  - `server/tests/audit.test.js`:
    - `test("enforces GET /api/audit owner isolation (no admin bypass), safe authenticated verify, pagination/filter validation, and read-only HTTP methods")`
- **Test Status:** **Automated** (backend Jest tests) + **Manual** (React build & UI route inspection confirming no admin dashboard/routes exist).
- **Residual Risk & Limitations:** `bootstrapAdmin.js` remains on disk for local CLI recovery and explicitly checks `NODE_ENV === "production"`; if a local operator intentionally invokes it with `NODE_ENV=development` against a production database URL, the `NODE_ENV` guard would not block it unless a separate production DB ACL or `NODE_ENV=production` is enforced. Also, `role` remains serialized in login/`/me` responses for schema compatibility even though unused for authorization.

---

### TV-T11 — Information Leakage & Enumeration (`Medium`)

- **Attacker Capability & Attack Scenario:** An attacker probes error responses (`400`/`404`/`500`/`502`), probes `POST /api/auth/register` or `POST /api/documents/:id/shares` to enumerate registered user emails, inspects audit metadata for leaked URLs/tokens, or sends malformed payloads to trigger stack traces.
- **Assets & Security Impact:** User email disclosure, internal path/infrastructure disclosure, or secret leakage via error messages.
- **Existing Implemented Mitigation:**
  - `server/src/app.js`: global error handler suppresses stack traces and internal database errors, returning generic `"Internal server error."` (`500`), `"Invalid JSON payload."` (`400`), or `"Request payload too large."` (`413`).
  - `server/src/controllers/authController.js`: returns identical `401` `"Invalid email or password."` on login failures and generic sanitized messages elsewhere.
  - `server/src/services/auditService.js` & `storageService.js`: scrub secrets, passwords, CSRF tokens, JWTs, Supabase keys, URLs, and env variable values from logs and stored audit metadata.
- **Automated Test Evidence:**
  - `server/tests/auth.login.test.js`: generic `401` parity tests cited in `TV-T02`.
  - `server/tests/audit.test.js`:
    - `test("sanitizeAuditMetadata removes secrets, storage paths, tokens, and URLs")`
  - `server/tests/storageService.test.js` & `server/tests/documents.test.js`: error sanitization tests cited in `TV-T07`.
- **Test Status:** **Partially Automated** (error/log sanitization and login generic-error parity are **Automated**; global Express `500` unhandled-exception stack-trace suppression and share/registration email-enumeration tradeoffs are **Not tested** via dedicated edge-case assertions).
- **Residual Risk & Limitations (Known Enumeration Vectors):**
  - `POST /api/auth/register` returns `409` `"An account with this email already exists."` on duplicate emails (standard UX tradeoff, rate-limited to 15/15 min).
  - `POST /api/documents/:id/shares` returns `404` `"Recipient user not found."` when sharing with an unregistered email, allowing an authenticated document owner to verify whether a target email has a TrustVault account (mitigated partially by `shareWriteLimiter` = 30/15 min).
  - Single-document endpoints return `403` vs. `404` for valid existing vs. missing `ObjectId`s (`TV-T01`).

---

## 3. Threat Coverage Matrix

| Threat ID | Threat Area | Severity | Primary Implementation Files | Exact Automated Test File(s) | Verification Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TV-T01** | Unauthorized document access & IDOR | Critical | `server/src/middleware/requireAuth.js`, `server/src/controllers/documentController.js` | `documents.test.js`, `sharedDocuments.test.js`, `auth.login.test.js` | **Automated** *(mocked DB/storage)* + Manual |
| **TV-T02** | Authentication attacks & brute force | High | `server/src/controllers/authController.js`, `authValidation.js`, `rateLimiters.js` | `auth.register.test.js`, `auth.login.test.js` | **Automated** *(in-memory limiter, mocked User)* |
| **TV-T03** | Session hijacking, fixation & CSRF | High | `server/src/config/session.js`, `csrf.js`, `authController.js`, `client/src/services/api.js` | `auth.login.test.js`, `auth.csrf.test.js` | **Automated** *(backend)* + Manual *(browser)* |
| **TV-T04** | Unauthorized share create/update/revoke | Critical | `server/src/controllers/shareController.js`, `shareValidation.js`, `Share.js`, `rateLimiters.js` | `shares.test.js` | **Automated** *(mocked Share/Document)* |
| **TV-T05** | View-only users downloading files | High | `server/src/controllers/documentController.js`, `client/src/pages/SharedWithMePage.jsx` | `shares.test.js` | **Automated** *(backend `/view` & `/download`)* + Manual *(UI)* |
| **TV-T06** | Access after revocation | Critical | `server/src/controllers/shareController.js`, `documentController.js` | `shares.test.js`, `sharedDocuments.test.js` | **Automated** *(mocked DB)* + Manual |
| **TV-T07** | Public URL & secret exposure | Critical | `server/src/config/supabase.js`, `storageService.js`, `Document.js`, `fileSecurity.js` | `documents.test.js`, `storageService.test.js`, `sharedDocuments.test.js` | **Automated** *(mocked Supabase SDK)* + Manual *(bucket/Git)* |
| **TV-T08** | Audit log tampering & cross-owner leakage | High | `server/src/models/AuditLog.js`, `auditService.js`, `auditController.js`, `auditRoutes.js`, `config/audit.js` | `audit.test.js` | **Automated** *(in-memory store + mocked Mongoose tx)* |
| **TV-T09** | Malicious file uploads & active content | High | `server/src/middleware/uploadMiddleware.js`, `fileSecurity.js`, `documentController.js` | `documents.test.js` | **Automated** |
| **TV-T10** | Privilege escalation & admin bypass | Critical | `server/src/models/User.js`, `authValidation.js`, `auditController.js`, `bootstrapAdmin.js`, `client/src/` | `auth.register.test.js`, `auth.login.test.js`, `bootstrapAdmin.test.js`, `audit.test.js` | **Automated** *(backend)* + Manual *(frontend UI)* |
| **TV-T11** | Information leakage & enumeration | Medium | `server/src/app.js`, `authController.js`, `shareController.js`, `auditService.js`, `storageService.js` | `audit.test.js`, `storageService.test.js`, `auth.login.test.js`, `documents.test.js` | **Partially Automated** *(sanitization/login parity automated; stack-trace 500 & email-enumeration risks documented)* |

---

## 4. Automated Tests vs. Manual Verification

### Automated Verification Scope (Backend Jest + Supertest)
Latest full run after final backend edits: **9 test suites passed (`9/9`), 84 tests passed (`84/84`), 0 failed, 0 skipped** (`npm test` in `server/`):
- `server/tests/auth.register.test.js` (`10` tests)
- `server/tests/auth.login.test.js` (`12` tests)
- `server/tests/auth.csrf.test.js` (`8` tests)
- `server/tests/documents.test.js` (`18` tests)
- `server/tests/storageService.test.js` (`7` tests)
- `server/tests/shares.test.js` (`9` tests)
- `server/tests/sharedDocuments.test.js` (`7` tests)
- `server/tests/audit.test.js` (`8` tests)
- `server/tests/bootstrapAdmin.test.js` (`5` tests)

**Important caveat:** Every HTTP integration suite mocks Mongoose queries (`User`, `Document`, `Share`), uses `InMemorySessionStore` and `createInMemoryAuditStore()` (plus a mocked `mongoose.startSession()` test for MongoDB `WriteConflict` code `112`), and mocks the Supabase client/storage service. Therefore, automated tests verify **application-layer security logic, validation, HTTP status codes, headers, and HMAC cryptography**, rather than network TLS, Atlas network ACLs, Supabase bucket IAM policies, or live browser rendering.

### Manual & Operational Verification Items
The following controls require live environment / operational verification (not covered by automated Jest tests):
1. Confirming Supabase bucket `trustvault-documents` has `public: false` and no anonymous RLS/storage policies.
2. Verifying MongoDB Atlas TLS connection, IP access allowlist, and TTL session cleanup in production.
3. Testing live `client/` -> Vercel `/api/*` rewrite -> Render backend end-to-end (`__Host-trustvault.x-csrf-token`, `Secure` `trustvault.sid`, multi-hop `trust proxy` TLS header propagation).
4. Checking `git status --short --ignored` and `git ls-files` to ensure `server/.env` and credentials remain untracked.
5. Running `npm run build` in `client/` (`vite build`) to verify frontend compilation cleanly.

---

## 5. Untested Threats & Remaining Security Limitations

1. **No Live-Database / Live-Storage Automated Integration Suite:** Automated tests do not run against an ephemeral MongoDB replica set (`mongodb-memory-server`) or staging Supabase project; live MongoDB schema index creation, real `connect-mongo` session persistence, and real Supabase API error behavior rely on manual smoke testing.
2. **No Automated Frontend Security or E2E Tests:** `client/` has no Jest/Vitest/Playwright tests verifying React XSS safety, CSRF token refresh after login, or UI action-hiding across routes (`SharedWithMePage.jsx`, `ShareModal.jsx`, `AuditLogsPage.jsx`); frontend verification currently consists of `vite build` plus manual browser checks.
3. **Single-Instance In-Memory Rate Limiting:** `express-rate-limit` (`server/src/middleware/rateLimiters.js`) uses `MemoryStore`, which does not share counters across scaled Render/Node instances and resets on restarts.
4. **No Malware / Deep Content Sanitization Engine:** Allowed file types (PDF, PNG, JPEG, TXT, MP4, WebM) are validated by size, extension, and header magic bytes—not scanned by antivirus/CDR engines for polyglot payloads or malformed media parser exploits.
5. **Client-Side Capture for View-Only Non-PDF Content:** Users with `view` permission on images, text, or videos receive raw viewable bytes over HTTP (`200` on `/view`) and can capture screenshots or inspect browser responses.
6. **External Audit Anchoring & Database Administrator Threat:** While `AuditLog` pre-hooks and HMAC-SHA256 detect app-level tampering, anyone with both full MongoDB Atlas write access and `AUDIT_HMAC_SECRET` could recompute and replace the entire chain from `GENESIS`. External immutable log anchoring (e.g., S3 Object Lock or external timestamping) is not implemented.
7. **Authenticated Email Enumeration & ID Existence Signals:** `POST /api/documents/:id/shares` (`404 "Recipient user not found."`) allows an authenticated user to probe whether an email is registered, and `403` vs `404` on single-document IDs reveals whether a valid `ObjectId` corresponds to an existing document.
8. **Missing Document Deletion & CSP/CORS Hosting Dependencies:** There is no user-facing document deletion endpoint (`DELETE /api/documents/:id`); `server/src/app.js` leaves `cors` unmounted (assuming same-origin Vercel `/api/*` rewrite in `client/vercel.json`) and relies on Render/Vercel proxy headers matching `trust proxy: 1`.
