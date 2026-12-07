# TrustVault – Initial Security Threat Analysis

> **Implementation Status Notice:**  
> TrustVault is currently at the **initial project setup stage**. **None of the protections listed below are implemented or tested yet.**  
> Every control in this document represents a **planned mitigation** and a **required security test** to be built and verified during development.

---

## Threat Summary

| # | Threat | Current Status |
| :--- | :--- | :--- |
| 1 | Unauthorized document access | Planned — Not Implemented |
| 2 | Insecure authentication | Planned — Not Implemented |
| 3 | Session hijacking | Planned — Not Implemented |
| 4 | Broken access control / IDOR | Planned — Not Implemented |
| 5 | View-only users downloading files | Planned — Not Implemented |
| 6 | Access after revocation | Planned — Not Implemented |
| 7 | Public file URL exposure | Planned — Not Implemented |
| 8 | Audit log modification or deletion | Planned — Not Implemented |
| 9 | Malicious file uploads | Planned — Not Implemented |

---

## 1. Unauthorized Document Access

- **Threat Description:** An unauthenticated visitor or an authenticated user who is neither the document owner nor an explicitly authorized recipient attempts to read document metadata or retrieve file contents.
- **Potential Impact:** Confidentiality breach; sensitive or private user documents are exposed to unauthorized parties.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Enforce authentication middleware on all document endpoints (`401 Unauthorized` when no valid session exists).
  - Enforce server-side authorization checks verifying either document ownership or an active share record for the requesting user (`403 Forbidden` otherwise).
  - Adopt a default-deny policy where access is refused unless an explicit authorization check succeeds.
- **Security Test Required:**
  - Automated Jest + Supertest tests confirming unauthenticated requests receive `401` and authenticated non-owner/non-shared users receive `403` across all metadata, view, download, share, and delete endpoints.

---

## 2. Insecure Authentication

- **Threat Description:** Weak password storage, missing input validation, credential stuffing, or brute-force login attempts allow attackers to compromise user accounts.
- **Potential Impact:** Account takeover, allowing attackers to impersonate legitimate document owners or recipients.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Hash all passwords using `bcrypt` with an appropriate cost factor before storing in MongoDB; never store or log plaintext passwords.
  - Apply rate limiting on registration and login routes using `express-rate-limit`.
  - Return generic authentication error messages (e.g., "Invalid email or password") to avoid leaking whether an email exists.
  - Enforce minimum password complexity and validate request payloads server-side.
- **Security Test Required:**
  - Verify stored password hashes in tests are `bcrypt` hashes (not plaintext).
  - Verify login fails with generic errors for wrong email vs. wrong password.
  - Verify rate limiting triggers (`429 Too Many Requests`) after repeated failed login attempts.

---

## 3. Session Hijacking

- **Threat Description:** An attacker steals or forges a session cookie (via XSS, insecure transport, predictable IDs, or CSRF) and uses it to act as the victim.
- **Potential Impact:** Full impersonation of the victim, including uploading, viewing, sharing, or deleting documents.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Configure `express-session` with `HttpOnly` cookies (blocking JavaScript `document.cookie` access), `SameSite` (`Lax` or `Strict`), `Secure` in production HTTPS environments, and a strong server-side session secret from environment variables.
  - Store session data in a persistent server-side store (e.g., MongoDB session store) rather than in-memory in production.
  - Regenerate the session ID upon login and destroy the session + clear the cookie on logout.
  - Apply `helmet` security headers and CSRF protection on state-changing routes.
- **Security Test Required:**
  - Assert `Set-Cookie` headers include `HttpOnly` and `SameSite` attributes.
  - Verify state-changing requests without a valid CSRF token are rejected (`403`).
  - Verify old session cookies are rejected after logout.

---

## 4. Broken Access Control / IDOR (Insecure Direct Object Reference)

- **Threat Description:** A user manipulates a document ID, share ID, or user ID in a URL parameter, query string, or request body to access or modify another user's document or permissions.
- **Potential Impact:** Unauthorized reading, sharing, revoking, or deletion of arbitrary users' documents.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Never trust client-supplied `ownerId` or `userId` for authorization; always derive the acting user strictly from `req.session.userId`.
  - Validate object IDs before querying MongoDB and verify ownership (`document.owner === req.session.userId`) for owner-only actions (sharing, revoking, deleting).
  - Verify explicit share permissions (`documentId` + `sharedWithUserId`) for recipient actions.
- **Security Test Required:**
  - Automated tests where User B supplies User A's valid `documentId` or `shareId` to view, download, share, revoke, or delete endpoints and must receive `403 Forbidden` (or `404` where appropriate without leaking data).

---

## 5. View-Only Users Downloading Files

- **Threat Description:** A user granted `view` permission attempts to call the download endpoint directly, replay a download request, or extract the raw file via API manipulation.
- **Potential Impact:** Recipients with restricted `view` access obtain persistent local copies of sensitive documents outside intended controls.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Enforce permission-level checks on the backend: `/download` strictly requires ownership or a share record with `permission === 'download'`, rejecting `view`-only users with `403 Forbidden`.
  - Serve `/view` responses with `Content-Disposition: inline` (and appropriate headers) through backend-controlled streaming/rendering rather than issuing unrestricted download links.
  - *(Acknowledged limitation)*: Determined users can still screenshot or capture rendered browser content; technical controls prevent unauthorized direct file download endpoints and raw storage URL exposure, not physical screen capture.
- **Security Test Required:**
  - Grant User B `view` permission on a document owned by User A, then test that User B can access the view endpoint (`200`) but receives `403 Forbidden` on the download endpoint.

---

## 6. Access After Revocation

- **Threat Description:** An owner revokes a user's access, but the previously authorized user continues to access the document via cached tokens, open tabs, previously issued URLs, or stale permission checks.
- **Potential Impact:** Revoked users retain unauthorized access to confidential documents after trust has been withdrawn.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Query the authoritative share permission record in MongoDB on **every** view and download request; never cache authorization decisions on the client.
  - Delete or mark the share record revoked immediately in MongoDB when the owner triggers revocation.
  - Stream file access through the Express server (or use ultra-short-lived server-mediated access) so no long-lived signed URL survives revocation.
  - Set `Cache-Control: no-store` on sensitive document responses to discourage browser/proxy caching.
- **Security Test Required:**
  - Automated end-to-end test: Share document with User B -> confirm User B accesses document (`200`) -> User A revokes User B -> immediately confirm User B's subsequent view and download requests return `403 Forbidden`.

---

## 7. Public File URL Exposure

- **Threat Description:** Documents are stored in a public bucket, predictable paths are used, or Supabase service-role credentials/direct public URLs leak to the client, allowing anyone with the URL to bypass Express authorization.
- **Potential Impact:** Complete bypass of authentication, permissions, revocation, and audit logging.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Configure the Supabase storage bucket as **private** (never public).
  - Keep the Supabase service-role key strictly on the `server/` inside environment variables; never expose it to `client/` or commit it to Git.
  - Store files using non-guessable UUID/random object keys rather than original filenames alone.
  - Require all file retrievals to pass through authenticated, authorized Express endpoints.
- **Security Test Required:**
  - Verify API responses for document metadata and views do not leak Supabase service-role keys or permanent public storage URLs.
  - Confirm client bundle/environment configuration contains no backend storage secrets.

---

## 8. Audit Log Modification or Deletion

- **Threat Description:** A user (or compromised account) attempts to alter, forge, or delete audit log entries via API endpoints to cover up unauthorized activity.
- **Potential Impact:** Loss of forensic accountability, inability to detect breaches, and compromised compliance/audit integrity.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Design audit logs as **append-only**: expose only read endpoints (scoped appropriately, e.g., to document owners for their documents or user's own security events) and provide **no** API endpoints to update or delete audit log records.
  - Generate audit log entries exclusively on the server side (`actorId` from `req.session.userId`, server timestamp, action, target document, outcome) — never accept audit entries from client payloads.
  - Restrict Mongoose schema/queries so audit log documents are immutable after creation.
- **Security Test Required:**
  - Verify critical actions (register, login, failed login, upload, view, download, share, revoke, denied access) automatically create accurate audit records.
  - Verify no `PUT`, `PATCH`, or `DELETE` audit log endpoints exist or succeed (`404`/`403`/`405`).

---

## 9. Malicious File Uploads

- **Threat Description:** An attacker uploads executable scripts, malware, oversized files (denial of service), polyglot files, or filenames containing path-traversal characters (`../`).
- **Potential Impact:** Server storage exhaustion, denial of service, stored XSS if unsafe MIME types are rendered inline, or path traversal vulnerabilities.
- **Planned Mitigation *(Not Yet Implemented)*:**
  - Enforce strict file size limits (e.g., via `multer` limits) and reject oversized uploads.
  - Restrict allowed file types using both extension allowlists and server-side MIME / magic-byte inspection.
  - Sanitize original filenames for display and generate random UUID object keys for storage in Supabase (eliminating path traversal).
  - Set `X-Content-Type-Options: nosniff` (via `helmet`) and serve viewable documents safely so browsers do not execute uploaded HTML/JS as active scripts.
- **Security Test Required:**
  - Attempt to upload disallowed file types (e.g., `.exe`, `.html`, `.js`, spoofed extension) and confirm rejection (`400`/`415`).
  - Attempt to upload a file exceeding the maximum allowed size and confirm rejection (`413`/`400`).
  - Verify filenames with `../` are neutralized and never affect storage paths.
