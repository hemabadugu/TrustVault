# TrustVault

> **Development Status:** Under active development (Initial Project Setup). No application features, authentication, file handling, or security controls have been implemented yet.

---

## Problem Statement

Sharing sensitive documents online often forces users to choose between convenience and control. Common pitfalls include public or guessable download links, inability to separate read-only viewing from downloading, delayed or ineffective access revocation, and missing audit trails. When unauthorized access occurs or permissions change, owners frequently have no reliable visibility into who accessed a file or when.

## Project Objectives

TrustVault is being built as part of a 7-day software development challenge with a security-first architecture. Its core objectives are to:

1. Authenticate users securely using server-managed sessions and strong password hashing.
2. Store uploaded documents privately so they are never exposed via public storage URLs.
3. Enforce strict server-side authorization on every document action.
4. Allow document owners to share files with specific registered users under explicit `view` or `download` permissions.
5. Support immediate access revocation so revoked users lose access on their very next request.
6. Record every security-relevant and document-related event in an immutable-by-design audit log.
7. Validate security guarantees through automated tests before considering any feature complete.

## Planned Technology Stack

| Layer | Planned Technologies |
| :--- | :--- |
| **Frontend** | React.js, Vite, JavaScript, Tailwind CSS *(to be configured later)* |
| **Backend** | Node.js, Express.js, JavaScript |
| **Database & Storage** | MongoDB Atlas, Mongoose, Supabase Private Storage |
| **Authentication & Security** | Express sessions, bcrypt, Helmet, CORS, CSRF protection, Rate limiting |
| **Testing** | Jest, Supertest |

## Main Features (Planned)

- **User Registration & Login:** Account creation and session-based authentication.
- **Private Document Upload:** Authenticated owners upload documents into private storage with metadata tracked in MongoDB.
- **Granular User Sharing:** Owners share documents with specific users and assign either `view` or `download` permission.
- **Immediate Revocation:** Owners can revoke a user's access immediately, enforced on the backend.
- **Audit Logging:** Every important action (authentication attempts, uploads, views, downloads, shares, revocations, and denied access attempts) is recorded in an audit log.
- **Default-Deny Access Control:** Unauthorized users are strictly denied access to document metadata and file contents.

## High-Level Architecture (Planned)

```text
+-------------------+       HTTPS / Session Cookie        +----------------------+
|   React + Vite    | <---------------------------------> |  Express.js Backend  |
|  Client (client/) |        + CSRF Token Header          |      (server/)       |
+-------------------+                                     +----------+-----------+
                                                                     |
                                         +---------------------------+---------------------------+
                                         |                                                       |
                                         v                                                       v
                            +-------------------------+                           +-----------------------------+
                            |  MongoDB Atlas          |                           |  Supabase Private Storage   |
                            |  (via Mongoose)         |                           |  (Server-Side Access Only)  |
                            |  - Users                |                           |  - Private Bucket           |
                            |  - Document Metadata    |                           |  - No Public URLs           |
                            |  - Share Permissions    |                           |  - Service Role Key on      |
                            |  - Audit Logs           |                           |    Backend Only             |
                            +-------------------------+                           +-----------------------------+
```

- **`client/`**: React + Vite frontend responsible for rendering the UI, sending credentialed API requests, and handling CSRF tokens. It never receives database credentials or Supabase service-role keys.
- **`server/`**: Express.js API server acting as the single security enforcement boundary. It validates sessions, checks ownership and share permissions in MongoDB, writes audit logs, and mediates all access to Supabase private storage.

## Repository Structure

```text
TrustVault/
├── client/       # Planned React + Vite frontend (not yet initialized)
├── server/       # Planned Node.js + Express backend (not yet initialized)
├── .gitignore    # Git exclusion rules (ignores secrets, dependencies, build/uploads)
├── README.md     # Project overview and planned architecture
├── PROMPTS.md    # AI engineering log and personal understanding tracker
└── THREATS.md    # Initial security threat model and test requirements
```

 ## Development Status

- **Current Phase:** Core implementation completed; production verification in progress.
- **Frontend:** React 19, Vite, and Tailwind CSS.
- **Backend:** Node.js and Express.js API.
- **Database:** MongoDB Atlas with Mongoose.
- **Authentication:** Registration, login, secure sessions, password hashing, and CSRF protection.
- **Document Storage:** Private Supabase Storage integration.
- **Document Sharing:** User-specific view and download permissions.
- **Access Revocation:** Server-side permission checks enforce revoked access.
- **Audit Logging:** Tamper-evident audit records with integrity verification.
- **Security:** Server-side authorization, default-deny access control, Helmet, and rate limiting.
- **Testing:** Automated backend tests and manual security checks completed in development.
- **Deployment:** Frontend deployed on Vercel and backend deployed on Render.
> **Development Status:** Core application implemented and deployed. Production verification and final security validation are in progress.