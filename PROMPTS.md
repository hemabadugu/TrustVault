# TrustVault – AI Prompts & Engineering Log

This document tracks AI interactions, decisions, mistakes, corrections, and my own understanding throughout the 7-day TrustVault development challenge.

> **Note:** Only completed steps are recorded here. Features are not marked as working until implemented and verified with tests.

---

## 1. AI Prompts Used

### Day 1 – Initial Project Structure Setup
- **Prompt:** Asked the AI assistant (acting as a senior full-stack developer and security-focused software architect) to create the initial `TrustVault` folder structure (`client/`, `server/`, `.gitignore`, `README.md`, `PROMPTS.md`, `THREATS.md`) without implementing application code or creating secrets.

*(Add subsequent prompts here as each development step progresses.)*

---

## 2. AI-Generated Suggestions

### Day 1 – Initial Setup
- Keep `client/` and `server/` strictly separated so backend secrets (session secret, MongoDB URI, Supabase service-role key) remain isolated from frontend code.
- Define a threat model (`THREATS.md`) and required security tests before writing application code.
- Configure `.gitignore` to ignore `.env` and `.env.*` files while explicitly allowing `.env.example` templates (`!.env.example`).

*(Record future architectural, code, and security suggestions here for review.)*

---

## 3. Mistakes Encountered

*(None recorded yet. Document bugs, misconfigurations, or security oversights encountered during implementation here.)*

---

## 4. Corrections Made

*(None recorded yet. Document root causes and how each mistake was fixed and verified here.)*

---

## 5. My Understanding of the Implementation

### Day 1 – Architecture & Security Boundaries
- **Why `client/` and `server/` are separated:** The React frontend runs in the user's browser, which is an untrusted environment. Anything shipped to `client/` can be inspected by users, so private keys (like the Supabase service-role key or MongoDB connection string) must only live on the `server/`.
- **Why private storage matters:** Storing files in a public bucket with a shareable URL would allow anyone who obtains the link to bypass permission checks and revocation. All document access must be gated by the Express backend after checking authentication and permissions.
- **Why `THREATS.md` comes before coding:** Listing concrete threats (such as IDOR, access after revocation, and view-only bypasses) up front makes it clear what security checks and tests must be written for every endpoint.

*(Update this section after each milestone to summarize how the implemented code works in your own words.)*
