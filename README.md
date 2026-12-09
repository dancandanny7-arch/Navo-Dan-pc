# NOVA Website — Version 2

A server-backed website starter with account registration, secure password hashing,
session-based login, a protected user dashboard, and a basic administrator user list.

## Requirements
- Node.js 20 or newer
- npm
- A host with a persistent disk for the SQLite database

## Run on your computer
1. Extract this ZIP.
2. Copy `.env.example` to `.env`.
3. Set a long random `SESSION_SECRET` (at least 32 characters).
4. Set `ADMIN_EMAIL` and a strong `ADMIN_PASSWORD` (at least 12 characters).
5. Open a terminal in the project folder and run:
   `npm install`
   `npm start`
6. Open `http://localhost:3000`.

The first start creates the administrator account if that email is not already in
the database. The administrator password is hashed before storage. After the first
successful setup, remove `ADMIN_PASSWORD` from the hosting environment and keep
the database file safe. Do not share your `.env` file.

## Deploy online
Deploy this folder to a Node.js hosting service that supports persistent storage.
Set the environment variables from `.env.example` in the host dashboard:
- `NODE_ENV=production`
- `SESSION_SECRET` = a unique random secret (32+ characters)
- `DATA_DIR` = a directory on the persistent disk, for example `/var/data`
- `ADMIN_EMAIL` and `ADMIN_PASSWORD` for first-time administrator creation

Use HTTPS. Attach a persistent disk at `DATA_DIR`; without it, SQLite accounts
and sessions may be lost when the host restarts or redeploys. Set the start
command to `npm start`.

## Included
- SQLite database for user records
- bcrypt password hashing
- HTTP-only, same-site session cookie
- Session storage in SQLite
- CSRF token checks on state-changing API requests
- Rate limiting for registration and login
- Helmet security headers and restrictive content policy
- Admin-only account listing and activate/deactivate controls

## Important production notes
- This is a starter project, not a substitute for a security review.
- Configure backups and monitor your hosting provider's persistent storage.
- Password reset emails are not enabled; an email provider and verified domain
  must be configured before offering self-service password recovery.
- Add privacy policy, terms, consent and data-retention practices before collecting
  real users' personal information.
- The first admin is seeded only if its email does not already exist. To change
  an administrator password, implement a dedicated authenticated password-change
  workflow; do not edit the database manually unless you know how to do so.
- Keep Node.js and dependencies updated.
