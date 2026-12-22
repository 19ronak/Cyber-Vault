# CyberVault — File & URL Security Intelligence Platform

CyberVault is a multi-user cybersecurity investigation platform featuring custom Argon2id user accounts, session & account security, and two independent inspection workspaces:

- **FileSentry** — Static file security inspection: magic-byte verification, extension spoofing detection, SHA-256 / SHA-1 / MD5 cryptographic fingerprints, Shannon entropy, metadata extraction (PDF, PNG, JPEG EXIF, OOXML/OLE2 macros, PE executables, and scripts), password-protection detection, isolated corrupt-file handling, and non-extracting ZIP archive inspection with zip-bomb and path-traversal protection.
- **LinkShield** — URL threat inspection: syntax normalization without obscuring characters, embedded redirect parameter inspection, phishing and brand-impersonation heuristics, IDN/Punycode homograph detection, DNS & RDAP domain age lookup, live TLS certificate inspection, distinct network outcome reporting, and SSRF-guarded redirect chain tracing.

## Architecture

- **Frontend (`src/`)**: React 19, TypeScript, Vite, Tailwind CSS v4, React Router, Motion, Recharts, Lucide Icons. Supports optional `VITE_API_BASE_URL` when deployed separately from the backend API.
- **Backend (`server.ts`, `server/`)**: Express API server with HTTP-only session cookies (`SameSite=None; Secure; Partitioned` over HTTPS), CSRF validation, Argon2id password hashing (with automatic legacy scrypt rehash), `nodemailer` + HTTPS API email delivery, Multer isolated temporary uploads, PostgreSQL persistence (`pg` connection pool targeting Supabase PostgreSQL with strict per-user data isolation), `tldts`, `adm-zip`, `pdfkit`, and `express-rate-limit`.
- **Database (`server/db/`)**: Advisory-locked, transactional, idempotent PostgreSQL migrations (`server/db/migrations/001_initial_schema.sql` and `server/db/migrate.ts`). All user accounts, password hashes, sessions, scans, findings, content analyses, malware results, settings, and notifications persist permanently in Supabase PostgreSQL. No SQLite fallback exists.
- **Temporary File Storage (`STORAGE_DIR/temporary`)**: Uploaded files are written only temporarily under randomized UUID filenames outside the public web root and deleted immediately after scanning. PDF reports are generated dynamically from persisted PostgreSQL records.

## Environment Variables

Copy `.env.example` and configure your environment:

### Core & Database (Required)
- `DATABASE_URL` *(required)*: Supabase PostgreSQL connection URI (pooler or direct).
- `DATABASE_SSL` / `DATABASE_SSL_REJECT_UNAUTHORIZED` / `DATABASE_SSL_CA` *(optional)*: Fine-tune TLS behavior for PostgreSQL.
- `DATABASE_POOL_MAX` *(optional, default `10`)*: Maximum pooled PostgreSQL connections.
- `APP_URL` *(recommended in production)*: Public base URL used for email verification links and origin matching.
- `CORS_ALLOWED_ORIGINS` *(optional)*: Comma-separated allowed frontend origins when frontend and backend are hosted on separate domains.
- `SESSION_SECRET` *(required in production, ≥32 chars)*: Secret key used to HMAC-hash OTPs and verification codes.
- `MAX_UPLOAD_MB` *(optional, default `25`, max `50`)*: Default maximum upload size per file.
- `STORAGE_DIR` *(optional)*: Temporary scratch directory for active file scans (safe to keep ephemeral).
- `VITE_API_BASE_URL` *(optional frontend build env)*: Backend API base URL when hosting frontend separately.

### Transactional Email (SMTP STARTTLS or HTTPS API)
- `SMTP_HOST`, `SMTP_PORT` *(default `587`)*, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` / `EMAIL_FROM`
- `EMAIL_PROVIDER` *(`auto` | `smtp` | `resend` | `brevo` | `sendgrid`)*
- `RESEND_API_KEY` / `BREVO_API_KEY` / `SENDGRID_API_KEY`

### Optional Threat Intelligence & Native Scanners
- `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`
- `CLAMAV_HOST`, `CLAMAV_PORT`, `CLAMAV_SOCKET`, `YARA_RULES_DIR`, `YARA_BINARY`

## Running Locally

```bash
# Install dependencies
npm install

# Run idempotent PostgreSQL migrations
npm run db:migrate

# Run development server (Express + Vite on port 3000)
npm run dev

# Run backend email transport diagnostics (prints zero secrets)
npm run email:diagnose

# Typecheck
npm run lint

# Run automated tests (set TEST_DATABASE_URL or DATABASE_URL to run live PostgreSQL integration tests)
npm test

# Production build & start
npm run build
npm start
```

## Production Deployment (Render + Supabase PostgreSQL)

1. Provision a free-tier **Supabase** project and copy the PostgreSQL connection string (`DATABASE_URL`).
2. Push this repository to GitHub (never commit `.env`, `node_modules`, or local storage files).
3. Deploy with `render.yaml` on Render (Docker web service — no persistent disk required for database storage).
4. Set `DATABASE_URL`, `APP_URL`, and optional `CORS_ALLOWED_ORIGINS` / email / threat-intel secrets in Render's environment settings.
5. Migrations run automatically and idempotently on backend startup using a PostgreSQL advisory lock. Never drop tables or wipe production data.
6. Confirm `/api/health` returns HTTP `200` with `{"status":"ok","database":"connected"}`.
