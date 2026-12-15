# PeoplePulse HR

A local-first HR management prototype with administrator-managed HR accounts, SQLite persistence, responsive navigation, selectable themes, and an in-app support assistant. The application starts with an empty business dataset.

## Requirements
- Node.js 20 or later
- npm

## Run locally
1. Extract the project ZIP.
2. Open the `peoplepulse-hr` folder in Antigravity or a terminal.
3. Install dependencies: `npm install`
4. Copy `.env.example` to `.env` and set a long random `SESSION_SECRET`.
5. Optional: add an `OPENAI_API_KEY` to `.env` to enable live AI answers in the in-app assistant. Without a key, the assistant uses built-in troubleshooting guidance.
6. Start the app: `npm start`
7. Open `http://127.0.0.1:3000`.
8. Create the first administrator account. There are no default credentials.

## Included
- First-run administrator setup; no public self-registration.
- Admin-created HR accounts with role checks and password hashing.
- SQLite database and SQLite-backed sessions in `data/`.
- Employee, department, attendance, leave, recruitment, performance and announcement modules.
- Admin support inbox for in-app support tickets.
- Responsive desktop sidebar and mobile slide-out navigation.
- Collapsible desktop navigation.
- Six selectable accent/dark themes; theme preference is stored in the browser.
- Floating PeoplePulse Assistant with common troubleshooting guidance and optional OpenAI-powered replies.

## AI assistant configuration
The API key is read only by the server and is never sent to the browser. Set `OPENAI_API_KEY` in `.env`; optionally set `OPENAI_MODEL`. If no key is configured, the assistant remains available in local-help mode.

## Important deployment notes
This package is a development prototype, not yet production-hardened. Before exposing it to the public internet, configure a strong unique `SESSION_SECRET`, HTTPS, secure cookies, database backups, a persistent disk, and suitable access controls. Review privacy, retention, audit logging and applicable employment-data requirements before storing real employee information.

## Data
Business records and sessions are stored in `data/`. Back up this directory while the server is stopped. Never commit `.env` or the `data/` directory.


## Administrator password recovery (hosted deployment)

1. In the hosting dashboard, add an environment variable named `ADMIN_RECOVERY_KEY` and generate a strong random value of at least 24 characters.
2. Open `/recover.html` on your deployed site.
3. Enter the administrator email, the recovery key, and a new password (at least 12 characters).
4. After a successful reset, remove or rotate `ADMIN_RECOVERY_KEY` in the hosting dashboard. Each recovery key is accepted only once per database.

This recovery flow does not provide public password reset by email. Keep the recovery key private. Back up the database before deploying updates; ephemeral hosting filesystems may not preserve SQLite data across redeploys or restarts.
