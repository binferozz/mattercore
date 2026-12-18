# MATTER CORE access backend

This Node.js server connects `adnan.html` and `adnan-admin.html` to a persistent SQLite database. It serves the app only to signed-in users and the admin panel only to administrators.

## Run locally

Requirements: Node.js 22.5 or newer.

In PowerShell:

```powershell
Set-Location "$HOME\Desktop\mattercore\mattercore-backend"
npm start
```

Open `http://localhost:3000/`. On first run, choose **First-time administrator setup**, create the admin account, then use the sign-in page for both admin and customers. Keep `adnan.html`, `adnan-admin.html`, and the `mattercore-backend` folder together inside `Desktop\mattercore`.

The SQLite database is created at `Desktop\mattercore\mattercore-backend\mattercore.sqlite`. Back it up securely; it contains account records and salted password hashes, never plaintext passwords.

## Access rules

- The admin creates a customer account and grants access in one action. Passwords must be at least 12 characters.
- The default paid-at time is the server's current time. An admin can enter a payment timestamp in UTC if the customer paid earlier.
- Seven business days are counted Monday through Friday in **UTC**, including the paid-at date when it is a weekday. Saturday and Sunday are skipped. A weekend payment starts counting on Monday.
- Access is available immediately when granted and ends at `23:59:59.999 UTC` on the seventh counted business day.
- Re-granting starts a new seven-business-day period. Revoking removes active sessions immediately; open customer apps are sent back to sign-in in real time.
- Admin actions and their UTC timestamps are persisted in the audit log. Admin dashboards receive live updates using server-sent events.
- Sessions use an HttpOnly, SameSite=Strict cookie and expire after eight hours. Server endpoints enforce roles and account expiry.

## Production deployment

Do not expose the development HTTP listener directly to the internet. Place the server behind an HTTPS reverse proxy and set:

```text
NODE_ENV=production
PUBLIC_ORIGIN=https://your-domain.example
HOST=127.0.0.1
PORT=3000
```

Keep the SQLite file on persistent storage, restrict access to it and its backups, and configure HTTPS, firewalling, monitoring, and regular backups at the host. The server uses Node's built-in SQLite module; use a current supported Node.js release.
