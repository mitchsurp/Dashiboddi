# Dashiboddi

**Dashiboddi** *(Swahili for "Dashboard")* is a modern, lightweight public dashboard for Home Assistant with a native **Lovelace UI** look and feel. It features a full-screen **WYSIWYG Visual Editor** for easy configuration and a public dashboard designed for shared spaces, guests, tablets, and kiosks with no login required.

> [!IMPORTANT]
> Dashiboddi is designed to be public-facing, so you **must** protect both `/admin` and `/api/admin` in your reverse proxy **and** set `ADMIN_TOKEN` in your container environment. See the [Security & Reverse Proxy Setup](#security--reverse-proxy-setup) section below.

## Preview

| Dark Mode | Light Mode |
|:---:|:---:|
| ![Public Dashboard (Dark Mode)](screenshots/dashboard-dark.png) | ![Public Dashboard (Light Mode)](screenshots/dashboard-light.png) |

<br>

![WYSIWYG Visual Editor](screenshots/visual-editor.png)

## Key Features

- **✨ Visual WYSIWYG Editor**: Click cards to edit properties in real-time with a live preview.
- **🎨 Lovelace Aesthetic**: Closely matches Home Assistant's native design language, including Light and Dark modes.
- **🏷️ Material Design Icons, Custom Images & Favicons**: Full `@mdi/font` icon support, solid color swatches, custom card images served from `/data/uploads/`, and a configurable site favicon (upload or external URL, defaulting to Dashiboddi's geometric **D** monogram).
- **💬 Feedback & Guestbook**: Let visitors leave feedback and heart guestbook entries, with rate limiting, persistent storage, and optional Home Assistant push notifications.
- **📦 Zero External Databases**: All configuration, feedback, backups, and uploads are stored locally in `/data`.
- **🔄 Backup & Transfer**: Manual and scheduled cron backups (with HA tokens stripped) plus one-click JSON export/import for migrating between installs.
- **🛡️ Built-in Security Hardening**: Constant-time `ADMIN_TOKEN` authentication, per-endpoint rate limiting, strict raster-only image uploads, SSRF token-forwarding protection, and hardened HTTP security headers.

## Quick Start (Docker Compose)

```bash
# 1. Clone the repository
git clone https://github.com/mitchsurp/Dashiboddi.git
cd Dashiboddi

# 2. Generate a strong ADMIN_TOKEN and configure docker-compose.yml
openssl rand -hex 32

# 3. Start Dashiboddi
docker compose up -d

# 4. Open the Admin Panel to connect Home Assistant
open http://localhost:3002/admin/

# 5. View your Public Dashboard
open http://localhost:3002/
```

Prebuilt images are automatically published to GitHub Container Registry on every push to `main`:

```
ghcr.io/mitchsurp/dashiboddi:latest
```

## Unraid Setup & Backup Migration

To run Dashiboddi on Unraid (with automatic updates via `ghcr.io/mitchsurp/dashiboddi:latest`):

1. **Create a new Docker container** in Unraid with:
   - **Name:** `Dashiboddi`
   - **Repository:** `ghcr.io/mitchsurp/dashiboddi:latest`
   - **Network Type:** `bridge`
   - **Port:** Container `3000` → Host `3002` (TCP)
   - **Path:** Container `/data` → Host `/mnt/user/appdata/dashiboddi/data` (Read/Write)
   - **Variable:** `ADMIN_TOKEN` = `<your generated secret>`
   - **Variable:** `TRUST_PROXY` = `1` *(recommended when behind Nginx Proxy Manager or Cloudflare)*
2. **Copy custom images (if migrating):** If your layout uses locally uploaded images (`/uploads/...`), copy your previous `uploads/` folder into `/mnt/user/appdata/dashiboddi/data/uploads/`.
3. **Connect & import your backup:**
   - Open `http://<unraid-ip>:3002/admin/` on your local network.
   - Enter your **`ADMIN_TOKEN`**, your **Home Assistant URL**, and a fresh **Home Assistant Long-Lived Access Token**, then click **Connect & Load Entities**.
   - Scroll to **Backup & Transfer → Import Config**, select your exported backup `.json` file, and click **Import**. Your HA URL and token are preserved while your full layout and settings are restored.

## Setup Guide

1. **Connect to Home Assistant**:
   - Open the Admin Panel (`/admin/`).
   - Enter your `ADMIN_TOKEN` (if set), your Home Assistant URL, and a **Long-Lived Access Token** (generated in HA under Profile → Security → Long-Lived Access Tokens).
2. **Select Entities**:
   - Browse and search your HA entities and select the ones you want to display.
3. **Customize in Visual Editor**:
   - Click **✨ Open Visual Editor** to design your layout.
   - Click any card to customize its label, icon (MDI), fill color, custom image URL (`/uploads/...` or `https://...`), and alignment.
   - Assign **Sub Entities** to display secondary values (like revenue beneath daily kWh).
4. **Save & Publish**:
   - Changes take effect immediately on the public dashboard.

## Environment Variables

| Variable | Required / Optional | Default | Description |
|:---|:---:|:---:|:---|
| `ADMIN_TOKEN` | **Recommended** | *(none)* | Secret bearer token required to access all `/api/admin/*` endpoints. Verified with constant-time comparison. Enter this token in Step 1 of `/admin/` to authenticate the admin UI. |
| `TRUST_PROXY` | Optional | *(unset)* | Set to `1` (or `true`) when running behind a reverse proxy (e.g. Nginx Proxy Manager) so rate limiting and feedback logs see the real client IP from `X-Forwarded-For`. |
| `CORS_ORIGIN` | Optional | *(disabled)* | By default, cross-origin requests are **not** allowed (no wildcard `*`). Set to a single origin (e.g. `https://example.com`) only if you explicitly need cross-origin API access. |
| `PORT` | Optional | `3000` | Internal port the Express server listens on inside the container. |
| `NODE_ENV` | Optional | `production` | Node.js runtime environment. |

> [!NOTE]
> Home Assistant connection details (HA URL and Long-Lived Access Token) are configured in `/admin/` and stored with `0600` permissions in `/data/config.json`. Backups and exports automatically strip the HA token.

## Security & Reverse Proxy Setup

Always use **both** layers below when exposing Dashiboddi to the internet:

1. **Set `ADMIN_TOKEN`** in the container environment (generate one with `openssl rand -hex 32`).
2. **Block both `/admin` and `/api/admin` at your reverse proxy** so only your LAN can reach admin routes.

### Nginx Proxy Manager (NPM)

In your Proxy Host → **Custom Locations**, add **two** locations:
- Location 1: `/admin`
- Location 2: `/api/admin`

> [!WARNING]
> Do **not** write `/api/admin/*` in Nginx Proxy Manager. In Nginx, `*` in a prefix `location` is matched as a literal asterisk character, which leaves `/api/admin/login`, `/api/admin/entities`, and all other admin endpoints publicly accessible. Use `/api/admin` (without `/*`).

In each location's gear icon (**Advanced**), add:

```nginx
return 403;
```

Then access the admin panel directly on your local network at `http://<server-ip>:3002/admin/`.

### Raw Nginx

```nginx
location ~ ^/(admin|api/admin)(/|$) {
    allow 192.168.0.0/16;
    allow 10.0.0.0/8;
    deny all;
    proxy_pass http://127.0.0.1:3002;
}
```

*(Note: if traffic arrives via a Docker-hosted tunnel like `cloudflared` on `172.16.0.0/12`, do not `allow 172.16.0.0/12;` on your public proxy host.)*

## Project Structure

```
.
├── backend/
│   ├── server.js          # Express API, HA Proxy, Rate Limiter & Feedback Logic
│   └── package.json
├── admin/
│   └── index.html         # WYSIWYG Admin Interface
├── frontend/
│   ├── favicon.svg        # Default Dashiboddi geometric "D" monogram favicon
│   └── index.html         # Public Lovelace-style Dashboard
├── .github/workflows/
│   └── docker-publish.yml # Builds & pushes ghcr.io/mitchsurp/dashiboddi:latest
├── Dockerfile
├── docker-compose.yml
└── README.md
```
