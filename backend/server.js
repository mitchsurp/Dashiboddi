const express   = require("express");
const crypto    = require("crypto");
const fs        = require("fs");
const path      = require("path");
const multer    = require("multer");
const cron      = require("node-cron");
const rateLimit = require("express-rate-limit");
const fetch     = (...args) =>
  import("node-fetch").then(({ default: f }) => f(...args));

const app = express();
app.disable("x-powered-by");

// Optional reverse proxy trust for accurate client IPs in rate limiting & feedback
if (process.env.TRUST_PROXY) {
  const tp = process.env.TRUST_PROXY;
  app.set("trust proxy", tp === "true" ? 1 : (Number.isNaN(Number(tp)) ? tp : Number(tp)));
}

app.use(express.json({ limit: "2mb" }));

// ── Security headers & optional explicit CORS ─────────────────────────────────
const CORS_ORIGIN = (process.env.CORS_ORIGIN || "").trim();
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

  if (CORS_ORIGIN && req.headers.origin === CORS_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", CORS_ORIGIN);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization");
    if (req.method === "OPTIONS") return res.sendStatus(204);
  }
  next();
});

const CONFIG_PATH   = path.join("/data", "config.json");
const FEEDBACK_PATH = path.join("/data", "feedback.json");
const UPLOADS_DIR   = path.join("/data", "uploads");
const BACKUPS_DIR   = path.join("/data", "backups");
const MAX_FEEDBACK_ENTRIES = 500;

fs.mkdirSync(UPLOADS_DIR, { recursive: true });
fs.mkdirSync(BACKUPS_DIR, { recursive: true });

// ── Rate limiters ─────────────────────────────────────────────────────────────
const feedbackLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many feedback submissions. Please try again later." },
});

const likeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please try again later." },
});

const actionLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many actions. Please slow down." },
});

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many login attempts. Please try again later." },
});

// ── Validators ────────────────────────────────────────────────────────────────
const ALLOWED_IMAGE_MIMES = new Map([
  ["image/jpeg", ".jpg"],
  ["image/png",  ".png"],
  ["image/webp", ".webp"],
  ["image/gif",  ".gif"],
  ["image/avif", ".avif"],
]);
const ALLOWED_FAVICON_MIMES = new Map([
  ...ALLOWED_IMAGE_MIMES,
  ["image/x-icon", ".ico"],
  ["image/vnd.microsoft.icon", ".ico"],
]);
const ENTITY_ID_RE   = /^[a-z0-9_]+\.[a-z0-9_]+$/i;
const IDENTIFIER_RE  = /^[a-z0-9_]+$/i;
const BACKUP_FILE_RE = /^backup_[0-9TZ-]+\.json$/;
const READONLY_DOMAINS = new Set(["sensor", "binary_sensor", "weather", "sun"]);

function parseHttpUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u;
  } catch {
    return null;
  }
}

function escapeHtmlAttr(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function resolveFavicon(layout) {
  const favUpload = layout?.faviconUpload ? path.basename(String(layout.faviconUpload)) : "";
  if (favUpload) return `/uploads/${favUpload}`;
  const rawUrl = String(layout?.faviconUrl || "").trim();
  if (rawUrl) {
    if (rawUrl.startsWith("/") && !rawUrl.startsWith("//")) return rawUrl;
    const parsed = parseHttpUrl(rawUrl);
    if (parsed) return parsed.href;
  }
  return "/favicon.svg";
}

function faviconMimeForPath(href) {
  const clean = String(href || "").split("?")[0].toLowerCase();
  if (clean.endsWith(".svg")) return "image/svg+xml";
  if (clean.endsWith(".ico")) return "image/x-icon";
  if (clean.endsWith(".png")) return "image/png";
  if (clean.endsWith(".webp")) return "image/webp";
  if (clean.endsWith(".gif")) return "image/gif";
  if (clean.endsWith(".jpg") || clean.endsWith(".jpeg")) return "image/jpeg";
  return "";
}

// ── Feedback helpers ──────────────────────────────────────────────────────────
function loadFeedback() {
  if (!fs.existsSync(FEEDBACK_PATH)) return [];
  try { return JSON.parse(fs.readFileSync(FEEDBACK_PATH, "utf8")); }
  catch { return []; }
}
function saveFeedback(list) {
  fs.writeFileSync(FEEDBACK_PATH, JSON.stringify(list, null, 2));
}

// ── Multer: bg image uploads (safe raster formats only — no SVG) ──────────────
const imgStorage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOADS_DIR),
  filename:    (_, file, cb) => {
    const ext = ALLOWED_IMAGE_MIMES.get(file.mimetype) || ".jpg";
    cb(null, `bg_${Date.now()}${ext}`);
  },
});
const uploadImg = multer({
  storage:    imgStorage,
  limits:     { fileSize: 20 * 1024 * 1024, files: 1 },
  fileFilter: (_, file, cb) =>
    ALLOWED_IMAGE_MIMES.has(file.mimetype)
      ? cb(null, true)
      : cb(new Error("Only JPEG, PNG, WebP, GIF, and AVIF images are allowed")),
});

// ── Multer: favicon uploads (safe raster/ICO formats only — no SVG) ───────────
const faviconStorage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOADS_DIR),
  filename:    (_, file, cb) => {
    const ext = ALLOWED_FAVICON_MIMES.get(file.mimetype) || ".png";
    cb(null, `favicon_${Date.now()}${ext}`);
  },
});
const uploadFavicon = multer({
  storage:    faviconStorage,
  limits:     { fileSize: 2 * 1024 * 1024, files: 1 },
  fileFilter: (_, file, cb) =>
    ALLOWED_FAVICON_MIMES.has(file.mimetype)
      ? cb(null, true)
      : cb(new Error("Only PNG, ICO, JPEG, WebP, GIF, and AVIF favicons are allowed")),
});

// ── Multer: import JSON uploads ───────────────────────────────────────────────
const jsonStorage = multer.memoryStorage();
const uploadJson  = multer({
  storage:    jsonStorage,
  limits:     { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (_, file, cb) =>
    (file.mimetype === "application/json" || file.originalname.endsWith(".json"))
      ? cb(null, true) : cb(new Error("JSON files only")),
});

// ── Optional admin token (constant-time comparison) ───────────────────────────
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "";
const ADMIN_TOKEN_HASH = ADMIN_TOKEN
  ? crypto.createHash("sha256").update(ADMIN_TOKEN).digest()
  : null;

function isValidAdminHeader(authHeader) {
  if (!ADMIN_TOKEN_HASH) return true;
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) return false;
  const candidate = authHeader.slice(7);
  const candidateHash = crypto.createHash("sha256").update(candidate).digest();
  return crypto.timingSafeEqual(candidateHash, ADMIN_TOKEN_HASH);
}

function requireAdmin(req, res, next) {
  if (isValidAdminHeader(req.headers["authorization"])) return next();
  res.status(401).json({ error: "Unauthorized" });
}

// ── Config helpers ────────────────────────────────────────────────────────────
function loadConfig() {
  if (!fs.existsSync(CONFIG_PATH)) return null;
  try { return JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8")); }
  catch { return null; }
}
function saveConfig(cfg) {
  fs.mkdirSync("/data", { recursive: true });
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2), { mode: 0o600 });
}

// ── Backup helpers ────────────────────────────────────────────────────────────
function makeBackup() {
  const cfg = loadConfig();
  if (!cfg) return null;
  // Strip the HA token from the backup
  const { token: _omit, ...safe } = cfg;
  const ts   = new Date().toISOString().replace(/[:.]/g, "-");
  const file = path.join(BACKUPS_DIR, `backup_${ts}.json`);
  fs.writeFileSync(file, JSON.stringify(safe, null, 2));
  // Keep only the 20 most recent backups
  const all = fs.readdirSync(BACKUPS_DIR)
    .filter(f => BACKUP_FILE_RE.test(f))
    .sort();
  while (all.length > 20) {
    fs.unlinkSync(path.join(BACKUPS_DIR, all.shift()));
  }
  return path.basename(file);
}

function listBackups() {
  return fs.readdirSync(BACKUPS_DIR)
    .filter(f => BACKUP_FILE_RE.test(f))
    .sort()
    .reverse()
    .map(f => {
      const stat = fs.statSync(path.join(BACKUPS_DIR, f));
      return { filename: f, size: stat.size, modified: stat.mtime.toISOString() };
    });
}

// ── Cron scheduler ────────────────────────────────────────────────────────────
let activeCronJob = null;

function applyCron(expression) {
  if (activeCronJob) { activeCronJob.stop(); activeCronJob = null; }
  if (!expression || expression === "off") return;
  if (!cron.validate(expression)) {
    console.warn(`Invalid cron expression ignored: "${expression}"`);
    return;
  }
  activeCronJob = cron.schedule(expression, () => {
    const name = makeBackup();
    if (name) console.log(`Scheduled backup: ${name}`);
  });
  console.log(`Backup cron set: "${expression}"`);
}

// Boot: restore cron from saved config
(function initCron() {
  const cfg = loadConfig();
  if (cfg?.backupCron) applyCron(cfg.backupCron);
})();

// ── Static: uploads & backups ─────────────────────────────────────────────────
app.use("/uploads", express.static(UPLOADS_DIR, {
  dotfiles: "deny",
  setHeaders: (res) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
  },
}));
// Backups are served through an authenticated endpoint, not statically

// ── Admin: upload bg image ────────────────────────────────────────────────────
app.post("/api/admin/upload-bg", requireAdmin, (req, res) => {
  uploadImg.single("bg")(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file) return res.status(400).json({ error: "No file received" });
    const cfg = loadConfig() || {};
    if (cfg.layout?.bgUpload) {
      const safeOld = path.basename(String(cfg.layout.bgUpload));
      if (safeOld && safeOld !== req.file.filename && safeOld.startsWith("bg_")) {
        const old = path.join(UPLOADS_DIR, safeOld);
        if (fs.existsSync(old)) fs.unlinkSync(old);
      }
    }
    res.json({ ok: true, url: `/uploads/${req.file.filename}`, filename: req.file.filename });
  });
});

// ── Admin: upload favicon ─────────────────────────────────────────────────────
app.post("/api/admin/upload-favicon", requireAdmin, (req, res) => {
  uploadFavicon.single("favicon")(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file) return res.status(400).json({ error: "No file received" });
    const cfg = loadConfig() || {};
    if (cfg.layout?.faviconUpload) {
      const safeOld = path.basename(String(cfg.layout.faviconUpload));
      if (safeOld && safeOld !== req.file.filename && safeOld.startsWith("favicon_")) {
        const old = path.join(UPLOADS_DIR, safeOld);
        if (fs.existsSync(old)) fs.unlinkSync(old);
      }
    }
    res.json({ ok: true, url: `/uploads/${req.file.filename}`, filename: req.file.filename });
  });
});

// ── Admin: login ──────────────────────────────────────────────────────────────
app.post("/api/admin/login", adminLoginLimiter, requireAdmin, async (req, res) => {
  const { haUrl, token, useExisting } = req.body || {};
  const parsedUrl = parseHttpUrl(haUrl);
  if (!parsedUrl) return res.status(400).json({ error: "Valid http(s) haUrl required" });
  const base = parsedUrl.toString().replace(/\/$/, "");
  const cfg  = loadConfig() || {};

  // Never send an existing HA token to a different origin (prevents SSRF token exfiltration)
  if (!token && useExisting) {
    const existingUrl = parseHttpUrl(cfg.haUrl);
    if (!existingUrl || existingUrl.origin !== parsedUrl.origin) {
      return res.status(400).json({ error: "Supply a new token when changing Home Assistant URL" });
    }
  }

  const effectiveToken = token || (useExisting ? cfg.token : null);
  if (!effectiveToken) return res.status(400).json({ error: "No token provided and none saved" });
  try {
    const r = await fetch(`${base}/api/`, { headers: { Authorization: `Bearer ${effectiveToken}` } });
    if (!r.ok) return res.status(401).json({ error: "HA rejected the token" });
    const data = await r.json();
    cfg.haUrl = base;
    if (token) cfg.token = token;
    saveConfig(cfg);
    res.json({ ok: true, message: data.message });
  } catch (e) {
    res.status(502).json({ error: `Cannot reach HA: ${e.message}` });
  }
});

// ── Admin: entities ───────────────────────────────────────────────────────────
app.get("/api/admin/entities", requireAdmin, async (req, res) => {
  const cfg = loadConfig();
  if (!cfg?.haUrl) return res.status(401).json({ error: "Not configured" });
  try {
    const r = await fetch(`${cfg.haUrl}/api/states`, {
      headers: { Authorization: `Bearer ${cfg.token}` },
    });
    const states = await r.json();
    res.json(states.map(s => ({ entity_id: s.entity_id, state: s.state, attributes: s.attributes })));
  } catch (e) {
    res.status(502).json({ error: e.message });
  }
});

app.get("/api/admin/services", requireAdmin, async (req, res) => {
  const cfg = loadConfig();
  if (!cfg?.haUrl) return res.status(401).json({ error: "Not configured" });
  try {
    const r = await fetch(`${cfg.haUrl}/api/services`, {
      headers: { Authorization: `Bearer ${cfg.token}` },
    });
    const services = await r.json();
    res.json(services);
  } catch (e) {
    res.status(502).json({ error: e.message });
  }
});

// ── Admin: save layout ────────────────────────────────────────────────────────
app.post("/api/admin/layout", requireAdmin, (req, res) => {
  const cfg = loadConfig();
  if (!cfg?.haUrl) return res.status(401).json({ error: "Not configured" });
  const { items, gridCols, title, font, bgImage, bgUpload, faviconUrl, faviconUpload, analyticsCode, backupCron, colorMode, notifyEntity } = req.body || {};
  const safeItems = Array.isArray(items) ? items : [];
  cfg.layout = {
    items:         safeItems,
    gridCols:      Number(gridCols) || 3,
    title:         String(title || "Home"),
    font:          String(font || ""),
    bgImage:       String(bgImage || ""),
    bgUpload:      bgUpload ? path.basename(String(bgUpload)) : "",
    faviconUrl:    String(faviconUrl || ""),
    faviconUpload: faviconUpload ? path.basename(String(faviconUpload)) : "",
    analyticsCode: String(analyticsCode || ""),
    colorMode:     colorMode === "light" ? "light" : "dark",
    notifyEntity:  String(notifyEntity || ""),
  };
  cfg.exposedEntities = safeItems.filter(i => i.type === "entity");
  // Save and apply cron separately (not inside layout)
  if (backupCron !== undefined) {
    cfg.backupCron = String(backupCron);
    applyCron(cfg.backupCron);
  }
  saveConfig(cfg);
  res.json({ ok: true, count: safeItems.length });
});

// ── Admin: feedback management ────────────────────────────────────────────────
app.get("/api/admin/feedback", requireAdmin, (req, res) => {
  res.json(loadFeedback());
});

app.delete("/api/admin/feedback/:id", requireAdmin, (req, res) => {
  const list = loadFeedback();
  const filtered = list.filter(f => f.id !== req.params.id);
  saveFeedback(filtered);
  res.json({ ok: true });
});

// ── Public: submit feedback ───────────────────────────────────────────────────
app.post("/api/public/feedback", feedbackLimiter, async (req, res) => {
  const { text } = req.body || {};
  if (typeof text !== "string") return res.status(400).json({ error: "Invalid text" });
  const cleanText = text.trim();
  if (!cleanText || cleanText.length > 250) return res.status(400).json({ error: "Invalid text" });

  const cfg = loadConfig();
  const feedback = {
    id: `${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`,
    ts: new Date().toISOString(),
    ip: req.ip || "unknown",
    text: cleanText,
    likes: 0,
  };

  const list = loadFeedback();
  list.unshift(feedback);
  if (list.length > MAX_FEEDBACK_ENTRIES) list.length = MAX_FEEDBACK_ENTRIES;
  saveFeedback(list);

  // Notify HA
  if (cfg?.layout?.notifyEntity && cfg.haUrl && cfg.token) {
    const parts = String(cfg.layout.notifyEntity).split(".");
    if (parts.length === 2 && IDENTIFIER_RE.test(parts[0]) && IDENTIFIER_RE.test(parts[1])) {
      try {
        const [domain, service] = parts;
        const shortText = cleanText.length > 100 ? cleanText.substring(0, 97) + "..." : cleanText;

        await fetch(`${cfg.haUrl}/api/services/${domain}/${service}`, {
          method: "POST",
          headers: { Authorization: `Bearer ${cfg.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            title: "New Dashboard Feedback",
            message: `From ${feedback.ip}: ${shortText}`,
          }),
        });
      } catch (e) {
        console.warn("Feedback notification failed:", e.message);
      }
    }
  }

  res.json({ ok: true });
});

// ── Public: guestbook ─────────────────────────────────────────────────────────
app.get("/api/public/guestbook", (req, res) => {
  const list = loadFeedback();
  res.json(list.map(({ ip: _ip, ...rest }) => rest));
});

app.post("/api/public/guestbook/:id/like", likeLimiter, (req, res) => {
  const list = loadFeedback();
  const entry = list.find(f => f.id === req.params.id);
  if (!entry) return res.status(404).json({ error: "Not found" });
  entry.likes = (entry.likes || 0) + 1;
  saveFeedback(list);
  res.json({ ok: true, likes: entry.likes });
});

// ── Admin: get layout ─────────────────────────────────────────────────────────
app.get("/api/admin/layout", requireAdmin, (req, res) => {
  const cfg = loadConfig();
  const layout = cfg?.layout || { items: [], gridCols: 3 };
  res.json({ ...layout, backupCron: cfg?.backupCron || "off" });
});

// ── Admin: status ─────────────────────────────────────────────────────────────
app.get("/api/admin/status", requireAdmin, (req, res) => {
  const cfg = loadConfig();
  if (!cfg?.haUrl) return res.json({ configured: false, adminTokenRequired: Boolean(ADMIN_TOKEN) });
  const bgUpload        = cfg.layout?.bgUpload ? path.basename(String(cfg.layout.bgUpload)) : "";
  const resolvedBg      = bgUpload ? `/uploads/${bgUpload}` : (cfg.layout?.bgImage || "");
  const faviconUpload   = cfg.layout?.faviconUpload ? path.basename(String(cfg.layout.faviconUpload)) : "";
  const resolvedFavicon = resolveFavicon(cfg.layout);
  res.json({
    configured:         true,
    adminTokenRequired: Boolean(ADMIN_TOKEN),
    haUrl:              cfg.haUrl,
    itemCount:          cfg.layout?.items?.length || 0,
    title:              cfg.layout?.title  || "Home",
    font:               cfg.layout?.font   || "",
    bgImage:            cfg.layout?.bgImage || "",
    bgUpload:           bgUpload,
    resolvedBg:         resolvedBg,
    faviconUrl:         cfg.layout?.faviconUrl || "",
    faviconUpload:      faviconUpload,
    resolvedFavicon:    resolvedFavicon,
    analyticsCode:      cfg.layout?.analyticsCode || "",
    notifyEntity:       cfg.layout?.notifyEntity || "",
    backupCron:         cfg.backupCron || "off",
  });
});

// ── Admin: export config (no token) ──────────────────────────────────────────
app.get("/api/admin/export", requireAdmin, (req, res) => {
  const cfg = loadConfig();
  if (!cfg) return res.status(404).json({ error: "No config to export" });
  const { token: _omit, ...safe } = cfg;
  const ts = new Date().toISOString().slice(0, 10);
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Disposition", `attachment; filename="dashiboddi-${ts}.json"`);
  res.send(JSON.stringify(safe, null, 2));
});

// ── Admin: import config ──────────────────────────────────────────────────────
app.post("/api/admin/import", requireAdmin, (req, res) => {
  uploadJson.single("config")(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file) return res.status(400).json({ error: "No file received" });
    let imported;
    try {
      imported = JSON.parse(req.file.buffer.toString("utf8"));
    } catch {
      return res.status(400).json({ error: "Invalid JSON" });
    }
    if (!imported || typeof imported !== "object" || Array.isArray(imported)) {
      return res.status(400).json({ error: "Invalid config structure" });
    }
    const current = loadConfig() || {};
    const importedLayout = (imported.layout && typeof imported.layout === "object")
      ? {
          ...imported.layout,
          items: Array.isArray(imported.layout.items) ? imported.layout.items : [],
          bgUpload: imported.layout.bgUpload ? path.basename(String(imported.layout.bgUpload)) : "",
          faviconUpload: imported.layout.faviconUpload ? path.basename(String(imported.layout.faviconUpload)) : "",
        }
      : current.layout;

    // Preserve live token AND never redirect an existing token to a different haUrl
    const safeHaUrl = current.token && current.haUrl
      ? current.haUrl
      : (parseHttpUrl(imported.haUrl) ? imported.haUrl.replace(/\/$/, "") : current.haUrl);

    const merged = {
      haUrl:           safeHaUrl,
      token:           current.token,
      layout:          importedLayout,
      exposedEntities: Array.isArray(imported.exposedEntities)
        ? imported.exposedEntities
        : (importedLayout?.items || []).filter(i => i.type === "entity"),
      backupCron:      imported.backupCron !== undefined ? String(imported.backupCron) : current.backupCron,
    };
    saveConfig(merged);
    if (merged.backupCron) applyCron(merged.backupCron);
    res.json({ ok: true, itemCount: merged.layout?.items?.length || 0 });
  });
});

// ── Admin: manual backup now ──────────────────────────────────────────────────
app.post("/api/admin/backup", requireAdmin, (req, res) => {
  const name = makeBackup();
  if (!name) return res.status(500).json({ error: "Nothing to back up" });
  res.json({ ok: true, filename: name });
});

// ── Admin: list backups ───────────────────────────────────────────────────────
app.get("/api/admin/backups", requireAdmin, (req, res) => {
  res.json(listBackups());
});

// ── Admin: download a backup ──────────────────────────────────────────────────
app.get("/api/admin/backups/:filename", requireAdmin, (req, res) => {
  const name = path.basename(req.params.filename);
  if (!BACKUP_FILE_RE.test(name)) return res.status(400).json({ error: "Invalid filename" });
  const file = path.join(BACKUPS_DIR, name);
  if (!fs.existsSync(file)) return res.status(404).json({ error: "Not found" });
  res.setHeader("Content-Disposition", `attachment; filename="${name}"`);
  res.setHeader("Content-Type", "application/json");
  res.sendFile(file);
});

// ── Admin: delete a backup ────────────────────────────────────────────────────
app.delete("/api/admin/backups/:filename", requireAdmin, (req, res) => {
  const name = path.basename(req.params.filename);
  if (!BACKUP_FILE_RE.test(name)) return res.status(400).json({ error: "Invalid filename" });
  const file = path.join(BACKUPS_DIR, name);
  if (!fs.existsSync(file)) return res.status(404).json({ error: "Not found" });
  fs.unlinkSync(file);
  res.json({ ok: true });
});

// ── Public: layout ────────────────────────────────────────────────────────────
app.get("/api/public/layout", async (req, res) => {
  const cfg    = loadConfig();
  const layout = cfg?.layout || { items: [], gridCols: 3 };
  const bgUpload        = layout.bgUpload ? path.basename(String(layout.bgUpload)) : "";
  const resolvedBg      = bgUpload ? `/uploads/${bgUpload}` : (layout.bgImage || "");
  const resolvedFavicon = resolveFavicon(layout);
  if (!layout.items.length) {
    const { analyticsCode: _a, notifyEntity: _n, ...safe } = layout;
    return res.json({ ...safe, resolvedBg, resolvedFavicon });
  }
  const entityItems = layout.items.filter(i => (i.type === "entity" || i.type === "gauge") && i.entity_id);
  const subEntities = layout.items.filter(i => i.sub_entity_id).map(i => i.sub_entity_id);
  const allNeededIds = [...new Set([...entityItems.map(e => e.entity_id), ...subEntities])]
    .filter(eid => ENTITY_ID_RE.test(String(eid)));

  try {
    const states = await Promise.all(
      allNeededIds.map(async eid => {
        const r = await fetch(`${cfg.haUrl}/api/states/${eid}`, {
          headers: { Authorization: `Bearer ${cfg.token}` },
        });
        const s = await r.json();
        return { entity_id: eid, state: s.state, attributes: s.attributes };
      })
    );
    const stateMap = Object.fromEntries(states.map(s => [s.entity_id, s]));
    const items = layout.items.map(item => {
      let processed = { ...item };
      if ((item.type === "entity" || item.type === "gauge") && item.entity_id) {
        const live = stateMap[item.entity_id] || {};
        processed.state = live.state;
        processed.attributes = live.attributes;
      }
      if (item.sub_entity_id) {
        const subLive = stateMap[item.sub_entity_id] || {};
        processed.sub_state = subLive.state;
        processed.sub_attributes = subLive.attributes;
      }
      return processed;
    });
    const { analyticsCode: _s, notifyEntity: _n, ...safeLayout } = layout;
    res.json({ ...safeLayout, resolvedBg, resolvedFavicon, items });
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

// ── Public: trigger action ────────────────────────────────────────────────────
app.post("/api/public/action/:entity_id", actionLimiter, async (req, res) => {
  const cfg = loadConfig();
  if (!cfg?.haUrl) return res.status(503).json({ error: "Not configured" });
  const { entity_id } = req.params;
  if (!ENTITY_ID_RE.test(entity_id)) return res.status(400).json({ error: "Invalid entity_id" });
  const allItems = cfg?.layout?.items || cfg?.exposedEntities || [];
  const exposed  = allItems.find(e => e.entity_id === entity_id);
  if (!exposed) return res.status(403).json({ error: "Entity not exposed" });
  const domain = entity_id.split(".")[0];
  if (READONLY_DOMAINS.has(domain)) return res.status(403).json({ error: "Entity is read-only" });
  const service     = exposed.service || "toggle";
  if (!IDENTIFIER_RE.test(service)) return res.status(400).json({ error: "Invalid service" });
  const serviceData = exposed.service_data || { entity_id };
  try {
    const r = await fetch(`${cfg.haUrl}/api/services/${domain}/${service}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.token}`, "Content-Type": "application/json" },
      body: JSON.stringify(serviceData),
    });
    res.json({ ok: true, result: await r.json() });
  } catch (e) {
    res.status(502).json({ error: e.message });
  }
});

// ── Legacy ────────────────────────────────────────────────────────────────────
app.post("/api/admin/expose", requireAdmin, (req, res) => {
  const cfg = loadConfig();
  if (!cfg?.haUrl) return res.status(401).json({ error: "Not configured" });
  const { entities } = req.body || {};
  if (!Array.isArray(entities)) return res.status(400).json({ error: "entities must be an array" });
  cfg.exposedEntities  = entities;
  cfg.layout           = cfg.layout || {};
  cfg.layout.items     = entities.map(e => ({ ...e, type: "entity" }));
  saveConfig(cfg);
  res.json({ ok: true, count: entities.length });
});

app.get("/api/public/entities", async (req, res) => {
  const cfg   = loadConfig();
  const items = cfg?.layout?.items || cfg?.exposedEntities || [];
  const entityItems = items.filter(i => (!i.type || i.type === "entity") && ENTITY_ID_RE.test(String(i.entity_id || "")));
  if (!entityItems.length) return res.json([]);
  try {
    const states = await Promise.all(
      entityItems.map(async e => {
        const r = await fetch(`${cfg.haUrl}/api/states/${e.entity_id}`, {
          headers: { Authorization: `Bearer ${cfg.token}` },
        });
        const s = await r.json();
        return { ...e, state: s.state, attributes: s.attributes };
      })
    );
    res.json(states);
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

app.get("/api/health", (_, res) => res.json({ ok: true }));

// ── Static ────────────────────────────────────────────────────────────────────
app.get("/favicon.ico", (req, res) => {
  const cfg = loadConfig();
  res.redirect(302, resolveFavicon(cfg?.layout));
});

app.use("/admin", express.static("/app/admin"));

app.get("/", (req, res) => {
  const cfg             = loadConfig();
  const analyticsCode   = cfg?.layout?.analyticsCode || "";
  const resolvedFavicon = resolveFavicon(cfg?.layout);
  const favMime         = faviconMimeForPath(resolvedFavicon);
  const favTypeAttr     = favMime ? ` type="${favMime}"` : "";
  const faviconTag      = `<link id="site-favicon" rel="icon"${favTypeAttr} href="${escapeHtmlAttr(resolvedFavicon)}">`;
  let html = fs.readFileSync("/app/frontend/index.html", "utf8");
  html = html.replace("<!-- FAVICON_PLACEHOLDER -->", faviconTag);
  html = html.replace("<!-- ANALYTICS_PLACEHOLDER -->", analyticsCode);
  res.setHeader("Content-Type", "text/html");
  res.send(html);
});

app.use("/", express.static("/app/frontend"));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () =>
  console.log(`Dashiboddi on :${PORT} | admin token: ${ADMIN_TOKEN ? "set" : "none"} | cron: ${loadConfig()?.backupCron || "off"}`)
);
