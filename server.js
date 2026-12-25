const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "";
const AUTH_SECRET = process.env.AUTH_SECRET || "Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E";
const DATA_FILE = path.join(process.env.DATA_DIR || __dirname, "keys.json");

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// السماح لصفحة الإدارة HTML بالاتصال من المتصفح
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, x-admin-token");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

function loadKeys() {
  try {
    if (!fs.existsSync(DATA_FILE)) return {};
    return JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
  } catch {
    return {};
  }
}

function saveKeys(data) {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

function md5(str) {
  return crypto.createHash("md5").update(str).digest("hex");
}

// 1) تحقق الدخول المتوافق مع RFID_NAS.cpp
app.post("/connect", (req, res) => {
  const game = String(req.body.game || "PUBG").trim();
  const userKey = String(req.body.user_key || "").trim();
  const serial = String(req.body.serial || "").trim();

  if (!userKey) {
    return res.status(400).json({ status: false, reason: "missing_key" });
  }

  const keys = loadKeys();
  const rec = keys[userKey];
  if (!rec) {
    return res.status(404).json({ status: false, reason: "invalid_key" });
  }
  if (rec.disabled) {
    return res.status(403).json({ status: false, reason: "key_disabled" });
  }
  if (rec.expires_at && Date.now() > rec.expires_at) {
    return res.status(403).json({ status: false, reason: "key_expired" });
  }
  if (rec.serial && serial && rec.serial !== serial) {
    return res.status(403).json({ status: false, reason: "device_mismatch" });
  }
  if (!rec.serial && serial) {
    rec.serial = serial;
    saveKeys(keys);
  }

  const rng = Math.floor(Date.now() / 1000);
  const token = md5(`${game}-${userKey}-${serial}-${AUTH_SECRET}`);

  return res.json({ status: true, data: { token, rng } });
});

// حماية مسارات الإدارة
app.use("/admin", (req, res, next) => {
  const token = req.headers["x-admin-token"] || "";
  if (!ADMIN_TOKEN || token !== ADMIN_TOKEN) {
    return res.status(401).json({ ok: false, reason: "unauthorized" });
  }
  next();
});

// 2) إنشاء مفتاح
app.post("/admin/create", (req, res) => {
  const key =
    String(req.body.key || "").trim() ||
    crypto.randomUUID().slice(0, 12).toUpperCase();
  const days = Number(req.body.days || 0);

  const keys = loadKeys();
  keys[key] = {
    disabled: false,
    serial: null,
    expires_at: days > 0 ? Date.now() + days * 86400000 : null,
  };
  saveKeys(keys);

  return res.json({ ok: true, key, ...keys[key] });
});

// 3) إيقاف أو تفعيل مفتاح
app.post("/admin/toggle", (req, res) => {
  const key = String(req.body.key || "").trim();
  const keys = loadKeys();
  if (!keys[key]) {
    return res.status(404).json({ ok: false, reason: "not_found" });
  }
  keys[key].disabled = Boolean(req.body.disabled);
  saveKeys(keys);

  return res.json({ ok: true, key, disabled: keys[key].disabled });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
