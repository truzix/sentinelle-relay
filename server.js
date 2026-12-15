const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8080;
const REGISTRY_FILE = path.join(__dirname, 'devices.json');

// Chargement du registre multi-clients (deviceId -> { secret, active, plan })
function loadRegistry() {
  const map = new Map();
  if (process.env.DEVICES_REGISTRY) {
    try {
      const parsed = JSON.parse(process.env.DEVICES_REGISTRY);
      for (const [id, info] of Object.entries(parsed)) map.set(id, info);
    } catch (e) { console.error('[ERR] DEVICES_REGISTRY JSON invalide'); }
  }
  if (fs.existsSync(REGISTRY_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(REGISTRY_FILE, 'utf8'));
      for (const [id, info] of Object.entries(parsed)) map.set(id, info);
    } catch (e) { console.error('[ERR] devices.json invalide'); }
  }
  if (map.size === 0 && process.env.DEVICE_SECRET) {
    map.set('SENTINELLE_01', { secret: process.env.DEVICE_SECRET, active: true });
  }
  return map;
}

let deviceRegistry = loadRegistry();
if (fs.existsSync(REGISTRY_FILE)) {
  fs.watchFile(REGISTRY_FILE, () => { deviceRegistry = loadRegistry(); console.log('[SIEM] Registre clients recharge'); });
}

const bannedIps = new Map();
const strikeCounts = new Map();
const rateBuckets = new Map();
const usedNonces = new Map();
const securityEvents = [];
const camSockets = new Map();
const appSockets = new Map();
const pendingRequests = new Map();

const CANARY_PATHS = ['/.env', '/.git', '/admin', '/wp-admin', '/wp-login.php', '/phpmyadmin', '/config.json', '/shell'];

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  return xff ? String(xff).split(',')[0].trim() : (req.socket.remoteAddress || 'unknown');
}

function setSecurityHeaders(res) {
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.removeHeader('X-Powered-By');
}

const https = require("https");
const pushTokens = new Map();
const adminPushTokens = new Set();

function sendAdminSiEmPush(title, body) {
  if (!adminPushTokens.size) return;
  const messages = Array.from(adminPushTokens).map((to) => ({ to, sound: "default", title, body, priority: "high" }));
  const data = JSON.stringify(messages);
  const req = https.request("https://exp.host", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "application/json", "Content-Length": Buffer.byteLength(data) }
  });
  req.on("error", () => {});
  req.write(data);
  req.end();
}

function sendPushNotification(deviceId, title, body) {
  const tokens = deviceId && pushTokens.has(deviceId) ? Array.from(pushTokens.get(deviceId)) : [];
  if (!tokens.length) return;
  const messages = tokens.map((to) => ({ to, sound: "default", title, body, priority: "high" }));
  const data = JSON.stringify(messages);
  const req = https.request("https://exp.host", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "application/json", "Content-Length": Buffer.byteLength(data) }
  });
  req.on("error", () => {});
  req.write(data);
  req.end();
}

function broadcastSecurityAlert(deviceId, alertObj) {
  const event = { id: crypto.randomBytes(6).toString('hex'), event: 'security_alert', timestamp: Date.now(), ...alertObj };
  securityEvents.unshift(event);
  if (securityEvents.length > 200) securityEvents.pop();
  console.warn(`[IDS] ${event.severity} | ${event.attackType} | Dev=${deviceId || '*'} | IP=${event.ip}`);
  if (event.severity === "CRITICAL") sendAdminSiEmPush("🚨 SIEM Admin • Attaque Bloquée", `${event.attackType} | IP: ${event.ip} (${deviceId || "global"})`);
  if (deviceId && appSockets.has(deviceId)) {
    const payload = JSON.stringify(event);
    for (const ws of appSockets.get(deviceId)) if (ws.readyState === 1) ws.send(payload);
  }
}

function registerStrike(ip, deviceId, attackType, details, instantBan = false) {
  const now = Date.now();
  if (instantBan) {
    bannedIps.set(ip, now + 86400000);
    broadcastSecurityAlert(deviceId, { severity: 'CRITICAL', attackType, ip, details: `${details} (IP bannie 24h)` });
    return;
  }
  const entry = strikeCounts.get(ip) || { count: 0, resetAt: now + 900000 };
  if (now > entry.resetAt) { entry.count = 0; entry.resetAt = now + 900000; }
  entry.count += 1;
  strikeCounts.set(ip, entry);
  if (entry.count >= 5) {
    bannedIps.set(ip, now + 86400000);
    broadcastSecurityAlert(deviceId, { severity: 'CRITICAL', attackType: 'BRUTEFORCE_BLOCKED', ip, details: `5 echecs (${attackType}) -> IP bannie 24h` });
  } else if (entry.count === 1 || entry.count === 3) {
    broadcastSecurityAlert(deviceId, { severity: 'WARNING', attackType, ip, details: `${details} (essai ${entry.count}/5)` });
  }
}

function verifyHmacMultiTenant(deviceId, action, sig, ts, nonce = '') {
  const dev = deviceRegistry.get(deviceId);
  if (!dev || !dev.active || !dev.secret) return { ok: false, reason: 'DEVICE_INCONNU_OU_REVOQUE' };
  if (!sig || !ts || sig.length !== 64) return { ok: false, reason: 'FORMAT_INVALIDE' };
  const reqWin = parseInt(ts, 10);
  const nowWin = Math.floor(Date.now() / 30000);
  if (Number.isNaN(reqWin) || Math.abs(nowWin - reqWin) > 1) return { ok: false, reason: 'TEMPS_EXPIRE' };
  if (nonce) {
    const scopedNonce = `${deviceId}:${nonce}`;
    if (usedNonces.has(scopedNonce)) return { ok: false, reason: 'REPLAY_NONCE' };
    usedNonces.set(scopedNonce, Date.now() + 90000);
  }
  const expected = crypto.createHmac('sha256', dev.secret).update(`${deviceId}:${action}:${ts}`).digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sig.toLowerCase())) ? { ok: true } : { ok: false, reason: 'HMAC_FAUX' };
  } catch { return { ok: false, reason: 'CRYPTO_ERR' }; }
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, exp] of bannedIps) if (now > exp) bannedIps.delete(ip);
  for (const [n, exp] of usedNonces) if (now > exp) usedNonces.delete(n);
}, 30000);

const server = http.createServer((req, res) => {
  setSecurityHeaders(res);
  const ip = getClientIp(req);
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  if (bannedIps.has(ip) && Date.now() < bannedIps.get(ip)) { res.writeHead(403); return res.end('{"error":"Denied"}'); }
  const b = rateBuckets.get(ip) || { count: 0, resetAt: Date.now() + 60000 };
  if (Date.now() > b.resetAt) { b.count = 0; b.resetAt = Date.now() + 60000; }
  if (++b.count > 240) { registerStrike(ip, null, 'DDOS_FLOOD', `Rafale sur ${pathname}`, true); res.writeHead(429); return res.end(); }
  rateBuckets.set(ip, b);

  if (CANARY_PATHS.some((t) => pathname.toLowerCase().startsWith(t))) {
    registerStrike(ip, null, 'CANARY_TRAP', `Scan pirate sur ${pathname}`, true);
    res.writeHead(403); return res.end('{"error":"Forbidden"}');
  }
  if (pathname === "/admin/push/register") {
    const adminKey = process.env.ADMIN_SIEM_KEY || "";
    const provided = String(req.headers["x-admin-key"] || "");
    const token = String(urlObj.searchParams.get("token") || "");
    if (!adminKey || adminKey.length < 24 || provided !== adminKey) { res.writeHead(403); return res.end("Forbidden"); }
    if (!token.startsWith("ExponentPushToken[")) { res.writeHead(400); return res.end("Invalid token"); }
    adminPushTokens.add(token);
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end("{"ok":true}");
  }
  if (pathname === "/admin/siem") {
    const adminKey = process.env.ADMIN_SIEM_KEY || "";
    const provided = String(req.headers["x-admin-key"] || urlObj.searchParams.get("key") || "");
    if (!adminKey || adminKey.length < 24 || provided !== adminKey) { res.writeHead(403); return res.end("Forbidden"); }
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ totalBanned: bannedIps.size, recentAttacks: securityEvents }, null, 2));
  }
  if (pathname === "/admin/siem") {
    const adminKey = process.env.ADMIN_SIEM_KEY || "";
    const provided = String(req.headers["x-admin-key"] || urlObj.searchParams.get("key") || "");
    if (!adminKey || adminKey.length < 24 || provided !== adminKey) { res.writeHead(403); return res.end("Forbidden"); }
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ totalBanned: bannedIps.size, recentAttacks: securityEvents }, null, 2));
  }
  if (pathname === "/health") { res.writeHead(200); return res.end('{"status":"ok"}'); }

  const match = pathname.match(/^\/cam\/([A-Za-z0-9_-]{3,32})\/([a-z0-9/_-]+)$/);
  if (!match) { res.writeHead(404); return res.end('{"error":"Not Found"}'); }
  const [, deviceId, action] = match;

  const sig = String(req.headers['x-sentinelle-sig'] || urlObj.searchParams.get('sig') || '');
  const ts = String(req.headers['x-sentinelle-ts'] || urlObj.searchParams.get('ts') || '');
  const nonce = String(req.headers['x-sentinelle-nonce'] || urlObj.searchParams.get('nonce') || '');
  const auth = verifyHmacMultiTenant(deviceId, action, sig, ts, nonce);
  if (!auth.ok) { registerStrike(ip, deviceId, auth.reason, `Rejet sur /${action}`); res.writeHead(403); return res.end('{"error":"Forbidden"}'); }

  if (action === "push/register") {
    const token = String(urlObj.searchParams.get("token") || "");
    if (!token.startsWith("ExponentPushToken[")) { res.writeHead(400); return res.end("{"error":"Token invalide"}"); }
    if (!pushTokens.has(deviceId)) pushTokens.set(deviceId, new Set());
    pushTokens.get(deviceId).add(token);
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end("{"ok":true}");
  }

  const camWs = camSockets.get(deviceId);
  if (!camWs || camWs.readyState !== 1) { res.writeHead(503); return res.end('{"error":"Offline"}'); }

  const reqId = crypto.randomBytes(8).toString('hex');
  const query = {};
  for (const [k, v] of urlObj.searchParams.entries()) if (!['sig', 'ts', 'nonce'].includes(k)) query[k] = v;

  let chunks = [];
  req.on('data', (c) => { chunks.push(c); if (Buffer.concat(chunks).length > 32768) req.destroy(); });
  req.on('end', () => {
    const timer = setTimeout(() => { pendingRequests.delete(reqId); if (!res.headersSent) { res.writeHead(504); res.end(); } }, 10000);
    pendingRequests.set(reqId, { res, timer });
    camWs.send(JSON.stringify({ reqId, action, sig, ts, query, body: chunks.length ? Buffer.concat(chunks).toString('utf8') : undefined }));
  });
});

const wss = new WebSocketServer({ server, maxPayload: 1024 * 1024 });
wss.on('connection', (ws, req) => {
  const ip = getClientIp(req);
  if (bannedIps.has(ip) && Date.now() < bannedIps.get(ip)) return ws.close(1008, 'Banned');
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const role = urlObj.searchParams.get('role');
  const deviceId = urlObj.searchParams.get('deviceId') || '';
  const sig = String(req.headers['x-sentinelle-sig'] || urlObj.searchParams.get('sig') || '');
  const ts = String(req.headers['x-sentinelle-ts'] || urlObj.searchParams.get('ts') || '');

  const auth = verifyHmacMultiTenant(deviceId, role === 'cam' ? 'connect' : 'ws', sig, ts);
  if (!auth.ok) { registerStrike(ip, deviceId, `WS_${auth.reason}`, `WS rejete (${role})`); return ws.close(1008); }

  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });

  if (role === 'cam') {
    if (camSockets.has(deviceId)) camSockets.get(deviceId).terminate();
    camSockets.set(deviceId, ws);
    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString());
        if (msg.reqId && pendingRequests.has(msg.reqId)) {
          const { res, timer } = pendingRequests.get(msg.reqId);
          clearTimeout(timer); pendingRequests.delete(msg.reqId);
          if (!res.headersSent) {
            res.writeHead(msg.status || 200, { 'Content-Type': msg.contentType || 'application/json' });
            res.end(msg.isBase64 && msg.body ? Buffer.from(msg.body, 'base64') : (typeof msg.body === 'string' ? msg.body : JSON.stringify(msg.body || {})));
          }
          return;
        }
        if (msg.event === "motion") sendPushNotification(deviceId, msg.jamming ? "🚨 Alerte Brouillage Wi-Fi" : "🛡️ Mouvement détecté", `Caméra ${deviceId} • Ouvrez Sentinelle`);
        if (msg.event && appSockets.has(deviceId)) {
          const p = JSON.stringify(msg);
          for (const c of appSockets.get(deviceId)) if (c.readyState === 1) c.send(p);
        }
      } catch {}
    });
    ws.on('close', () => { if (camSockets.get(deviceId) === ws) camSockets.delete(deviceId); });
  } else {
    if (!appSockets.has(deviceId)) appSockets.set(deviceId, new Set());
    appSockets.get(deviceId).add(ws);
    ws.on('close', () => { const s = appSockets.get(deviceId); if (s) { s.delete(ws); if (!s.size) appSockets.delete(deviceId); } });
  }
});

setInterval(() => { wss.clients.forEach((ws) => { if (!ws.isAlive) return ws.terminate(); ws.isAlive = false; ws.ping(); }); }, 25000);
server.listen(PORT, () => console.log(`[SIEM MULTI-CLIENT] Actif (${deviceRegistry.size} cameras enregistrees) sur ${PORT}`));
