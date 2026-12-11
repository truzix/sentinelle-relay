const http = require('http');
const WebSocket = require('ws');
const url = require('url');

const PORT = process.env.PORT || 8080;
const ADMIN_KEY = process.env.ADMIN_KEY || 'SentinelleAdmin2026';

const devices = new Map();
const pending = new Map();
const phoneClients = new Map();
const rateLimit = new Map();
const securityEvents = [];

function recordEvent(type, ip, deviceId, detail) {
  securityEvents.unshift({
    time: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
    type,
    ip,
    deviceId: deviceId || '-',
    detail
  });
  if (securityEvents.length > 100) securityEvents.pop();
}

function isRateLimited(ip) {
  const now = Date.now();
  const entry = rateLimit.get(ip) || { count: 0, start: now, blockedUntil: 0 };
  if (entry.blockedUntil > now) return true;
  if (now - entry.start > 1000) {
    entry.count = 1;
    entry.start = now;
  } else {
    entry.count++;
    if (entry.count > 25) {
      entry.blockedUntil = now + 60000;
      rateLimit.set(ip, entry);
      recordEvent('ATTAQUE_BLOQUEE', ip, '-', 'Spam / Flood (>25 req/s) - IP bannie 60s');
      return true;
    }
  }
  rateLimit.set(ip, entry);
  return false;
}

const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const parsed = url.parse(req.url, true);
  const parts = parsed.pathname.split('/').filter(Boolean);

  if (isRateLimited(ip)) {
    res.writeHead(429, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'Too many requests' }));
  }

  if (parts[0] === 'health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, connectedCameras: devices.size }));
  }

  if (parts[0] === 'dashboard') {
    if (parsed.query.key !== ADMIN_KEY) {
      recordEvent('INTRUSION_DASHBOARD', ip, '-', 'Tentative acces tableau de bord sans cle valide');
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Acces refuse : cle administrateur invalide.');
    }
    const camList = Array.from(devices.keys()).map(id => `<li>🟢 <strong>${id}</strong> — Tunnel WebSocket actif</li>`).join('') || '<li>Aucune camera connectee</li>';
    const rows = securityEvents.map(e => {
      const color = e.type.includes('ATTAQUE') || e.type.includes('INTRUSION') || e.type.includes('REJET') ? '#ef4444' : '#22c55e';
      return `<tr><td>${e.time}</td><td style="color:${color};font-weight:bold">${e.type}</td><td>${e.ip}</td><td>${e.deviceId}</td><td>${e.detail}</td></tr>`;
    }).join('');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(`<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>Sentinelle SOC</title>
    <style>body{background:#080a0f;color:#e2e8f0;font-family:system-ui;padding:24px}h1{color:#3b82f6}.box{background:#131722;padding:16px;border-radius:10px;margin-bottom:20px;border:1px solid #1e293b}table{width:100%;border-collapse:collapse}th,td{padding:10px;border-bottom:1px solid #1e293b;text-align:left;font-size:14px}</style>
    </head><body><h1>🛡️ Sentinelle — Centre de Supervision & Sécurité</h1>
    <div class="box"><h3>Caméras en ligne (${devices.size})</h3><ul>${camList}</ul></div>
    <div class="box"><h3>Journal temps réel des connexions et attaques bloquées (actualisation 5s)</h3>
    <table><tr><th>Heure</th><th>Événement</th><th>Adresse IP</th><th>Caméra</th><th>Détail</th></tr>${rows}</table></div></body></html>`);
  }

  if (parts[0] !== 'cam' || parts.length < 3) {
    recordEvent('SCAN_SUSPECT', ip, '-', `Route inconnue sondée : ${parsed.pathname}`);
    res.writeHead(404);
    return res.end('Not found');
  }

  const deviceId = parts[1];
  const sig = parsed.query.sig || '';
  const ts = parsed.query.ts || '';

  if (sig.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(sig) || !ts) {
    recordEvent('REJET_HMAC', ip, deviceId, `Requete non signee bloquee avant la camera (${parts[2]})`);
    res.writeHead(403, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'Invalid or missing HMAC signature' }));
  }

  const endpoint = '/' + parts.slice(2).join('/');
  const camWs = devices.get(deviceId);

  if (!camWs || camWs.readyState !== WebSocket.OPEN) {
    res.writeHead(502, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'Camera offline' }));
  }

  if (endpoint !== '/capture') {
    recordEvent('COMMANDE_API', ip, deviceId, `Requete signee transmise : ${req.method} ${endpoint}`);
  }

  let body = '';
  req.on('data', chunk => { body += chunk; });
  req.on('end', () => {
    const reqId = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
    const timer = setTimeout(() => {
      pending.delete(reqId);
      if (!res.headersSent) { res.writeHead(504); res.end('Gateway Timeout'); }
    }, 8000);

    pending.set(reqId, { res, timer, ip, deviceId });
    camWs.send(JSON.stringify({
      type: 'http_req',
      reqId,
      method: req.method,
      path: endpoint,
      query: parsed.query,
      body
    }));
  });
});

const wss = new WebSocket.Server({ server });

wss.on('connection', (ws, req) => {
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const parsed = url.parse(req.url, true);
  const role = parsed.query.role;
  const deviceId = parsed.query.deviceId;

  if (!deviceId || !/^[A-Z0-9_-]{4,32}$/i.test(deviceId)) {
    recordEvent('WS_REJETE', ip, deviceId, 'Connexion WebSocket sans deviceId valide');
    return ws.close();
  }

  if (role === 'cam') {
    devices.set(deviceId, ws);
    recordEvent('CAM_CONNECTEE', ip, deviceId, 'Tunnel camera ouvert');

    ws.on('message', (data, isBinary) => {
      if (isBinary) return;
      try {
        const msg = JSON.parse(data.toString());
        if (msg.type === 'http_res' && pending.has(msg.reqId)) {
          const { res, timer, ip: clientIp, deviceId: devId } = pending.get(msg.reqId);
          clearTimeout(timer);
          pending.delete(msg.reqId);
          if (msg.status === 403) {
            recordEvent('ATTAQUE_HMAC_INVALIDE', clientIp, devId, 'Signature HMAC rejetee par la camera (403)');
          }
          res.writeHead(msg.status || 200, { 'Content-Type': msg.contentType || 'application/json' });
          if (msg.isBase64) res.end(Buffer.from(msg.body, 'base64'));
          else res.end(msg.body || '');
        } else if (msg.event === 'motion') {
          if (msg.jamming) recordEvent('ALERTE_BROUILLAGE', ip, deviceId, 'Brouillage Wi-Fi signale par la camera');
          const phones = phoneClients.get(deviceId) || new Set();
          phones.forEach(p => { if (p.readyState === WebSocket.OPEN) p.send(JSON.stringify(msg)); });
        }
      } catch {}
    });

    ws.on('close', () => {
      if (devices.get(deviceId) === ws) devices.delete(deviceId);
      recordEvent('CAM_DECONNECTEE', ip, deviceId, 'Tunnel camera ferme');
    });
  } else {
    if (!phoneClients.has(deviceId)) phoneClients.set(deviceId, new Set());
    phoneClients.get(deviceId).add(ws);
    recordEvent('MOBILE_CONNECTE', ip, deviceId, 'Application iPhone connectee aux alertes');
    ws.on('close', () => phoneClients.get(deviceId)?.delete(ws));
  }
});

server.listen(PORT, () => console.log(`Relais Sentinelle securise actif sur le port ${PORT}`));
