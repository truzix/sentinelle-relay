const http = require('http');
const WebSocket = require('ws');
const crypto = require('crypto');
const url = require('url');

const PORT = process.env.PORT || 8080;
const DEVICE_SECRET = process.env.DEVICE_SECRET || 'REMPLACE_PAR_TON_SECRET_ACTUEL';
const ADMIN_KEY = process.env.ADMIN_KEY || 'SentinelleAdmin2026';

// Stockage en mémoire des caméras connectées et requêtes en attente
const cameras = new Map();
const pendingRequests = new Map();
const rateLimitMap = new Map();

// Nettoyage régulier du Rate Limiter (toutes les 60 secondes)
setInterval(() => rateLimitMap.clear(), 60000);

// Vérification anti-DDoS (max 60 req/min par IP)
function checkRateLimit(ip) {
  const count = (rateLimitMap.get(ip) || 0) + 1;
  rateLimitMap.set(ip, count);
  return count <= 60;
}

// Comparaison cryptographique en temps constant
function safeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// Vérification de la signature HMAC-SHA256 (fenêtre 30s)
function verifyHmac(deviceId, action, tsHeader, sigHeader) {
  if (!deviceId || !tsHeader || !sigHeader) return false;
  const nowWindow = Math.floor(Date.now() / 30000);
  const reqWindow = parseInt(tsHeader, 10);

  // Tolérance +/- 1 fenêtre (30s) pour le décalage d'horloge
  if (isNaN(reqWindow) || Math.abs(nowWindow - reqWindow) > 1) return false;

  const payload = `${deviceId}:${action}:${reqWindow}`;
  const expectedSig = crypto
    .createHmac('sha256', DEVICE_SECRET)
    .update(payload)
    .digest('hex');

  return safeCompare(expectedSig, sigHeader);
}

// Blocage strict du Path Traversal
function isPathSafe(str) {
  if (!str) return true;
  return !str.includes('..') && !str.includes('//') && /^[a-zA-Z0-9_\-\.\/]+$/.test(str);
}

const server = http.createServer((req, res) => {
  const clientIp = req.headers['x-forwarded-for']?.split(',')[0] || req.socket.remoteAddress;

  // En-têtes de sécurité HTTP
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cache-Control', 'no-store');

  if (!checkRateLimit(clientIp)) {
    res.writeHead(429, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'Too Many Requests' }));
  }

  const parsedUrl = url.parse(req.url, true);
  const pathname = parsedUrl.pathname;

  if (!isPathSafe(pathname)) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'Invalid path' }));
  }

  // Healthcheck Railway
  if (pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ok', cameras: cameras.size }));
  }

  // Dashboard d'administration (clé via Header X-Admin-Key ou fallback temporaire)
  if (pathname === '/dashboard') {
    const providedKey = req.headers['x-admin-key'] || parsedUrl.query.key || '';
    if (!safeCompare(providedKey, ADMIN_KEY)) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      return res.end('Acces refuse');
    }
    const list = Array.from(cameras.keys()).map(id => `<li><b>${id}</b> : EN LIGNE</li>`).join('');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(`<h2>Relais Sentinelle Securise</h2><ul>${list || '<li>Aucune camera connectee</li>'}</ul>`);
  }

  // Routes API vers la caméra : /cam/:deviceId/:action
  const match = pathname.match(/^\/cam\/([a-zA-Z0-9_\-]+)\/(.+)$/);
  if (match) {
    const deviceId = match[1];
    const action = match[2];

    if (!isPathSafe(action) || !isPathSafe(JSON.stringify(parsedUrl.query))) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Unsafe parameters' }));
    }

    // Lecture des signatures dans les en-têtes HTTP (avec repli temporaire sur query pour transition)
    const sig = req.headers['x-sentinelle-sig'] || parsedUrl.query.sig;
    const ts = req.headers['x-sentinelle-ts'] || parsedUrl.query.ts;

    if (!verifyHmac(deviceId, action, ts, sig)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Signature HMAC invalide ou expiree' }));
    }

    const camWs = cameras.get(deviceId);
    if (!camWs || camWs.readyState !== WebSocket.OPEN) {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Camera hors ligne' }));
    }

    const reqId = crypto.randomBytes(8).toString('hex');
    const timeout = setTimeout(() => {
      if (pendingRequests.has(reqId)) {
        pendingRequests.delete(reqId);
        res.writeHead(504, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Timeout camera' }));
      }
    }, 15000);

    pendingRequests.set(reqId, { res, timeout });

    camWs.send(JSON.stringify({
      reqId,
      action,
      query: parsedUrl.query,
      ts,
      sig
    }));
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not Found' }));
});

const wss = new WebSocket.Server({ server });

wss.on('connection', (ws, req) => {
  const parsedUrl = url.parse(req.url, true);
  const { role, deviceId, ts, sig } = parsedUrl.query;

  if (role !== 'cam' || !deviceId || !isPathSafe(deviceId)) {
    return ws.close(1008, 'Parametres invalides');
  }

  // Authentification obligatoire de la caméra à l'ouverture du tunnel
  if (!verifyHmac(deviceId, 'connect', ts, sig)) {
    return ws.close(1008, 'Authentification cam echouee');
  }

  cameras.set(deviceId, ws);
  console.log(`[+] Camera authentifiee : ${deviceId}`);

  ws.on('message', (data) => {
    try {
      const msg = JSON.parse(data);
      if (msg.reqId && pendingRequests.has(msg.reqId)) {
        const { res, timeout } = pendingRequests.get(msg.reqId);
        clearTimeout(timeout);
        pendingRequests.delete(msg.reqId);

        const contentType = msg.contentType || 'application/json';
        res.writeHead(msg.status || 200, { 'Content-Type': contentType });

        if (msg.isBase64) {
          res.end(Buffer.from(msg.body, 'base64'));
        } else {
          res.end(typeof msg.body === 'string' ? msg.body : JSON.stringify(msg.body));
        }
      }
    } catch (e) {
      console.error('Erreur parsing message cam:', e.message);
    }
  });

  ws.on('close', () => {
    if (cameras.get(deviceId) === ws) {
      cameras.delete(deviceId);
      console.log(`[-] Camera deconnectee : ${deviceId}`);
    }
  });
});

server.listen(PORT, () => {
  console.log(`Serveur Sentinelle blinde actif sur le port ${PORT}`);
});
