'use strict';
const https   = require('https');
const http    = require('http');
const fs      = require('fs');
const path    = require('path');
const crypto  = require('crypto');
const chacha  = require('./chacha20');

// ─── Configuration ─────────────────────────────────────────────────────────
const HOST       = '0.0.0.0';
//const LAN_IP     = '192.168.11.107';
const LAN_IP     = '192.168.21.117';
const HTTP_PORT  = 8080;
const HTTPS_PORT = 8443;

const UPLOAD_DIR    = path.join(__dirname, 'uploads');
const ENCRYPTED_DIR = path.join(__dirname, 'encrypted');
const KEYSTORE_DIR  = path.join(__dirname, 'keystore');
[UPLOAD_DIR, ENCRYPTED_DIR, KEYSTORE_DIR].forEach(d => fs.mkdirSync(d, { recursive: true }));

// ─── Certificat RSA ────────────────────────────────────────────────────────
const sslOptions = {
  key:  fs.readFileSync(path.join(__dirname, 'certs', 'private.key')),
  cert: fs.readFileSync(path.join(__dirname, 'certs', 'certificate.crt')),
};

// ─── Types MIME ────────────────────────────────────────────────────────────
const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.css' : 'text/css',
  '.js'  : 'application/javascript',
  '.png' : 'image/png',
  '.jpg' : 'image/jpeg',
  '.svg' : 'image/svg+xml',
  '.ico' : 'image/x-icon',
  '.json': 'application/json',
};

// ─── Helpers ───────────────────────────────────────────────────────────────
function jsonRes(res, status, obj) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
  });
  res.end(JSON.stringify(obj));
}

function collectBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end',  () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

// Parse multipart/form-data (simple, single-file)
function parseMultipart(buf, boundary) {
  const bnd   = Buffer.from('--' + boundary);
  const parts = [];
  let start = 0;

  while (start < buf.length) {
    const bndIdx = buf.indexOf(bnd, start);
    if (bndIdx === -1) break;
    const afterBnd = bndIdx + bnd.length;
    if (buf[afterBnd] === 0x2d && buf[afterBnd + 1] === 0x2d) break; // --boundary--

    // Headers section ends at \r\n\r\n
    const headerEnd = buf.indexOf(Buffer.from('\r\n\r\n'), afterBnd);
    if (headerEnd === -1) { start = afterBnd; continue; }

    const headerStr = buf.slice(afterBnd + 2, headerEnd).toString();
    const nameMatch = headerStr.match(/name="([^"]+)"/);
    const fileMatch = headerStr.match(/filename="([^"]+)"/);
    const name      = nameMatch ? nameMatch[1] : '';
    const filename  = fileMatch ? fileMatch[1] : null;

    // Body ends at next boundary
    const bodyStart = headerEnd + 4;
    const nextBnd   = buf.indexOf(bnd, bodyStart);
    const bodyEnd   = nextBnd === -1 ? buf.length : nextBnd - 2; // -2 for \r\n
    const body      = buf.slice(bodyStart, bodyEnd);

    parts.push({ name, filename, body });
    start = nextBnd === -1 ? buf.length : nextBnd;
  }
  return parts;
}

// ─── API Routes ────────────────────────────────────────────────────────────

// POST /api/encrypt  — upload + chiffrement ChaCha20
async function handleEncrypt(req, res) {
  const ct       = req.headers['content-type'] || '';
  const bndMatch = ct.match(/boundary=([^\s;]+)/);
  if (!bndMatch) return jsonRes(res, 400, { error: 'Boundary manquant' });

  const body  = await collectBody(req);
  const parts = parseMultipart(body, bndMatch[1]);
  const filePart = parts.find(p => p.filename);
  if (!filePart) return jsonRes(res, 400, { error: 'Aucun fichier trouvé' });

  // Générer clé (256 bits) et nonce (96 bits)
  const key   = chacha.generateKey();   // 32 octets
  const nonce = chacha.generateNonce(); // 12 octets

  // Générer le keystream et le stocker
  const keystream = chacha.generateKeystream(key, nonce, filePart.body.length);

  // Chiffrer le fichier
  const ciphertext = chacha.encrypt(filePart.body, key, nonce);

  // IDs uniques
  const fileId    = crypto.randomUUID();
  const safeOrig  = path.basename(filePart.filename).replace(/[^a-zA-Z0-9._-]/g, '_');
  const encName   = `${fileId}.chacha20`;
  const ksName    = `${fileId}.keystream`;
  const metaName  = `${fileId}.meta.json`;

  // Sauvegarder les fichiers
  fs.writeFileSync(path.join(ENCRYPTED_DIR, encName), ciphertext);
  fs.writeFileSync(path.join(KEYSTORE_DIR,  ksName),  keystream);

  const meta = {
    fileId,
    originalName  : safeOrig,
    originalSize  : filePart.body.length,
    encryptedName : encName,
    keystreamName : ksName,
    key           : key.toString('hex'),
    nonce         : nonce.toString('hex'),
    algorithm     : 'ChaCha20-RFC7539',
    rounds        : 20,
    keyBits       : 256,
    nonceBits     : 96,
    createdAt     : new Date().toISOString(),
  };
  fs.writeFileSync(path.join(KEYSTORE_DIR, metaName), JSON.stringify(meta, null, 2));

  console.log(`[ENC] ${safeOrig} → ${encName}  (${filePart.body.length} octets)`);

  jsonRes(res, 200, {
    success       : true,
    fileId,
    originalName  : safeOrig,
    originalSize  : filePart.body.length,
    encryptedSize : ciphertext.length,
    keystreamSize : keystream.length,
    key           : key.toString('hex'),
    nonce         : nonce.toString('hex'),
    keystreamPreview: keystream.slice(0, 32).toString('hex'),
    encryptedName : encName,
    keystreamName : ksName,
    algorithm     : 'ChaCha20-RFC7539 (20 rounds, 256-bit key, 96-bit nonce)',
  });
}

// POST /api/decrypt  — déchiffrement avec fileId + clé + nonce
async function handleDecrypt(req, res) {
  const body = await collectBody(req);
  let params;
  try { params = JSON.parse(body.toString()); }
  catch { return jsonRes(res, 400, { error: 'JSON invalide' }); }

  const { fileId, key: keyHex, nonce: nonceHex } = params;
  if (!fileId || !keyHex || !nonceHex)
    return jsonRes(res, 400, { error: 'fileId, key et nonce requis' });

  const encPath = path.join(ENCRYPTED_DIR, `${fileId}.chacha20`);
  const metaPath= path.join(KEYSTORE_DIR,  `${fileId}.meta.json`);

  if (!fs.existsSync(encPath)) return jsonRes(res, 404, { error: 'Fichier chiffré introuvable' });

  let key, nonce;
  try {
    key   = Buffer.from(keyHex,   'hex');
    nonce = Buffer.from(nonceHex, 'hex');
  } catch { return jsonRes(res, 400, { error: 'Clé ou nonce invalide (format hex)' }); }

  if (key.length !== 32)  return jsonRes(res, 400, { error: 'Clé doit être 32 octets (64 hex)' });
  if (nonce.length !== 12) return jsonRes(res, 400, { error: 'Nonce doit être 12 octets (24 hex)' });

  const ciphertext = fs.readFileSync(encPath);
  const plaintext  = chacha.decrypt(ciphertext, key, nonce);

  // Lire meta pour le nom original
  let originalName = 'decrypted_file';
  if (fs.existsSync(metaPath)) {
    try { originalName = JSON.parse(fs.readFileSync(metaPath)).originalName; } catch {}
  }

  console.log(`[DEC] ${fileId} → ${originalName}  (${plaintext.length} octets)`);

  res.writeHead(200, {
    'Content-Type'       : 'application/octet-stream',
    'Content-Disposition': `attachment; filename="${originalName}"`,
    'Content-Length'     : plaintext.length,
    'Access-Control-Allow-Origin': '*',
  });
  res.end(plaintext);
}

// GET /api/download-encrypted/:fileId  — renvoie le fichier .chacha20 brut (binaire chiffré)
function handleDownloadEncrypted(req, res, fileId) {
  if (!fileId) return jsonRes(res, 400, { error: 'fileId manquant' });

  const encPath  = path.join(ENCRYPTED_DIR, `${fileId}.chacha20`);
  const metaPath = path.join(KEYSTORE_DIR,  `${fileId}.meta.json`);

  if (!fs.existsSync(encPath)) return jsonRes(res, 404, { error: 'Fichier chiffré introuvable' });

  // Lire le nom original depuis les métadonnées
  let downloadName = `${fileId}.chacha20`;
  if (fs.existsSync(metaPath)) {
    try {
      const meta = JSON.parse(fs.readFileSync(metaPath));
      downloadName = `${meta.originalName}.chacha20`;
    } catch {}
  }

  const cipherBuf = fs.readFileSync(encPath);

  console.log(`[DL-ENC] ${fileId} → ${downloadName} (${cipherBuf.length} octets chiffrés)`);

  res.writeHead(200, {
    'Content-Type'        : 'application/octet-stream',
    'Content-Disposition' : `attachment; filename="${downloadName}"`,
    'Content-Length'      : cipherBuf.length,
    'Access-Control-Allow-Origin': '*',
  });
  res.end(cipherBuf);
}

// GET /api/files  — liste des fichiers chiffrés
function handleListFiles(req, res) {
  const files = [];
  const ksDir = KEYSTORE_DIR;
  fs.readdirSync(ksDir).filter(f => f.endsWith('.meta.json')).forEach(f => {
    try {
      const m = JSON.parse(fs.readFileSync(path.join(ksDir, f)));
      files.push({
        fileId      : m.fileId,
        originalName: m.originalName,
        originalSize: m.originalSize,
        algorithm   : m.algorithm,
        createdAt   : m.createdAt,
      });
    } catch {}
  });
  jsonRes(res, 200, { files });
}

// ─── Routeur principal ─────────────────────────────────────────────────────
function requestHandler(req, res) {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  const clientIP = req.socket.remoteAddress;
  console.log(`[${new Date().toLocaleTimeString()}] ${req.method} ${req.url}  ← ${clientIP}`);

  // API routes
  if (req.url === '/api/encrypt' && req.method === 'POST') return handleEncrypt(req, res).catch(e => jsonRes(res, 500, { error: e.message }));
  if (req.url === '/api/decrypt' && req.method === 'POST') return handleDecrypt(req, res).catch(e => jsonRes(res, 500, { error: e.message }));
  if (req.url === '/api/files'   && req.method === 'GET')  return handleListFiles(req, res);

  // GET /api/download-encrypted/:fileId
  const dlMatch = req.url.match(/^\/api\/download-encrypted\/([a-f0-9-]{36})$/i);
  if (dlMatch && req.method === 'GET') return handleDownloadEncrypted(req, res, dlMatch[1]);

  // Fichiers statiques
  let filePath = req.url === '/' ? '/index.html' : req.url;
  filePath = path.join(__dirname, 'public', filePath);
  const ext = path.extname(filePath);
  const ct  = mimeTypes[ext] || 'application/octet-stream';

  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404); res.end('404'); return; }
    res.writeHead(200, { 'Content-Type': ct });
    res.end(data);
  });
}

// ─── Serveurs ──────────────────────────────────────────────────────────────
http.createServer((req, res) => {
  res.writeHead(301, { Location: `https://${LAN_IP}:${HTTPS_PORT}${req.url}` });
  res.end();
}).listen(HTTP_PORT, HOST, () => console.log(`🔀 HTTP → https://${LAN_IP}:${HTTPS_PORT}`));

https.createServer(sslOptions, requestHandler).listen(HTTPS_PORT, HOST, () => {
  console.log('\n╔══════════════════════════════════════════════════════════╗');
  console.log('║     🔒  SERVEUR HTTPS + ChaCha20 DÉMARRÉ — LAN         ║');
  console.log('╠══════════════════════════════════════════════════════════╣');
  console.log(`║  URL  :  https://${LAN_IP}:${HTTPS_PORT}           ║`);
  console.log('║  TLS  :  RSA 2048 bits (certificat auto-signé)          ║');
  console.log('║  Chif.:  ChaCha20-RFC7539 (256-bit key, 96-bit nonce)   ║');
  console.log('╚══════════════════════════════════════════════════════════╝\n');
  console.log('📡 En attente de connexions...\n');
});
