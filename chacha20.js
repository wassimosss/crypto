/**
 * ╔══════════════════════════════════════════════════════════════╗
 * ║         ChaCha20 — Implémentation Pure JavaScript           ║
 * ║         Conforme RFC 7539 (IETF ChaCha20)                   ║
 * ╚══════════════════════════════════════════════════════════════╝
 */
'use strict';

const crypto = require('crypto');

// ─── Rotation gauche 32 bits ───────────────────────────────────────────────
function rotl32(v, n) {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

// ─── Lecture little-endian d'un mot 32 bits depuis un Buffer ──────────────
function readLE32(buf, offset) {
  return (buf[offset] | (buf[offset+1] << 8) | (buf[offset+2] << 16) | (buf[offset+3] << 24)) >>> 0;
}

// ─── Quarter Round ARX ────────────────────────────────────────────────────
function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a],  8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c],  7);
}

// ─── Bloc ChaCha20 (64 octets) ────────────────────────────────────────────
function chachaBlock(key, counter, nonce) {
  // Constante "expand 32-byte k" en little-endian
  const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

  // Lire la clé (32 octets) et le nonce (12 octets) en LE depuis des Buffers
  const state = new Uint32Array([
    SIGMA[0], SIGMA[1], SIGMA[2], SIGMA[3],
    readLE32(key,  0), readLE32(key,  4), readLE32(key,  8), readLE32(key, 12),
    readLE32(key, 16), readLE32(key, 20), readLE32(key, 24), readLE32(key, 28),
    counter >>> 0,
    readLE32(nonce, 0), readLE32(nonce, 4), readLE32(nonce, 8),
  ]);

  const w = new Uint32Array(state); // copie de travail

  // 20 rounds = 10 double-rounds
  for (let i = 0; i < 10; i++) {
    quarterRound(w, 0, 4,  8, 12);
    quarterRound(w, 1, 5,  9, 13);
    quarterRound(w, 2, 6, 10, 14);
    quarterRound(w, 3, 7, 11, 15);
    quarterRound(w, 0, 5, 10, 15);
    quarterRound(w, 1, 6, 11, 12);
    quarterRound(w, 2, 7,  8, 13);
    quarterRound(w, 3, 4,  9, 14);
  }

  // Addition finale + sérialisation little-endian
  const out = Buffer.allocUnsafe(64);
  for (let i = 0; i < 16; i++) {
    const word = (w[i] + state[i]) >>> 0;
    out[i*4+0] = (word      ) & 0xff;
    out[i*4+1] = (word >>  8) & 0xff;
    out[i*4+2] = (word >> 16) & 0xff;
    out[i*4+3] = (word >> 24) & 0xff;
  }
  return out;
}

/**
 * Génère le keystream pour `length` octets.
 * @param {Buffer} key   32 octets
 * @param {Buffer} nonce 12 octets
 * @param {number} length
 * @param {number} initialCounter défaut 1 (RFC 7539)
 * @returns {Buffer}
 */
function generateKeystream(key, nonce, length, initialCounter = 1) {
  if (!Buffer.isBuffer(key)   || key.length   !== 32) throw new Error('Clé invalide : 32 octets requis');
  if (!Buffer.isBuffer(nonce) || nonce.length  !== 12) throw new Error('Nonce invalide : 12 octets requis');
  if (length <= 0) return Buffer.alloc(0);

  const keystream = Buffer.allocUnsafe(length);
  let offset = 0;
  let counter = initialCounter;

  while (offset < length) {
    const block  = chachaBlock(key, counter, nonce);
    const toCopy = Math.min(64, length - offset);
    block.copy(keystream, offset, 0, toCopy);
    offset += toCopy;
    counter++;
  }

  return keystream;
}

/**
 * Chiffre plaintext (Buffer) avec ChaCha20.
 */
function encrypt(plaintext, key, nonce) {
  if (!Buffer.isBuffer(plaintext)) plaintext = Buffer.from(plaintext);
  const ks  = generateKeystream(key, nonce, plaintext.length);
  const out = Buffer.allocUnsafe(plaintext.length);
  for (let i = 0; i < plaintext.length; i++) out[i] = plaintext[i] ^ ks[i];
  return out;
}

/**
 * Déchiffre ciphertext (identique à encrypt : XOR est involutif).
 */
function decrypt(ciphertext, key, nonce) {
  return encrypt(ciphertext, key, nonce);
}

/** Clé aléatoire 256 bits (32 octets). */
function generateKey() {
  return crypto.randomBytes(32);
}

/** Nonce aléatoire 96 bits (12 octets). */
function generateNonce() {
  return crypto.randomBytes(12);
}

module.exports = { generateKeystream, encrypt, decrypt, generateKey, generateNonce };
