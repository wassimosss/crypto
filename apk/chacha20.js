/**
 * ╔══════════════════════════════════════════════════════════════╗
 * ║         ChaCha20 — Implémentation Pure JavaScript           ║
 * ║         Basée sur RFC 7539 (IETF ChaCha20)                  ║
 * ╚══════════════════════════════════════════════════════════════╝
 *
 * ChaCha20 est un chiffrement de flux (stream cipher) conçu par
 * Daniel J. Bernstein. Il opère sur un état de 512 bits (16 mots
 * de 32 bits) et génère un keystream via 20 rounds de quarter-rounds.
 *
 * Structure de l'état initial (16 mots × 32 bits = 512 bits) :
 *   [0]  "expa"   [1]  "nd 3"   [2]  "2-by"   [3]  "te k"   ← constante "expand 32-byte k"
 *   [4]  key[0]   [5]  key[1]   [6]  key[2]   [7]  key[3]
 *   [8]  key[4]   [9]  key[5]   [10] key[6]   [11] key[7]
 *   [12] counter  [13] nonce[0] [14] nonce[1]  [15] nonce[2]
 */

'use strict';

// ─── Rotation gauche de 32 bits ───────────────────────────────────────────
function rotl32(v, n) {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

// ─── Quarter Round : cœur de ChaCha20 ────────────────────────────────────
// Mélange 4 mots de 32 bits via add-xor-rotate (ARX)
function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a],  8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c],  7);
}

// ─── Génération d'un bloc ChaCha20 (64 octets = 512 bits) ────────────────
function chachaBlock(key32, counter, nonce32) {
  // Constante ASCII "expand 32-byte k"
  const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

  // État initial
  const s = new Uint32Array([
    SIGMA[0],  SIGMA[1],  SIGMA[2],  SIGMA[3],
    key32[0],  key32[1],  key32[2],  key32[3],
    key32[4],  key32[5],  key32[6],  key32[7],
    counter >>> 0, nonce32[0], nonce32[1], nonce32[2],
  ]);

  // Copie pour le mélange
  const working = new Uint32Array(s);

  // 20 rounds = 10 double-rounds (colonne + diagonale)
  for (let i = 0; i < 10; i++) {
    // Colonne rounds
    quarterRound(working, 0, 4,  8, 12);
    quarterRound(working, 1, 5,  9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    // Diagonale rounds
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7,  8, 13);
    quarterRound(working, 3, 4,  9, 14);
  }

  // Addition finale : working + état initial (mod 2^32)
  const output = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const word = (working[i] + s[i]) >>> 0;
    output[i * 4 + 0] = (word >>>  0) & 0xff;
    output[i * 4 + 1] = (word >>>  8) & 0xff;
    output[i * 4 + 2] = (word >>> 16) & 0xff;
    output[i * 4 + 3] = (word >>> 24) & 0xff;
  }
  return output;
}

/**
 * Génère le keystream complet pour un message de `length` octets.
 * @param {Buffer} key   - 32 octets (256 bits)
 * @param {Buffer} nonce - 12 octets (96 bits, RFC 7539)
 * @param {number} length - longueur du keystream en octets
 * @param {number} initialCounter - compteur initial (défaut 1, RFC 7539)
 * @returns {Buffer} keystream
 */
function generateKeystream(key, nonce, length, initialCounter = 1) {
  if (key.length !== 32) throw new Error('ChaCha20 : clé doit être 32 octets (256 bits)');
  if (nonce.length !== 12) throw new Error('ChaCha20 : nonce doit être 12 octets (96 bits)');

  // Convertir clé et nonce en Uint32Array (little-endian)
  const key32   = new Uint32Array(key.buffer, key.byteOffset, 8);
  const nonce32 = new Uint32Array(nonce.buffer, nonce.byteOffset, 3);

  const keystream = Buffer.allocUnsafe(length);
  let offset = 0;
  let counter = initialCounter;

  while (offset < length) {
    const block = chachaBlock(key32, counter, nonce32);
    const toCopy = Math.min(64, length - offset);
    block.copy
      ? Buffer.from(block).copy(keystream, offset, 0, toCopy)
      : keystream.set(block.subarray(0, toCopy), offset);
    offset += toCopy;
    counter++;
  }

  return keystream;
}

/**
 * Chiffre un Buffer avec ChaCha20.
 * ChaCha20 est un chiffrement symétrique : encrypt = decrypt (XOR keystream)
 * @param {Buffer} plaintext
 * @param {Buffer} key   - 32 octets
 * @param {Buffer} nonce - 12 octets
 * @returns {Buffer} ciphertext
 */
function encrypt(plaintext, key, nonce) {
  const ks = generateKeystream(key, nonce, plaintext.length);
  const out = Buffer.allocUnsafe(plaintext.length);
  for (let i = 0; i < plaintext.length; i++) {
    out[i] = plaintext[i] ^ ks[i];
  }
  return out;
}

/**
 * Déchiffre un Buffer avec ChaCha20 (identique à encrypt).
 */
function decrypt(ciphertext, key, nonce) {
  return encrypt(ciphertext, key, nonce); // XOR est involutif
}

/**
 * Génère une clé aléatoire sécurisée de 32 octets.
 */
function generateKey() {
  return require('crypto').randomBytes(32);
}

/**
 * Génère un nonce aléatoire sécurisé de 12 octets.
 */
function generateNonce() {
  return require('crypto').randomBytes(12);
}

module.exports = { generateKeystream, encrypt, decrypt, generateKey, generateNonce, chachaBlock };
