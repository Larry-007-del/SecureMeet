import crypto from 'node:crypto';

const DEV_ENCRYPTION_SECRET = 'securemeet-dev-only-encryption-key-not-for-prod';
const DEV_JWT_SECRET = 'securemeet-dev-only-jwt-signing-key-not-for-prod';
let warnedDevSecrets = false;

function isProduction() {
  return process.env.NODE_ENV === 'production';
}

function getSecrets() {
  const encSecret = process.env.SECUREMEET_ENCRYPTION_KEY;
  const jwtSecret = process.env.SECUREMEET_JWT_SECRET;

  if (isProduction()) {
    if (!encSecret || encSecret.length < 32) {
      throw new Error('SECUREMEET_ENCRYPTION_KEY must be set (>= 32 chars) in production.');
    }
    if (!jwtSecret || jwtSecret.length < 32) {
      throw new Error('SECUREMEET_JWT_SECRET must be set (>= 32 chars) in production.');
    }
    if (encSecret === jwtSecret) {
      throw new Error('SECUREMEET_ENCRYPTION_KEY and SECUREMEET_JWT_SECRET must be distinct.');
    }
    return { encSecret, jwtSecret, kid: process.env.SECUREMEET_KEY_ID || 'env-v1' };
  }

  if ((!encSecret || !jwtSecret) && !warnedDevSecrets) {
    warnedDevSecrets = true;
    console.warn(
      '[SecureMeet] Using dev-only fallback secrets. Set SECUREMEET_ENCRYPTION_KEY and SECUREMEET_JWT_SECRET for production.'
    );
  }
  return {
    encSecret: encSecret || DEV_ENCRYPTION_SECRET,
    jwtSecret: jwtSecret || DEV_JWT_SECRET,
    kid: process.env.SECUREMEET_KEY_ID || (encSecret ? 'env-v1' : 'dev-v1'),
  };
}

export function assertRuntimeSecrets() {
  getSecrets();
}

export function deriveKey(secret, info = 'aes-256-gcm-field-key') {
  const material = secret || getSecrets().encSecret;
  return Buffer.from(
    crypto.hkdfSync('sha256', material, 'securemeet-kdf-salt-v1', info, 32)
  );
}

/**
 * Deterministic keyed HMAC blind index for deduplication without storing plaintext.
 */
export function blindIndex(value, secret) {
  const key = deriveKey(secret, 'redaction-blind-index');
  return crypto.createHmac('sha256', key).update(String(value)).digest('hex');
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

/**
 * Encrypt sensitive text using AES-256-GCM.
 */
export function encryptText(plaintext, secret) {
  const { kid } = getSecrets();
  const key = deriveKey(secret, 'aes-256-gcm-field-key');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    v: 2,
    kid,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: encrypted.toString('base64'),
  });
}

/**
 * Decrypt AES-256-GCM payload created by encryptText.
 */
export function decryptText(payload, secret) {
  const key = deriveKey(secret, 'aes-256-gcm-field-key');
  const parsed = typeof payload === 'string' ? JSON.parse(payload) : payload;
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(parsed.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(parsed.tag, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(parsed.data, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password, storedHash) {
  const [salt, keyHex] = String(storedHash).split(':');
  if (!salt || !keyHex || !/^[0-9a-f]+$/i.test(keyHex) || keyHex.length % 2 !== 0) {
    return false;
  }
  const derived = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(keyHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function base64UrlEncode(input) {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input) {
  return Buffer.from(input, 'base64url').toString('utf8');
}

/**
 * Sign an HS256 JWT with unique jti for revocation support.
 */
export function signJwt(payload, expiresInSeconds = 60 * 60 * 12, secret) {
  const signingSecret = secret || getSecrets().jwtSecret;
  const header = { alg: 'HS256', typ: 'JWT' };
  const now = Math.floor(Date.now() / 1000);
  const body = { ...payload, jti: crypto.randomUUID(), iat: now, exp: now + expiresInSeconds };
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedBody = base64UrlEncode(JSON.stringify(body));
  const signature = crypto
    .createHmac('sha256', signingSecret)
    .update(`${encodedHeader}.${encodedBody}`)
    .digest('base64url');
  return `${encodedHeader}.${encodedBody}.${signature}`;
}

/**
 * Verify HS256 JWT header, signature, and expiration.
 */
export function verifyJwt(token, secret) {
  const signingSecret = secret || getSecrets().jwtSecret;
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [encodedHeader, encodedBody, signature] = parts;

  let header;
  try {
    header = JSON.parse(base64UrlDecode(encodedHeader));
  } catch {
    return null;
  }
  if (!header || header.alg !== 'HS256' || (header.typ && header.typ !== 'JWT')) {
    return null;
  }

  const expectedSig = crypto
    .createHmac('sha256', signingSecret)
    .update(`${encodedHeader}.${encodedBody}`)
    .digest('base64url');
  const sigBuf = Buffer.from(signature);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const payload = JSON.parse(base64UrlDecode(encodedBody));
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= now) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

export function newId() {
  return crypto.randomUUID();
}
