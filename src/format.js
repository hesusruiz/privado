export const HEADER = '-----BEGIN PRIVADO ENCRYPTED FILE-----';
export const FOOTER = '-----END PRIVADO ENCRYPTED FILE-----';
export const SUPPORTED_VERSION = 1;

export const MAX_PLAINTEXT_BYTES = 10 * 1024 * 1024;
export const MAX_ENCRYPTED_TEXT_BYTES = 15 * 1024 * 1024;

export const ARGON2_BOUNDS = {
  minM: 8192,
  maxM: 524288,
  minT: 1,
  maxT: 20,
  minP: 1,
  maxP: 8,
};

const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

/** Encode bytes to unpadded base64url. */
export function toBase64Url(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('Expected Uint8Array for base64url encoding');
  }
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Strictly decode unpadded base64url into Uint8Array. */
export function fromBase64Url(str) {
  if (typeof str !== 'string' || str.length === 0 || !B64URL_RE.test(str)) {
    throw new Error('Invalid base64url string');
  }
  if (str.length % 4 === 1) {
    throw new Error('Invalid base64url length');
  }
  let padded = str.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4 !== 0) {
    padded += '=';
  }
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  // Reject non-canonical trailing bits by verifying round-trip
  if (toBase64Url(out) !== str) {
    throw new Error('Non-canonical base64url encoding');
  }
  return out;
}

/** Wrap a string at fixed line width. */
export function wrapLines(str, width = 76) {
  if (typeof str !== 'string' || width < 1) {
    throw new TypeError('Invalid wrapLines arguments');
  }
  const lines = [];
  for (let i = 0; i < str.length; i += width) {
    lines.push(str.slice(i, i + width));
  }
  return lines.join('\n');
}

/** Format Argon2id parameters into canonical string. */
export function formatArgon2Params(params) {
  if (!params || typeof params !== 'object') {
    throw new Error('Missing Argon2 parameters');
  }
  const { m, t, p } = params;
  validateArgon2Bounds({ m, t, p });
  return `id,v=19,m=${m},t=${t},p=${p}`;
}

function validateArgon2Bounds({ m, t, p }) {
  if (!Number.isInteger(m) || m < ARGON2_BOUNDS.minM || m > ARGON2_BOUNDS.maxM) {
    throw new Error(`Argon2 memory parameter out of allowed range (${ARGON2_BOUNDS.minM}-${ARGON2_BOUNDS.maxM})`);
  }
  if (!Number.isInteger(t) || t < ARGON2_BOUNDS.minT || t > ARGON2_BOUNDS.maxT) {
    throw new Error(`Argon2 time parameter out of allowed range (${ARGON2_BOUNDS.minT}-${ARGON2_BOUNDS.maxT})`);
  }
  if (!Number.isInteger(p) || p < ARGON2_BOUNDS.minP || p > ARGON2_BOUNDS.maxP) {
    throw new Error(`Argon2 parallelism parameter out of allowed range (${ARGON2_BOUNDS.minP}-${ARGON2_BOUNDS.maxP})`);
  }
}

/** Parse and strictly validate Argon2id parameters string. */
export function parseArgon2Params(str) {
  if (typeof str !== 'string') {
    throw new Error('Invalid Argon2 parameters');
  }
  const match = /^id,v=19,m=(\d+),t=(\d+),p=(\d+)$/.exec(str.trim());
  if (!match) {
    throw new Error('Unsupported or malformed Argon2 parameters');
  }
  const m = Number(match[1]);
  const t = Number(match[2]);
  const p = Number(match[3]);
  validateArgon2Bounds({ m, t, p });
  return { m, t, p };
}

/** Build deterministic UTF-8 AAD binding all header/KDF/wrapping fields to payload GCM tag. */
export function buildCanonicalAad(record) {
  const canonical = [
    'PRIVADO-ENCRYPTED-FILE',
    `version: ${record.version}`,
    `argon2-params: ${formatArgon2Params(record.argon2Params)}`,
    `argon2-salt: ${toBase64Url(record.argon2Salt)}`,
    `pw-wrapped-dek: ${toBase64Url(record.pwWrappedDek)}`,
    `prf-cred-id: ${toBase64Url(record.prfCredId)}`,
    `prf-salt: ${toBase64Url(record.prfSalt)}`,
    `prf-wrapped-dek: ${toBase64Url(record.prfWrappedDek)}`,
    `aes-gcm-nonce: ${toBase64Url(record.aesGcmNonce)}`,
  ].join('\n');
  return textEncoder.encode(canonical);
}

/** Serialize an encrypted record into the armored human-readable Privado format. */
export function serializePrivadoFile(record) {
  validateRecordFieldLengths(record);
  const lines = [
    HEADER,
    `version: ${record.version}`,
    '',
    `argon2-params: ${formatArgon2Params(record.argon2Params)}`,
    `argon2-salt: ${toBase64Url(record.argon2Salt)}`,
    `pw-wrapped-dek: ${toBase64Url(record.pwWrappedDek)}`,
    '',
    `prf-cred-id: ${toBase64Url(record.prfCredId)}`,
    `prf-salt: ${toBase64Url(record.prfSalt)}`,
    `prf-wrapped-dek: ${toBase64Url(record.prfWrappedDek)}`,
    '',
    `aes-gcm-nonce: ${toBase64Url(record.aesGcmNonce)}`,
    'ciphertext:',
    wrapLines(toBase64Url(record.ciphertext), 76),
    FOOTER,
    '',
  ];
  return lines.join('\n');
}

function validateRecordFieldLengths(record) {
  if (!record || record.version !== SUPPORTED_VERSION) {
    throw new Error(`Unsupported Privado file version`);
  }
  validateArgon2Bounds(record.argon2Params);
  if (!(record.argon2Salt instanceof Uint8Array) || record.argon2Salt.length < 16 || record.argon2Salt.length > 64) {
    throw new Error('Invalid argon2-salt length');
  }
  if (!(record.pwWrappedDek instanceof Uint8Array) || record.pwWrappedDek.length !== 60) {
    throw new Error('Invalid pw-wrapped-dek length');
  }
  if (!(record.prfCredId instanceof Uint8Array) || record.prfCredId.length < 1 || record.prfCredId.length > 1024) {
    throw new Error('Invalid prf-cred-id length');
  }
  if (!(record.prfSalt instanceof Uint8Array) || record.prfSalt.length !== 32) {
    throw new Error('Invalid prf-salt length');
  }
  if (!(record.prfWrappedDek instanceof Uint8Array) || record.prfWrappedDek.length !== 60) {
    throw new Error('Invalid prf-wrapped-dek length');
  }
  if (!(record.aesGcmNonce instanceof Uint8Array) || record.aesGcmNonce.length !== 12) {
    throw new Error('Invalid aes-gcm-nonce length');
  }
  if (!(record.ciphertext instanceof Uint8Array) || record.ciphertext.length < 16) {
    throw new Error('Invalid ciphertext length');
  }
}

const REQUIRED_KEYS = [
  'version',
  'argon2-params',
  'argon2-salt',
  'pw-wrapped-dek',
  'prf-cred-id',
  'prf-salt',
  'prf-wrapped-dek',
  'aes-gcm-nonce',
];

/** Parse and strictly validate an armored Privado encrypted file string. */
export function parsePrivadoFile(text) {
  if (typeof text !== 'string') {
    throw new Error('Encrypted input must be text');
  }
  const byteLen = textEncoder.encode(text).length;
  if (byteLen === 0) {
    throw new Error('Encrypted file is empty');
  }
  if (byteLen > MAX_ENCRYPTED_TEXT_BYTES) {
    throw new Error('Encrypted file exceeds maximum supported size');
  }

  const normalized = text.replace(/\r\n?/g, '\n');
  const rawLines = normalized.split('\n');

  let startIdx = -1;
  let endIdx = -1;
  for (let i = 0; i < rawLines.length; i += 1) {
    const trimmed = rawLines[i].trim();
    if (trimmed === '') continue;
    if (trimmed === HEADER) {
      startIdx = i;
      break;
    }
    throw new Error('Missing or invalid Privado file header');
  }

  if (startIdx === -1) {
    throw new Error('Missing Privado file header');
  }

  for (let i = rawLines.length - 1; i > startIdx; i -= 1) {
    const trimmed = rawLines[i].trim();
    if (trimmed === '') continue;
    if (trimmed === FOOTER) {
      endIdx = i;
      break;
    }
    throw new Error('Missing or invalid Privado file footer');
  }

  if (endIdx === -1) {
    throw new Error('Missing Privado file footer');
  }

  const bodyLines = rawLines.slice(startIdx + 1, endIdx);
  const fields = new Map();
  const cipherLines = [];
  let inCiphertext = false;

  for (const rawLine of bodyLines) {
    const line = rawLine.trim();
    if (!inCiphertext) {
      if (line === '') continue;
      if (line === HEADER || line === FOOTER) {
        throw new Error('Unexpected nested armor marker');
      }
      if (line === 'ciphertext:') {
        inCiphertext = true;
        continue;
      }
      const colonIdx = line.indexOf(':');
      if (colonIdx <= 0) {
        throw new Error('Malformed header line in encrypted file');
      }
      const key = line.slice(0, colonIdx).trim();
      const value = line.slice(colonIdx + 1).trim();
      if (!REQUIRED_KEYS.includes(key)) {
        throw new Error(`Unknown field in encrypted file: ${key}`);
      }
      if (fields.has(key)) {
        throw new Error(`Duplicate field in encrypted file: ${key}`);
      }
      if (value.length === 0) {
        throw new Error(`Empty value for field: ${key}`);
      }
      fields.set(key, value);
    } else {
      if (line === '') {
        throw new Error('Unexpected blank line inside ciphertext block');
      }
      if (line === HEADER || line === FOOTER) {
        throw new Error('Unexpected armor marker inside ciphertext block');
      }
      cipherLines.push(line);
    }
  }

  if (!inCiphertext) {
    throw new Error('Missing ciphertext block');
  }
  for (const key of REQUIRED_KEYS) {
    if (!fields.has(key)) {
      throw new Error(`Missing required field: ${key}`);
    }
  }
  if (cipherLines.length === 0) {
    throw new Error('Empty ciphertext block');
  }

  const versionStr = fields.get('version');
  if (!/^\d+$/.test(versionStr)) {
    throw new Error('Invalid version number');
  }
  const version = Number(versionStr);
  if (version !== SUPPORTED_VERSION) {
    throw new Error(`Unsupported Privado file version: ${version}`);
  }

  const record = {
    version,
    argon2Params: parseArgon2Params(fields.get('argon2-params')),
    argon2Salt: fromBase64Url(fields.get('argon2-salt')),
    pwWrappedDek: fromBase64Url(fields.get('pw-wrapped-dek')),
    prfCredId: fromBase64Url(fields.get('prf-cred-id')),
    prfSalt: fromBase64Url(fields.get('prf-salt')),
    prfWrappedDek: fromBase64Url(fields.get('prf-wrapped-dek')),
    aesGcmNonce: fromBase64Url(fields.get('aes-gcm-nonce')),
    ciphertext: fromBase64Url(cipherLines.join('')),
  };

  validateRecordFieldLengths(record);
  return record;
}

/** Decode UTF-8 bytes strictly. */
export function decodeUtf8Strict(bytes) {
  return textDecoder.decode(bytes);
}

/** Encode UTF-8 string into bytes. */
export function encodeUtf8(str) {
  return textEncoder.encode(str);
}

/** Sanitize user-supplied filenames for safe downloads without path traversal or control chars. */
export function sanitizeFilename(name, fallback = 'document.txt') {
  if (typeof name !== 'string') return fallback;
  // Strip any directory components across Unix and Windows separators
  const parts = name.split(/[/\\]/);
  let base = parts[parts.length - 1] ?? '';
  // Remove ASCII control chars, null bytes, and filesystem-unsafe characters
  base = base.replace(/[\x00-\x1f\x7f<>:"|?*]/g, '').trim();
  // Prevent dot-only traversal names
  while (base.startsWith('.')) {
    base = base.slice(1).trim();
  }
  if (!base || base === '..') {
    return fallback;
  }
  if (base.length > 120) {
    base = base.slice(0, 120);
  }
  return base;
}

/** Derive default encrypted download filename from original name. */
export function makeEncryptedFilename(originalName) {
  const safe = sanitizeFilename(originalName, 'secret.txt');
  if (safe.endsWith('.privado.txt')) return safe;
  if (safe.endsWith('.txt')) {
    return `${safe.slice(0, -4)}.privado.txt`;
  }
  return `${safe}.privado.txt`;
}

/** Derive default decrypted download filename from encrypted name. */
export function makeDecryptedFilename(encryptedName) {
  const safe = sanitizeFilename(encryptedName, 'decrypted.txt');
  if (safe.endsWith('.privado.txt')) {
    const stripped = safe.slice(0, -'.privado.txt'.length);
    return sanitizeFilename(`${stripped}.txt`, 'decrypted.txt');
  }
  if (safe.endsWith('.privado')) {
    const stripped = safe.slice(0, -'.privado'.length);
    return sanitizeFilename(`${stripped}.txt`, 'decrypted.txt');
  }
  return safe.endsWith('.txt') ? safe : `${safe}.txt`;
}
