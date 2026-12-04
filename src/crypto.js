import { argon2idAsync } from '@noble/hashes/argon2.js';
import {
  SUPPORTED_VERSION,
  MAX_PLAINTEXT_BYTES,
  buildCanonicalAad,
  decodeUtf8Strict,
  encodeUtf8,
  serializePrivadoFile,
} from './format.js';

export const DEFAULT_ARGON2 = Object.freeze({
  m: 65536,
  t: 3,
  p: 1,
});

const PW_WRAP_AAD = encodeUtf8('privado-v1-pw-wrap');
const PRF_WRAP_AAD = encodeUtf8('privado-v1-prf-wrap');
const PRF_HKDF_INFO = encodeUtf8('privado-v1-prf-kek');

function getCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
    throw new Error('Web Crypto API is not available in this environment');
  }
  return c;
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  getCrypto().getRandomValues(bytes);
  return bytes;
}

/** Zeroize sensitive byte buffer in place. */
export function zeroize(bytes) {
  if (bytes instanceof Uint8Array) {
    bytes.fill(0);
  }
}

/** Derive a non-extractable AES-256-GCM key from a password via Argon2id. */
export async function derivePasswordKek(password, salt, params = DEFAULT_ARGON2, onProgress) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Password must not be empty');
  }
  const { subtle } = getCrypto();
  const pwBytes = encodeUtf8(password);
  let rawKek = null;
  try {
    rawKek = await argon2idAsync(pwBytes, salt, {
      m: params.m,
      t: params.t,
      p: params.p,
      dkLen: 32,
      asyncTick: 10,
      onProgress,
    });
    return await subtle.importKey(
      'raw',
      rawKek,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    zeroize(pwBytes);
    zeroize(rawKek);
  }
}

/** Derive a non-extractable AES-256-GCM key from WebAuthn PRF output via HKDF-SHA-256. */
export async function derivePrfKek(prfRawBytes, prfSalt) {
  if (!(prfRawBytes instanceof Uint8Array) || prfRawBytes.length !== 32) {
    throw new Error('Invalid PRF output length; expected 32 bytes');
  }
  if (!(prfSalt instanceof Uint8Array) || prfSalt.length !== 32) {
    throw new Error('Invalid PRF salt length; expected 32 bytes');
  }
  const { subtle } = getCrypto();
  const localCopy = new Uint8Array(prfRawBytes);
  try {
    const ikmKey = await subtle.importKey('raw', localCopy, 'HKDF', false, ['deriveKey']);
    return await subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: prfSalt,
        info: PRF_HKDF_INFO,
      },
      ikmKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    zeroize(localCopy);
  }
}

async function wrapDek(kekKey, dekBytes, aad) {
  const { subtle } = getCrypto();
  const nonce = randomBytes(12);
  const encrypted = new Uint8Array(
    await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: aad,
      },
      kekKey,
      dekBytes
    )
  );
  const out = new Uint8Array(12 + encrypted.length);
  out.set(nonce, 0);
  out.set(encrypted, 12);
  return out;
}

async function unwrapDek(kekKey, wrappedBytes, aad) {
  if (!(wrappedBytes instanceof Uint8Array) || wrappedBytes.length !== 60) {
    throw new Error('Invalid wrapped DEK length');
  }
  const { subtle } = getCrypto();
  const nonce = wrappedBytes.subarray(0, 12);
  const ciphertext = wrappedBytes.subarray(12);
  const raw = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: nonce,
      additionalData: aad,
    },
    kekKey,
    ciphertext
  );
  const dekBytes = new Uint8Array(raw);
  if (dekBytes.length !== 32) {
    zeroize(dekBytes);
    throw new Error('Unwrapped DEK has unexpected length');
  }
  return dekBytes;
}

async function decryptPayloadWithDek(record, dekBytes) {
  const { subtle } = getCrypto();
  const dekKey = await subtle.importKey(
    'raw',
    dekBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const aad = buildCanonicalAad(record);
  const plaintextBuf = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: record.aesGcmNonce,
      additionalData: aad,
    },
    dekKey,
    record.ciphertext
  );
  return decodeUtf8Strict(new Uint8Array(plaintextBuf));
}

/**
 * Encrypt UTF-8 plaintext with a random 256-bit DEK wrapped independently
 * by both an Argon2id password KEK and a WebAuthn PRF KEK.
 */
export async function encryptText({
  plaintext,
  password,
  prfCredId,
  prfSalt,
  prfRawBytes,
  argon2Params = DEFAULT_ARGON2,
  onArgon2Progress,
}) {
  if (typeof plaintext !== 'string') {
    throw new TypeError('Plaintext must be a string');
  }
  const plaintextBytes = encodeUtf8(plaintext);
  if (plaintextBytes.length > MAX_PLAINTEXT_BYTES) {
    throw new Error(`Plaintext exceeds maximum allowed size (${MAX_PLAINTEXT_BYTES} bytes)`);
  }
  if (!(prfCredId instanceof Uint8Array) || prfCredId.length === 0) {
    throw new Error('Missing YubiKey credential ID');
  }

  const { subtle } = getCrypto();
  const dekBytes = randomBytes(32);
  const argon2Salt = randomBytes(16);
  const aesGcmNonce = randomBytes(12);

  try {
    const prfKek = await derivePrfKek(prfRawBytes, prfSalt);
    const prfWrappedDek = await wrapDek(prfKek, dekBytes, PRF_WRAP_AAD);

    const pwKek = await derivePasswordKek(password, argon2Salt, argon2Params, onArgon2Progress);
    const pwWrappedDek = await wrapDek(pwKek, dekBytes, PW_WRAP_AAD);

    const record = {
      version: SUPPORTED_VERSION,
      argon2Params: { ...argon2Params },
      argon2Salt,
      pwWrappedDek,
      prfCredId: new Uint8Array(prfCredId),
      prfSalt: new Uint8Array(prfSalt),
      prfWrappedDek,
      aesGcmNonce,
      ciphertext: new Uint8Array(0),
    };

    const aad = buildCanonicalAad(record);
    const dekKey = await subtle.importKey(
      'raw',
      dekBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    const ciphertextBuf = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: aesGcmNonce,
        additionalData: aad,
      },
      dekKey,
      plaintextBytes
    );
    record.ciphertext = new Uint8Array(ciphertextBuf);

    return {
      record,
      serialized: serializePrivadoFile(record),
    };
  } finally {
    zeroize(dekBytes);
    zeroize(plaintextBytes);
  }
}

/** Decrypt a parsed Privado record using only the user password. */
export async function decryptWithPassword(record, password, onArgon2Progress) {
  let dekBytes = null;
  try {
    const pwKek = await derivePasswordKek(
      password,
      record.argon2Salt,
      record.argon2Params,
      onArgon2Progress
    );
    dekBytes = await unwrapDek(pwKek, record.pwWrappedDek, PW_WRAP_AAD);
    return await decryptPayloadWithDek(record, dekBytes);
  } finally {
    zeroize(dekBytes);
  }
}

/** Decrypt a parsed Privado record using only the YubiKey PRF output. */
export async function decryptWithPrf(record, prfRawBytes) {
  let dekBytes = null;
  try {
    const prfKek = await derivePrfKek(prfRawBytes, record.prfSalt);
    dekBytes = await unwrapDek(prfKek, record.prfWrappedDek, PRF_WRAP_AAD);
    return await decryptPayloadWithDek(record, dekBytes);
  } finally {
    zeroize(dekBytes);
  }
}
