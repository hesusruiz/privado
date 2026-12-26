import { argon2idAsync } from '@noble/hashes/argon2.js';
import {
  LEGACY_VERSION,
  MAX_PLAINTEXT_BYTES,
  SUPPORTED_VERSION,
  buildCanonicalAad,
  decodeUtf8Strict,
  encodeUtf8,
  formatArgon2Params,
  padPlaintext,
  serializePrivadoFile,
  toBase64Url,
  unpadPlaintext,
} from './format.js';

export const DEFAULT_ARGON2 = Object.freeze({
  m: 131072,
  t: 4,
  p: 1,
});

// Legacy v1 domain separation constants (read-only backward compatibility)
const V1_PW_WRAP_AAD = encodeUtf8('privado-v1-pw-wrap');
const V1_PRF_WRAP_AAD = encodeUtf8('privado-v1-prf-wrap');
const V1_PRF_HKDF_INFO = encodeUtf8('privado-v1-prf-kek');

// v2 domain separation constants (HKDF-SHA-512)
const PW_HKDF_INFO_V2 = encodeUtf8('privado-v2-pw-kek');
const PRF_HKDF_INFO_V2 = encodeUtf8('privado-v2-prf-kek');
const PAYLOAD_HKDF_INFO_V2 = encodeUtf8('privado-v2-payload-keys');

// Unambiguous 32-character alphabet (no 0/O/1/I)
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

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

/** Constant-time byte array equality comparison. */
function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** Generate a uniform 260-bit offline emergency recovery key formatted in 13 groups of 4. */
export function generateRecoveryKey() {
  const raw = randomBytes(52);
  try {
    const groups = [];
    for (let i = 0; i < raw.length; i += 4) {
      let group = '';
      for (let j = 0; j < 4; j += 1) {
        group += RECOVERY_ALPHABET[raw[i + j] & 31];
      }
      groups.push(group);
    }
    return groups.join('-');
  } finally {
    zeroize(raw);
  }
}

function buildPwWrapAadV2(argon2Params, argon2Salt) {
  return encodeUtf8(
    [
      'privado-v2-pw-wrap',
      `argon2-params: ${formatArgon2Params(argon2Params)}`,
      `argon2-salt: ${toBase64Url(argon2Salt)}`,
    ].join('\n')
  );
}

function buildPrfWrapAadV2(prfCredId, prfSalt) {
  return encodeUtf8(
    [
      'privado-v2-prf-wrap',
      `prf-cred-id: ${toBase64Url(prfCredId)}`,
      `prf-salt: ${toBase64Url(prfSalt)}`,
    ].join('\n')
  );
}

/** Derive a legacy v1 non-extractable AES-256-GCM key from a password via Argon2id. */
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

/** Derive a legacy v1 non-extractable AES-256-GCM key from WebAuthn PRF output via HKDF-SHA-256. */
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
        info: V1_PRF_HKDF_INFO,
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

/** Derive a v2 non-extractable AES-256-GCM key from a password via Argon2id + HKDF-SHA-512. */
export async function derivePasswordKekV2(password, salt, params = DEFAULT_ARGON2, onProgress) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Password must not be empty');
  }
  const { subtle } = getCrypto();
  const pwBytes = encodeUtf8(password);
  let rawArgon2 = null;
  try {
    rawArgon2 = await argon2idAsync(pwBytes, salt, {
      m: params.m,
      t: params.t,
      p: params.p,
      dkLen: 32,
      asyncTick: 10,
      onProgress,
    });
    const ikmKey = await subtle.importKey('raw', rawArgon2, 'HKDF', false, ['deriveKey']);
    return await subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-512',
        salt,
        info: PW_HKDF_INFO_V2,
      },
      ikmKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    zeroize(pwBytes);
    zeroize(rawArgon2);
  }
}

/** Derive a v2 non-extractable AES-256-GCM key from WebAuthn PRF output via HKDF-SHA-512. */
export async function derivePrfKekV2(prfRawBytes, prfSalt) {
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
        hash: 'SHA-512',
        salt: prfSalt,
        info: PRF_HKDF_INFO_V2,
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

async function importVmkHkdfKey(vmkBytes) {
  if (!(vmkBytes instanceof Uint8Array) || vmkBytes.length !== 32) {
    throw new Error('Invalid VMK length; expected 32 bytes');
  }
  const { subtle } = getCrypto();
  return subtle.importKey('raw', vmkBytes, 'HKDF', false, ['deriveBits']);
}

async function derivePayloadKeysV2(vmkHkdfKey, payloadSalt, usage) {
  if (!(payloadSalt instanceof Uint8Array) || payloadSalt.length !== 32) {
    throw new Error('Invalid payload salt length; expected 32 bytes');
  }
  const { subtle } = getCrypto();
  const okmBuf = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-512',
      salt: payloadSalt,
      info: PAYLOAD_HKDF_INFO_V2,
    },
    vmkHkdfKey,
    512
  );
  const okm = new Uint8Array(okmBuf);
  try {
    const pekKey = await subtle.importKey(
      'raw',
      okm.subarray(0, 32),
      { name: 'AES-GCM', length: 256 },
      false,
      [usage]
    );
    const keyCommit = new Uint8Array(okm.subarray(32, 64));
    return { pekKey, keyCommit };
  } finally {
    zeroize(okm);
  }
}

async function wrapKeyBytes(kekKey, rawKeyBytes, aad) {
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
      rawKeyBytes
    )
  );
  const out = new Uint8Array(12 + encrypted.length);
  out.set(nonce, 0);
  out.set(encrypted, 12);
  return out;
}

async function unwrapKeyBytes(kekKey, wrappedBytes, aad) {
  if (!(wrappedBytes instanceof Uint8Array) || wrappedBytes.length !== 60) {
    throw new Error('Invalid wrapped key length');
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
  const keyBytes = new Uint8Array(raw);
  if (keyBytes.length !== 32) {
    zeroize(keyBytes);
    throw new Error('Unwrapped key has unexpected length');
  }
  return keyBytes;
}

function cloneKeySlots(source) {
  return {
    argon2Params: { ...source.argon2Params },
    argon2Salt: new Uint8Array(source.argon2Salt),
    pwWrappedVmk: new Uint8Array(source.pwWrappedVmk),
    prfCredId: new Uint8Array(source.prfCredId),
    prfSalt: new Uint8Array(source.prfSalt),
    prfWrappedVmk: new Uint8Array(source.prfWrappedVmk),
  };
}

async function encryptPayloadWithVmk(plaintext, keySlots, vmkHkdfKey) {
  if (typeof plaintext !== 'string') {
    throw new TypeError('Plaintext must be a string');
  }
  const { subtle } = getCrypto();
  const plaintextBytes = encodeUtf8(plaintext);
  let paddedBytes = null;
  try {
    if (plaintextBytes.length > MAX_PLAINTEXT_BYTES) {
      throw new Error(`Plaintext exceeds maximum allowed size (${MAX_PLAINTEXT_BYTES} bytes)`);
    }
    paddedBytes = padPlaintext(plaintextBytes);
    const payloadSalt = randomBytes(32);
    const aesGcmNonce = randomBytes(12);
    const { pekKey, keyCommit } = await derivePayloadKeysV2(vmkHkdfKey, payloadSalt, 'encrypt');

    const cloned = cloneKeySlots(keySlots);
    const record = {
      version: SUPPORTED_VERSION,
      ...cloned,
      payloadSalt,
      keyCommit,
      aesGcmNonce,
      ciphertext: new Uint8Array(0),
    };

    const aad = buildCanonicalAad(record);
    const ciphertextBuf = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: aesGcmNonce,
        additionalData: aad,
      },
      pekKey,
      paddedBytes
    );
    record.ciphertext = new Uint8Array(ciphertextBuf);

    return {
      record,
      serialized: serializePrivadoFile(record),
    };
  } finally {
    zeroize(plaintextBytes);
    zeroize(paddedBytes);
  }
}

async function decryptV1PayloadWithDek(record, dekBytes) {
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
  const plainBytes = new Uint8Array(plaintextBuf);
  try {
    return decodeUtf8Strict(plainBytes);
  } finally {
    zeroize(plainBytes);
  }
}

async function unlockV2WithVmk(record, vmkHkdfKey) {
  const { subtle } = getCrypto();
  const { pekKey, keyCommit } = await derivePayloadKeysV2(
    vmkHkdfKey,
    record.payloadSalt,
    'decrypt'
  );
  if (!constantTimeEqual(keyCommit, record.keyCommit)) {
    throw new Error('Key commitment verification failed');
  }

  const aad = buildCanonicalAad(record);
  const paddedBuf = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: record.aesGcmNonce,
      additionalData: aad,
    },
    pekKey,
    record.ciphertext
  );

  const paddedBytes = new Uint8Array(paddedBuf);
  let unpaddedBytes = null;
  try {
    unpaddedBytes = unpadPlaintext(paddedBytes);
    const plaintext = decodeUtf8Strict(unpaddedBytes);
    return {
      plaintext,
      vaultSession: {
        version: SUPPORTED_VERSION,
        vmkHkdfKey,
        keySlots: cloneKeySlots(record),
      },
    };
  } finally {
    zeroize(paddedBytes);
    zeroize(unpaddedBytes);
  }
}

/**
 * Encrypt UTF-8 plaintext into Privado v2 using a fresh 256-bit VMK wrapped independently
 * by both a YubiKey PRF KEK and an Argon2id emergency recovery KEK (HKDF-SHA-512), plus a
 * fresh per-save PEK and 4 KiB plaintext padding.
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
  const encodedCheck = encodeUtf8(plaintext);
  const tooLarge = encodedCheck.length > MAX_PLAINTEXT_BYTES;
  zeroize(encodedCheck);
  if (tooLarge) {
    throw new Error(`Plaintext exceeds maximum allowed size (${MAX_PLAINTEXT_BYTES} bytes)`);
  }
  if (!(prfCredId instanceof Uint8Array) || prfCredId.length === 0) {
    throw new Error('Missing YubiKey credential ID');
  }

  const vmkBytes = randomBytes(32);
  const argon2Salt = randomBytes(16);
  let vmkHkdfKey = null;

  try {
    const prfKek = await derivePrfKekV2(prfRawBytes, prfSalt);
    const prfWrappedVmk = await wrapKeyBytes(
      prfKek,
      vmkBytes,
      buildPrfWrapAadV2(prfCredId, prfSalt)
    );

    const pwKek = await derivePasswordKekV2(password, argon2Salt, argon2Params, onArgon2Progress);
    const pwWrappedVmk = await wrapKeyBytes(
      pwKek,
      vmkBytes,
      buildPwWrapAadV2(argon2Params, argon2Salt)
    );

    vmkHkdfKey = await importVmkHkdfKey(vmkBytes);

    const keySlots = {
      argon2Params: { ...argon2Params },
      argon2Salt,
      pwWrappedVmk,
      prfCredId: new Uint8Array(prfCredId),
      prfSalt: new Uint8Array(prfSalt),
      prfWrappedVmk,
    };

    const { record, serialized } = await encryptPayloadWithVmk(plaintext, keySlots, vmkHkdfKey);
    return {
      record,
      serialized,
      vaultSession: {
        version: SUPPORTED_VERSION,
        vmkHkdfKey,
        keySlots: cloneKeySlots(keySlots),
      },
    };
  } finally {
    zeroize(vmkBytes);
  }
}

/**
 * Re-encrypt edited plaintext under an unlocked v2 vault session, preserving the existing
 * YubiKey & emergency passphrase wrapped-VMK slots while deriving a fresh PEK, payload salt,
 * key commitment, and AES-GCM nonce.
 */
export async function reencryptWithVaultSession({ plaintext, vaultSession }) {
  if (
    !vaultSession ||
    vaultSession.version !== SUPPORTED_VERSION ||
    !vaultSession.vmkHkdfKey ||
    !vaultSession.keySlots
  ) {
    throw new Error('No unlocked Privado v2 vault session is active');
  }
  return encryptPayloadWithVmk(plaintext, vaultSession.keySlots, vaultSession.vmkHkdfKey);
}

/** Unlock a parsed Privado record (v2 or legacy v1) using only the user password / recovery key. */
export async function unlockWithPassword(record, password, onArgon2Progress) {
  if (record.version === LEGACY_VERSION) {
    let dekBytes = null;
    try {
      const pwKek = await derivePasswordKek(
        password,
        record.argon2Salt,
        record.argon2Params,
        onArgon2Progress
      );
      dekBytes = await unwrapKeyBytes(pwKek, record.pwWrappedDek, V1_PW_WRAP_AAD);
      const plaintext = await decryptV1PayloadWithDek(record, dekBytes);
      return { plaintext, vaultSession: null };
    } finally {
      zeroize(dekBytes);
    }
  }

  if (record.version === SUPPORTED_VERSION) {
    let vmkBytes = null;
    let vmkHkdfKey = null;
    try {
      const pwKek = await derivePasswordKekV2(
        password,
        record.argon2Salt,
        record.argon2Params,
        onArgon2Progress
      );
      vmkBytes = await unwrapKeyBytes(
        pwKek,
        record.pwWrappedVmk,
        buildPwWrapAadV2(record.argon2Params, record.argon2Salt)
      );
      vmkHkdfKey = await importVmkHkdfKey(vmkBytes);
    } finally {
      zeroize(vmkBytes);
    }
    return unlockV2WithVmk(record, vmkHkdfKey);
  }

  throw new Error('Unsupported Privado file version');
}

/** Unlock a parsed Privado record (v2 or legacy v1) using only the YubiKey PRF output. */
export async function unlockWithPrf(record, prfRawBytes) {
  if (record.version === LEGACY_VERSION) {
    let dekBytes = null;
    try {
      const prfKek = await derivePrfKek(prfRawBytes, record.prfSalt);
      dekBytes = await unwrapKeyBytes(prfKek, record.prfWrappedDek, V1_PRF_WRAP_AAD);
      const plaintext = await decryptV1PayloadWithDek(record, dekBytes);
      return { plaintext, vaultSession: null };
    } finally {
      zeroize(dekBytes);
    }
  }

  if (record.version === SUPPORTED_VERSION) {
    let vmkBytes = null;
    let vmkHkdfKey = null;
    try {
      const prfKek = await derivePrfKekV2(prfRawBytes, record.prfSalt);
      vmkBytes = await unwrapKeyBytes(
        prfKek,
        record.prfWrappedVmk,
        buildPrfWrapAadV2(record.prfCredId, record.prfSalt)
      );
      vmkHkdfKey = await importVmkHkdfKey(vmkBytes);
    } finally {
      zeroize(vmkBytes);
    }
    return unlockV2WithVmk(record, vmkHkdfKey);
  }

  throw new Error('Unsupported Privado file version');
}

/** Decrypt a parsed Privado record using only the user password / recovery key. */
export async function decryptWithPassword(record, password, onArgon2Progress) {
  const { plaintext } = await unlockWithPassword(record, password, onArgon2Progress);
  return plaintext;
}

/** Decrypt a parsed Privado record using only the YubiKey PRF output. */
export async function decryptWithPrf(record, prfRawBytes) {
  const { plaintext } = await unlockWithPrf(record, prfRawBytes);
  return plaintext;
}
