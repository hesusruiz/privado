import { fromBase64Url, toBase64Url } from './format.js';

const STORAGE_KEY = 'privado.passkeys.v1';

function randomChallenge() {
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

/** Check browser support for Secure Context, Web Crypto, and WebAuthn PRF. */
export async function checkEnvironment() {
  if (!globalThis.isSecureContext) {
    return {
      supported: false,
      reason:
        'WebAuthn requires a secure context (https:// or http://localhost). Opening index.html directly via file:// is blocked by browsers.',
      prfHint: 'unsupported',
    };
  }
  if (!globalThis.crypto?.subtle) {
    return {
      supported: false,
      reason: 'Web Crypto API (crypto.subtle) is unavailable in this browser.',
      prfHint: 'unsupported',
    };
  }
  if (typeof globalThis.PublicKeyCredential !== 'function' || !navigator.credentials) {
    return {
      supported: false,
      reason: 'WebAuthn (PublicKeyCredential) is not supported in this browser.',
      prfHint: 'unsupported',
    };
  }

  let prfHint = 'unknown';
  if (typeof globalThis.PublicKeyCredential.getClientCapabilities === 'function') {
    try {
      const caps = await globalThis.PublicKeyCredential.getClientCapabilities();
      if (caps && typeof caps['extension:prf'] === 'boolean') {
        prfHint = caps['extension:prf'] ? 'supported' : 'unsupported';
      }
    } catch {
      prfHint = 'unknown';
    }
  }

  return {
    supported: true,
    reason: '',
    prfHint,
  };
}

/** Load public passkey metadata ({ idB64, label, createdAt }) from localStorage. */
export function loadStoredPasskeys() {
  try {
    const raw = globalThis.localStorage?.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const valid = [];
    for (const item of parsed) {
      if (
        item &&
        typeof item === 'object' &&
        typeof item.idB64 === 'string' &&
        typeof item.label === 'string' &&
        typeof item.createdAt === 'string'
      ) {
        try {
          fromBase64Url(item.idB64);
          valid.push({
            idB64: item.idB64,
            label: item.label.slice(0, 64),
            createdAt: item.createdAt,
          });
        } catch {
          // Ignore malformed entry
        }
      }
    }
    return valid;
  } catch {
    return [];
  }
}

/** Save or update public passkey metadata in localStorage (never stores secrets). */
export function saveStoredPasskey(entry) {
  const existing = loadStoredPasskeys().filter((p) => p.idB64 !== entry.idB64);
  const cleanLabel = (entry.label || 'YubiKey').trim().slice(0, 64) || 'YubiKey';
  const next = [
    {
      idB64: entry.idB64,
      label: cleanLabel,
      createdAt: entry.createdAt || new Date().toISOString(),
    },
    ...existing,
  ];
  try {
    globalThis.localStorage?.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage quota / private mode failures
  }
  return next;
}

/** Remove public passkey metadata from localStorage. */
export function removeStoredPasskey(idB64) {
  const next = loadStoredPasskeys().filter((p) => p.idB64 !== idB64);
  try {
    globalThis.localStorage?.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors
  }
  return next;
}

/** Register a new reusable discoverable YubiKey passkey with PRF enabled. */
export async function registerYubiKeyPasskey(label) {
  const cleanLabel = (label || 'YubiKey').trim().slice(0, 64) || 'YubiKey';
  const userId = randomChallenge();
  const displayName = `${cleanLabel}`;

  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Privado' },
      user: {
        id: userId,
        name: displayName,
        displayName,
      },
      challenge: randomChallenge(),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256
        { type: 'public-key', alg: -257 }, // RS256
        { type: 'public-key', alg: -8 }, // EdDSA
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'cross-platform',
        residentKey: 'required',
        requireResidentKey: true,
        userVerification: 'required',
      },
      attestation: 'none',
      extensions: {
        prf: {},
      },
    },
  });

  if (!credential || !(credential.rawId instanceof ArrayBuffer)) {
    throw new Error('Passkey creation did not return a valid credential');
  }

  const ext = typeof credential.getClientExtensionResults === 'function'
    ? credential.getClientExtensionResults()
    : {};

  if (ext?.prf && ext.prf.enabled === false) {
    throw new Error(
      'This security key or browser reported that the WebAuthn PRF extension is not supported.'
    );
  }

  return {
    idB64: toBase64Url(new Uint8Array(credential.rawId)),
    label: cleanLabel,
    prfConfirmed: ext?.prf?.enabled === true,
    createdAt: new Date().toISOString(),
  };
}

/**
 * Evaluate WebAuthn PRF on a YubiKey.
 * Omit credentialIdBytes to discover an existing passkey on the YubiKey.
 * Deliberately omits `transports` so USB and NFC both work cross-device.
 */
export async function evaluateYubiKeyPrf({ credentialIdBytes = null, prfSalt }) {
  if (!(prfSalt instanceof Uint8Array) || prfSalt.length !== 32) {
    throw new Error('Invalid PRF salt');
  }

  const publicKey = {
    challenge: randomChallenge(),
    userVerification: 'required',
    extensions: {
      prf: {
        eval: {
          first: prfSalt,
        },
      },
    },
  };

  if (credentialIdBytes instanceof Uint8Array && credentialIdBytes.length > 0) {
    publicKey.allowCredentials = [
      {
        type: 'public-key',
        id: credentialIdBytes,
      },
    ];
  }

  const assertion = await navigator.credentials.get({ publicKey });
  if (!assertion || !(assertion.rawId instanceof ArrayBuffer)) {
    throw new Error('YubiKey authentication did not return a credential assertion');
  }

  const ext = typeof assertion.getClientExtensionResults === 'function'
    ? assertion.getClientExtensionResults()
    : {};
  const prfFirst = ext?.prf?.results?.first;

  if (!(prfFirst instanceof ArrayBuffer) || prfFirst.byteLength !== 32) {
    throw new Error(
      'The YubiKey or browser did not return a 32-byte PRF secret. Ensure your browser and YubiKey firmware support WebAuthn PRF.'
    );
  }

  return {
    credentialIdBytes: new Uint8Array(assertion.rawId),
    prfRawBytes: new Uint8Array(prfFirst),
  };
}

/** Format WebAuthn / DOMException errors into clear, safe user-facing text. */
export function formatWebAuthnError(err) {
  if (!err) return 'WebAuthn operation failed.';
  const name = err.name || '';
  if (name === 'NotAllowedError') {
    return 'YubiKey prompt was cancelled, timed out, denied, or FIDO2 PIN / user verification was not completed.';
  }
  if (name === 'InvalidStateError') {
    return 'This YubiKey already has a matching credential or cannot complete the request.';
  }
  if (name === 'NotSupportedError') {
    return 'This browser or YubiKey does not support WebAuthn PRF with required user verification (FIDO2 PIN).';
  }
  if (name === 'SecurityError') {
    return 'WebAuthn security check failed. Ensure Privado is served over HTTPS or localhost.';
  }
  return err.message || 'YubiKey operation failed.';
}
