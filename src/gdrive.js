import {
  MAX_ENCRYPTED_TEXT_BYTES,
  decodeUtf8Strict,
  makeEncryptedFilename,
  sanitizeFilename,
  toBase64Url,
} from './format.js';

export const DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.file';
const OAUTH_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const OAUTH_REVOKE_URL = 'https://oauth2.googleapis.com/revoke';
const DRIVE_FILES_API = 'https://www.googleapis.com/drive/v3/files';
const DRIVE_UPLOAD_API = 'https://www.googleapis.com/upload/drive/v3/files';

const CLIENT_ID_STORAGE_KEY = 'privado.gdrive.clientId.v1';
const LAST_FILE_STORAGE_KEY = 'privado.gdrive.lastFile.v1';
const OAUTH_STATE_SESSION_KEY = 'privado.gdrive.oauthState.v1';
const OAUTH_STATE_MAX_AGE_MS = 10 * 60 * 1000;

const CLIENT_ID_RE = /^[A-Za-z0-9._-]{10,200}$/;
const FILE_ID_RE = /^[A-Za-z0-9_-]{5,128}$/;

// In-memory OAuth access token only (never persisted to localStorage or sessionStorage).
let accessToken = null;
let tokenExpiresAt = 0;

function getBuildTimeClientId() {
  /* global __PRIVADO_GDRIVE_CLIENT_ID__ */
  return typeof __PRIVADO_GDRIVE_CLIENT_ID__ === 'string'
    ? __PRIVADO_GDRIVE_CLIENT_ID__.trim()
    : '';
}

function randomBytes(length) {
  const buf = new Uint8Array(length);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

/** Validate a Google OAuth 2.0 Web Client ID string. */
export function validateClientId(raw) {
  if (typeof raw !== 'string') {
    throw new Error('Client ID must be a string.');
  }
  const trimmed = raw.trim();
  if (!CLIENT_ID_RE.test(trimmed)) {
    throw new Error('Invalid Google OAuth Client ID format.');
  }
  return trimmed;
}

/** Strictly validate a Google Drive file ID to prevent URL path/query injection. */
export function validateDriveFileId(id) {
  if (typeof id !== 'string' || !FILE_ID_RE.test(id)) {
    throw new Error('Invalid Google Drive file ID.');
  }
  return id;
}

/** Parse OAuth 2.0 fragment parameters returned by Google redirect auth. */
export function parseOAuthHashParams(hashStr) {
  if (typeof hashStr !== 'string') return null;
  const cleaned = hashStr.startsWith('#') ? hashStr.slice(1) : hashStr;
  if (!cleaned) return null;
  const params = new URLSearchParams(cleaned);
  const token = params.get('access_token');
  const error = params.get('error');
  if (!token && !error) return null;
  return {
    accessToken: token || '',
    tokenType: params.get('token_type') || '',
    expiresIn: params.get('expires_in') || '',
    state: params.get('state') || '',
    error: error || '',
    errorDescription: params.get('error_description') || '',
  };
}

/** Build a multipart/related payload for Google Drive metadata + text content upload. */
export function buildMultipartBody({ metadata, content, boundary }) {
  if (!metadata || typeof metadata !== 'object') {
    throw new Error('Missing Drive file metadata.');
  }
  if (typeof content !== 'string') {
    throw new Error('Drive file content must be a string.');
  }
  if (typeof boundary !== 'string' || boundary.length < 8 || /[\r\n]/.test(boundary)) {
    throw new Error('Invalid multipart boundary.');
  }
  if (content.includes(boundary)) {
    throw new Error('Upload content contains multipart boundary.');
  }
  const metaJson = JSON.stringify(metadata);
  return [
    `--${boundary}`,
    'Content-Type: application/json; charset=UTF-8',
    '',
    metaJson,
    `--${boundary}`,
    'Content-Type: text/plain; charset=UTF-8',
    '',
    content,
    `--${boundary}--`,
    '',
  ].join('\r\n');
}

/** Return whether a build-time Google OAuth Client ID was baked into this HTML file. */
export function hasBuildTimeClientId() {
  return Boolean(getBuildTimeClientId());
}

/** Load user-configured Google OAuth Client ID from localStorage (non-secret). */
export function loadStoredClientId() {
  try {
    const raw = globalThis.localStorage?.getItem(CLIENT_ID_STORAGE_KEY);
    if (!raw) return '';
    return validateClientId(raw);
  } catch {
    return '';
  }
}

/** Save user-configured Google OAuth Client ID in localStorage (non-secret). */
export function saveStoredClientId(raw) {
  const valid = validateClientId(raw);
  try {
    globalThis.localStorage?.setItem(CLIENT_ID_STORAGE_KEY, valid);
  } catch {
    // Ignore storage errors
  }
  return valid;
}

/** Clear user-configured Google OAuth Client ID from localStorage. */
export function clearStoredClientId() {
  try {
    globalThis.localStorage?.removeItem(CLIENT_ID_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

/** Return the active Google OAuth Client ID (stored override, otherwise build-time default). */
export function getConfiguredClientId() {
  const stored = loadStoredClientId();
  if (stored) return stored;
  const built = getBuildTimeClientId();
  if (!built) return '';
  try {
    return validateClientId(built);
  } catch {
    return '';
  }
}

/** Return the exact OAuth redirect URI for this page (origin + pathname). */
export function getRedirectUri() {
  const loc = globalThis.location;
  if (!loc) return '';
  return `${loc.origin}${loc.pathname}`;
}

/** Load last-used Drive vault file metadata ({ id, name }) from localStorage (non-secret). */
export function loadLastDriveFile() {
  try {
    const raw = globalThis.localStorage?.getItem(LAST_FILE_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return null;
    const id = validateDriveFileId(parsed.id);
    const name = sanitizeFilename(parsed.name, 'vault.privado.txt');
    return { id, name };
  } catch {
    return null;
  }
}

/** Save last-used Drive vault file metadata ({ id, name }) to localStorage (non-secret). */
export function saveLastDriveFile({ id, name }) {
  const validId = validateDriveFileId(id);
  const safeName = sanitizeFilename(name, 'vault.privado.txt');
  const entry = { id: validId, name: safeName };
  try {
    globalThis.localStorage?.setItem(LAST_FILE_STORAGE_KEY, JSON.stringify(entry));
  } catch {
    // Ignore storage errors
  }
  return entry;
}

/** Clear last-used Drive vault file metadata from localStorage. */
export function clearLastDriveFile() {
  try {
    globalThis.localStorage?.removeItem(LAST_FILE_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

/** Return true if an in-memory Google Drive access token is currently valid. */
export function isDriveConnected() {
  return Boolean(accessToken && Date.now() < tokenExpiresAt - 15000);
}

/** Clear the in-memory Google Drive access token immediately. */
export function clearDriveSession() {
  accessToken = null;
  tokenExpiresAt = 0;
}

/** Clear and best-effort revoke the active Google Drive OAuth token. */
export async function revokeDriveToken() {
  const token = accessToken;
  clearDriveSession();
  if (!token) return;
  try {
    await fetch(OAUTH_REVOKE_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ token }).toString(),
    });
  } catch {
    // Best-effort revocation; local session is already cleared.
  }
}

/** Initiate Google OAuth 2.0 browser redirect flow with CSRF state validation. */
export function startDriveAuth({ clientId, intent = 'list', fileId = null }) {
  if (!globalThis.isSecureContext) {
    throw new Error('Google Drive requires a secure context (https:// or http://localhost).');
  }
  const validClientId = validateClientId(clientId);
  const validFileId = fileId ? validateDriveFileId(fileId) : null;
  const safeIntent = intent === 'open' ? 'open' : 'list';
  const state = toBase64Url(randomBytes(32));

  try {
    globalThis.sessionStorage?.setItem(
      OAUTH_STATE_SESSION_KEY,
      JSON.stringify({
        state,
        intent: safeIntent,
        fileId: validFileId,
        createdAt: Date.now(),
      })
    );
  } catch {
    throw new Error('Session storage is required for OAuth security verification.');
  }

  const params = new URLSearchParams({
    client_id: validClientId,
    redirect_uri: getRedirectUri(),
    response_type: 'token',
    scope: DRIVE_SCOPE,
    state,
    include_granted_scopes: 'false',
    prompt: 'select_account',
  });

  globalThis.location.assign(`${OAUTH_AUTH_URL}?${params.toString()}`);
}

/** Consume and validate Google OAuth 2.0 callback hash parameters, if present. */
export function consumeDriveAuthCallback() {
  const loc = globalThis.location;
  if (!loc) return { handled: false };
  const parsed = parseOAuthHashParams(loc.hash);
  if (!parsed) return { handled: false };

  // Scrub URL fragment immediately so the access token never lingers in browser history.
  try {
    globalThis.history?.replaceState(null, '', `${loc.pathname}${loc.search}`);
  } catch {
    // Ignore history API errors
  }

  let stored = null;
  try {
    const raw = globalThis.sessionStorage?.getItem(OAUTH_STATE_SESSION_KEY);
    globalThis.sessionStorage?.removeItem(OAUTH_STATE_SESSION_KEY);
    if (raw) stored = JSON.parse(raw);
  } catch {
    stored = null;
  }

  if (parsed.error) {
    const msg = parsed.error === 'access_denied'
      ? 'Google Drive sign-in was cancelled or denied.'
      : `Google Drive sign-in failed (${parsed.errorDescription || parsed.error}).`;
    return { handled: true, ok: false, error: msg };
  }

  if (
    !stored ||
    typeof stored.state !== 'string' ||
    typeof stored.createdAt !== 'number' ||
    Date.now() - stored.createdAt > OAUTH_STATE_MAX_AGE_MS ||
    stored.state !== parsed.state
  ) {
    return {
      handled: true,
      ok: false,
      error: 'Google Drive sign-in failed security verification (invalid or expired state). Please try again.',
    };
  }

  if (!parsed.accessToken || parsed.tokenType.toLowerCase() !== 'bearer') {
    return {
      handled: true,
      ok: false,
      error: 'Google Drive did not return a valid Bearer access token.',
    };
  }

  const rawExpires = Number(parsed.expiresIn);
  const expiresSec = Number.isFinite(rawExpires) && rawExpires >= 60 && rawExpires <= 86400
    ? rawExpires
    : 3600;

  accessToken = parsed.accessToken;
  tokenExpiresAt = Date.now() + expiresSec * 1000;

  let fileId = null;
  if (stored.fileId) {
    try {
      fileId = validateDriveFileId(stored.fileId);
    } catch {
      fileId = null;
    }
  }

  return {
    handled: true,
    ok: true,
    intent: stored.intent === 'open' ? 'open' : 'list',
    fileId,
  };
}

async function driveFetch(url, options = {}) {
  if (!isDriveConnected()) {
    const err = new Error('Google Drive session expired. Please reconnect.');
    err.code = 'DRIVE_AUTH_EXPIRED';
    throw err;
  }
  const headers = new Headers(options.headers || {});
  headers.set('Authorization', `Bearer ${accessToken}`);
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401) {
    clearDriveSession();
    const err = new Error('Google Drive session expired. Please reconnect.');
    err.code = 'DRIVE_AUTH_EXPIRED';
    throw err;
  }
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const json = await res.json();
      if (json?.error?.message) {
        detail = json.error.message;
      }
    } catch {
      // Ignore JSON parse errors on error body
    }
    throw new Error(`Google Drive request failed: ${detail}`);
  }
  return res;
}

/** List non-trashed vault files visible to Privado under the least-privilege drive.file scope. */
export async function listDriveVaultFiles() {
  const params = new URLSearchParams({
    q: "trashed = false and mimeType != 'application/vnd.google-apps.folder'",
    fields: 'files(id,name,modifiedTime,size)',
    orderBy: 'modifiedTime desc',
    pageSize: '30',
  });
  const res = await driveFetch(`${DRIVE_FILES_API}?${params.toString()}`);
  const data = await res.json();
  const files = Array.isArray(data?.files) ? data.files : [];
  const valid = [];
  for (const item of files) {
    if (!item || typeof item !== 'object') continue;
    try {
      const id = validateDriveFileId(item.id);
      valid.push({
        id,
        name: sanitizeFilename(item.name, 'vault.privado.txt'),
        modifiedTime: typeof item.modifiedTime === 'string' ? item.modifiedTime : '',
        size: Number(item.size) || 0,
      });
    } catch {
      // Skip unexpected malformed entries
    }
  }
  return valid;
}

/** Download a UTF-8 encrypted vault file from Google Drive with strict size enforcement. */
export async function downloadDriveFile(fileId) {
  const validId = validateDriveFileId(fileId);
  const metaParams = new URLSearchParams({ fields: 'id,name,modifiedTime,size' });
  const metaRes = await driveFetch(
    `${DRIVE_FILES_API}/${encodeURIComponent(validId)}?${metaParams.toString()}`
  );
  const meta = await metaRes.json();
  const size = Number(meta?.size);
  if (Number.isFinite(size) && size > MAX_ENCRYPTED_TEXT_BYTES) {
    throw new Error(`File exceeds maximum allowed size (${Math.round(MAX_ENCRYPTED_TEXT_BYTES / (1024 * 1024))} MiB).`);
  }

  const mediaRes = await driveFetch(
    `${DRIVE_FILES_API}/${encodeURIComponent(validId)}?alt=media`
  );
  const buf = await mediaRes.arrayBuffer();
  if (buf.byteLength > MAX_ENCRYPTED_TEXT_BYTES) {
    throw new Error(`File exceeds maximum allowed size (${Math.round(MAX_ENCRYPTED_TEXT_BYTES / (1024 * 1024))} MiB).`);
  }
  const content = decodeUtf8Strict(new Uint8Array(buf));
  return {
    id: validId,
    name: sanitizeFilename(meta?.name, 'vault.privado.txt'),
    modifiedTime: typeof meta?.modifiedTime === 'string' ? meta.modifiedTime : '',
    content,
  };
}

/** Create or update an encrypted vault file in Google Drive using multipart upload. */
export async function saveDriveFile({ fileId = null, name, content }) {
  const safeName = makeEncryptedFilename(name);
  const boundary = `privado_${toBase64Url(randomBytes(16))}`;
  const metadata = {
    name: safeName,
    mimeType: 'text/plain',
  };
  const body = buildMultipartBody({ metadata, content, boundary });
  const uploadParams = new URLSearchParams({
    uploadType: 'multipart',
    fields: 'id,name,modifiedTime',
  });

  const isUpdate = Boolean(fileId);
  const url = isUpdate
    ? `${DRIVE_UPLOAD_API}/${encodeURIComponent(validateDriveFileId(fileId))}?${uploadParams.toString()}`
    : `${DRIVE_UPLOAD_API}?${uploadParams.toString()}`;

  const res = await driveFetch(url, {
    method: isUpdate ? 'PATCH' : 'POST',
    headers: {
      'Content-Type': `multipart/related; boundary=${boundary}`,
    },
    body,
  });
  const data = await res.json();
  const savedId = validateDriveFileId(data?.id);
  return {
    id: savedId,
    name: sanitizeFilename(data?.name, safeName),
    modifiedTime: typeof data?.modifiedTime === 'string' ? data.modifiedTime : '',
  };
}
