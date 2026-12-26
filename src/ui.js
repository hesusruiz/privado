import {
  DEFAULT_ARGON2,
  encryptText,
  generateRecoveryKey,
  reencryptWithVaultSession,
  unlockWithPassword,
  unlockWithPrf,
  zeroize,
} from './crypto.js';
import {
  LEGACY_VERSION,
  MAX_ENCRYPTED_TEXT_BYTES,
  MAX_PLAINTEXT_BYTES,
  encodeUtf8,
  fromBase64Url,
  makeDecryptedFilename,
  makeEncryptedFilename,
  parsePrivadoFile,
  sanitizeFilename,
  toBase64Url,
} from './format.js';
import {
  clearLastDriveFile,
  clearStoredClientId,
  consumeDriveAuthCallback,
  downloadDriveFile,
  getConfiguredClientId,
  getRedirectUri,
  hasBuildTimeClientId,
  isDriveConnected,
  listDriveVaultFiles,
  loadLastDriveFile,
  loadStoredClientId,
  revokeDriveToken,
  saveDriveFile,
  saveLastDriveFile,
  saveStoredClientId,
  startDriveAuth,
} from './gdrive.js';
import {
  checkEnvironment,
  evaluateYubiKeyPrf,
  formatWebAuthnError,
  loadStoredPasskeys,
  registerYubiKeyPasskey,
  removeStoredPasskey,
  saveStoredPasskey,
} from './webauthn.js';

const MIN_PASSWORD_LEN = 12;
const DISCOVER_OPTION = '__discover__';
const IDLE_LOCK_MS = 10 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 60 * 1000;

const $ = (id) => document.getElementById(id);

const state = {
  env: { supported: true, reason: '', prfHint: 'unknown' },
  activeView: 'vault', // 'welcome' | 'vault' | 'setup'
  vaultState: 'load', // 'load' | 'unlock' | 'editor'
  setupStep: 1, // 1 | 2
  parsedRecord: null,
  vaultSession: null,
  sourceKind: 'local', // 'local' | 'gdrive' | 'paste'
  driveFileId: null,
  decSourceFilename: 'vault.privado.txt',
  encSourceFilename: 'vault.privado.txt',
  busy: false,
  idleTimerId: null,
  clipboardTimerId: null,
};

function setBanner(el, kind, message) {
  if (!message) {
    el.hidden = true;
    el.textContent = '';
    el.className = 'banner';
    return;
  }
  el.hidden = false;
  el.className = `banner banner-${kind}`;
  el.textContent = message;
}

function showView(view) {
  state.activeView = view;
  $('view-welcome').hidden = view !== 'welcome';
  $('view-vault').hidden = view !== 'vault';
  $('view-setup').hidden = view !== 'setup';
  $('nav-vault').setAttribute('aria-selected', view === 'vault' ? 'true' : 'false');
  $('nav-setup').setAttribute('aria-selected', view === 'setup' ? 'true' : 'false');
}

function showVaultState(nextState) {
  state.vaultState = nextState;
  $('vault-state-load').hidden = nextState !== 'load';
  $('vault-state-unlock').hidden = nextState !== 'unlock';
  $('vault-state-editor').hidden = nextState !== 'editor';
}

function setSetupStep(step) {
  state.setupStep = step;
  $('setup-step-1').hidden = step !== 1;
  $('setup-step-2').hidden = step !== 2;

  const ind1 = $('step-indicator-1');
  const ind2 = $('step-indicator-2');
  ind1.classList.toggle('is-active', step === 1);
  ind1.classList.toggle('is-done', step === 2);
  ind2.classList.toggle('is-active', step === 2);
  ind2.classList.remove('is-done');
}

function formatRecordSummary(record) {
  const mib = Math.round(record.argon2Params.m / 1024);
  const credShort = toBase64Url(record.prfCredId).slice(0, 10);
  const verLabel = record.version === LEGACY_VERSION ? 'Legacy Privado v1' : `Privado v${record.version}`;
  return `${verLabel} · Argon2id ${mib} MiB (t=${record.argon2Params.t}, p=${record.argon2Params.p}) · YubiKey ${credShort}…`;
}

function formatSourceLabel(kind) {
  if (kind === 'gdrive') return 'Google Drive';
  if (kind === 'paste') return 'Pasted text';
  return 'Local file';
}

function formatModifiedDate(iso) {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '';
  }
}

function hasSensitiveState() {
  return Boolean(
    state.vaultSession ||
      $('dec-plaintext').value ||
      $('dec-password').value ||
      $('enc-plaintext').value ||
      $('enc-password').value ||
      $('enc-password-confirm').value ||
      !$('enc-gen-key-box').hidden
  );
}

function clearIdleTimer() {
  if (state.idleTimerId !== null) {
    clearTimeout(state.idleTimerId);
    state.idleTimerId = null;
  }
}

function resetIdleTimer() {
  clearIdleTimer();
  if (!hasSensitiveState()) return;
  state.idleTimerId = setTimeout(() => {
    state.idleTimerId = null;
    lockAllSensitiveState('Auto-locked after 10 minutes of inactivity.');
  }, IDLE_LOCK_MS);
}

function clearClipboardTimer() {
  if (state.clipboardTimerId !== null) {
    clearTimeout(state.clipboardTimerId);
    state.clipboardTimerId = null;
  }
}

function scheduleClipboardClear() {
  clearClipboardTimer();
  state.clipboardTimerId = setTimeout(() => {
    state.clipboardTimerId = null;
    try {
      const p = navigator.clipboard?.writeText('');
      if (p && typeof p.catch === 'function') {
        p.catch(() => {});
      }
    } catch {
      // Ignore focus/permission errors when clearing clipboard in background
    }
  }, CLIPBOARD_CLEAR_MS);
}

function dismissGeneratedRecoveryKey() {
  $('enc-gen-key-value').textContent = '';
  $('enc-gen-key-box').hidden = true;
  $('enc-key-saved-confirm').checked = false;
}

function clearSessionUi() {
  state.vaultSession = null;
  $('dec-session-pill').textContent = '';
  $('dec-save-section').hidden = true;
  $('dec-saved-output').value = '';
  $('dec-saved-output-wrap').hidden = true;
  $('editor-more-details').open = false;
}

function resetLoadedVault({ clearPaste = true } = {}) {
  clearSessionUi();
  state.parsedRecord = null;
  state.driveFileId = null;
  state.sourceKind = 'local';
  state.decSourceFilename = 'vault.privado.txt';
  $('dec-plaintext').value = '';
  $('dec-password').value = '';
  $('unlock-emergency-details').open = false;
  if (clearPaste) {
    $('dec-ciphertext').value = '';
    $('dec-parse-status').hidden = true;
    $('dec-parse-status').textContent = '';
    $('dec-paste-continue-btn').disabled = true;
  }
  $('dec-file-label').textContent = 'Drop a .privado.txt file here';
  updateButtons();
}

function lockAllSensitiveState(reasonMessage) {
  clearIdleTimer();
  resetLoadedVault({ clearPaste: true });
  revokeDriveToken();
  updateDriveUi();
  $('drive-list-wrap').hidden = true;
  $('enc-plaintext').value = '';
  $('enc-password').value = '';
  $('enc-password-confirm').value = '';
  $('enc-output').value = '';
  $('enc-result-card').hidden = true;
  $('enc-file-label').textContent = 'Drop a UTF-8 text file here, choose a file, or type below.';
  dismissGeneratedRecoveryKey();
  setSetupStep(1);
  showView('vault');
  showVaultState('load');
  setBanner($('dec-load-status'), 'warn', reasonMessage);
  setBanner($('dec-status'), '', '');
  setBanner($('dec-editor-status'), '', '');
  setBanner($('enc-status'), '', '');
  setBanner($('setup-step1-status'), '', '');
}

function updateDriveUi() {
  const connected = isDriveConnected();
  const clientId = getConfiguredClientId();
  const lastFile = loadLastDriveFile();

  $('drive-bar').hidden = !connected;

  $('drive-unconfigured-hint').hidden = Boolean(clientId);
  $('drive-quick-wrap').hidden = !(lastFile && clientId);
  $('drive-default-wrap').hidden = Boolean(lastFile && clientId);
  $('drive-open-btn').disabled = state.busy || !clientId;
  $('drive-quick-open-btn').disabled = state.busy || !clientId;
  $('drive-browse-btn').disabled = state.busy || !clientId;

  if (lastFile) {
    $('drive-quick-open-btn').textContent = `Open "${lastFile.name}" from Drive`;
  }

  // Editor & Setup Step 2 Drive save buttons
  const editorSaveDrive = $('dec-save-drive-btn');
  const editorSaveDriveNew = $('dec-save-drive-new-btn');
  editorSaveDrive.hidden = !connected;
  editorSaveDrive.textContent = state.driveFileId ? 'Save to Google Drive' : 'Upload to Google Drive';
  editorSaveDriveNew.hidden = !(connected && state.driveFileId);
  $('enc-save-drive-btn').hidden = !connected;

  const stored = loadStoredClientId();
  $('drive-client-clear-btn').disabled = !stored;
  $('drive-client-id-hint').textContent = stored
    ? 'Using Client ID saved in this browser (non-secret).'
    : hasBuildTimeClientId()
      ? 'Using the build-time Client ID baked into this file.'
      : 'Not configured yet. Stored locally in this browser (non-secret).';
}

function updateButtons() {
  const readyUnlock = Boolean(state.parsedRecord) && !state.busy;
  $('dec-password-btn').disabled = !readyUnlock;
  $('dec-yubikey-btn').disabled = !readyUnlock || !state.env.supported;
  $('dec-save-encrypted-btn').disabled = state.busy || !state.vaultSession;
  $('dec-save-drive-btn').disabled = state.busy || !state.vaultSession || !isDriveConnected();
  $('dec-save-drive-new-btn').disabled = state.busy || !state.vaultSession || !isDriveConnected();
  $('enc-submit-btn').disabled = state.busy || !state.env.supported;
  $('enc-register-btn').disabled = state.busy || !state.env.supported;
  $('enc-save-drive-btn').disabled = state.busy || !isDriveConnected() || !$('enc-output').value;
  $('drive-open-btn').disabled = state.busy || !getConfiguredClientId();
  $('drive-quick-open-btn').disabled = state.busy || !getConfiguredClientId();
  $('drive-browse-btn').disabled = state.busy || !getConfiguredClientId();
}

function setBusy(busy) {
  state.busy = busy;
  updateButtons();
}

function refreshPasskeySelect(selectedIdB64 = null) {
  const select = $('enc-passkey-select');
  const passkeys = loadStoredPasskeys();
  select.replaceChildren();

  for (const pk of passkeys) {
    const opt = document.createElement('option');
    opt.value = pk.idB64;
    const shortId = pk.idB64.slice(0, 10);
    opt.textContent = `${pk.label} (${shortId}…)`;
    select.appendChild(opt);
  }

  const discoverOpt = document.createElement('option');
  discoverOpt.value = DISCOVER_OPTION;
  discoverOpt.textContent = 'Discover existing passkey on YubiKey (no saved ID)';
  select.appendChild(discoverOpt);

  if (selectedIdB64 && passkeys.some((p) => p.idB64 === selectedIdB64)) {
    select.value = selectedIdB64;
  } else if (passkeys.length > 0) {
    select.value = passkeys[0].idB64;
  } else {
    select.value = DISCOVER_OPTION;
  }

  updateForgetButton();
}

function updateForgetButton() {
  const val = $('enc-passkey-select').value;
  $('enc-forget-btn').hidden = !val || val === DISCOVER_OPTION;
}

function updatePasteStatus() {
  const raw = $('dec-ciphertext').value;
  const pill = $('dec-parse-status');
  const continueBtn = $('dec-paste-continue-btn');
  if (!raw.trim()) {
    pill.hidden = true;
    pill.textContent = '';
    continueBtn.disabled = true;
    return;
  }
  try {
    const record = parsePrivadoFile(raw);
    pill.hidden = false;
    pill.textContent = `Valid: ${formatRecordSummary(record)}`;
    continueBtn.disabled = false;
  } catch (err) {
    pill.hidden = false;
    pill.textContent = `Format error: ${err.message}`;
    continueBtn.disabled = true;
  }
}

function loadRecordIntoUnlock({ record, filename, sourceKind, driveFileId = null }) {
  clearSessionUi();
  state.parsedRecord = record;
  state.decSourceFilename = sanitizeFilename(filename, 'vault.privado.txt');
  state.sourceKind = sourceKind;
  state.driveFileId = driveFileId;

  $('unlock-filename').textContent = state.decSourceFilename;
  $('unlock-source-badge').textContent = formatSourceLabel(sourceKind);
  $('unlock-meta-badge').textContent = formatRecordSummary(record);
  $('dec-password').value = '';
  $('unlock-emergency-details').open = false;
  setBanner($('dec-status'), '', '');
  setBanner($('dec-load-status'), '', '');

  showView('vault');
  showVaultState('unlock');
  updateButtons();
}

function showUnlockedResult(plaintext, vaultSession) {
  $('dec-plaintext').value = plaintext;
  $('editor-filename').textContent = state.decSourceFilename;
  $('dec-saved-output').value = '';
  $('dec-saved-output-wrap').hidden = true;
  $('editor-more-details').open = false;

  const pill = $('dec-session-pill');
  if (vaultSession) {
    state.vaultSession = vaultSession;
    pill.textContent =
      'v2 session · instant save preserves YubiKey & recovery key · auto-locks after 10 min idle';
    $('dec-save-filename').value = makeEncryptedFilename(state.decSourceFilename);
    $('dec-save-section').hidden = false;
  } else {
    state.vaultSession = null;
    pill.textContent =
      'Legacy v1 file · use "Rotate keys / New vault" under More actions to migrate to v2';
    $('dec-save-section').hidden = true;
  }

  updateDriveUi();
  updateButtons();
  showVaultState('editor');
  resetIdleTimer();
}

async function readTextFile(file, maxBytes) {
  if (!file) throw new Error('No file selected');
  if (file.size > maxBytes) {
    throw new Error(`File is too large (max ${Math.round(maxBytes / (1024 * 1024))} MiB).`);
  }
  const buf = await file.arrayBuffer();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  return decoder.decode(buf);
}

function triggerTextDownload(filename, content) {
  const safeName = sanitizeFilename(filename, 'vault.txt');
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = safeName;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(text, statusEl, sensitive = false) {
  try {
    await navigator.clipboard.writeText(text);
    if (sensitive) {
      scheduleClipboardClear();
      setBanner(statusEl, 'ok', 'Copied to clipboard (best-effort auto-clear in 60 seconds).');
    } else {
      setBanner(statusEl, 'ok', 'Copied to clipboard.');
    }
  } catch {
    setBanner(statusEl, 'warn', 'Clipboard access was blocked; please copy manually.');
  }
}

function wireDropzone(dropzoneEl, fileInputEl, chooseBtn, onFileLoaded) {
  chooseBtn.addEventListener('click', () => fileInputEl.click());
  fileInputEl.addEventListener('change', async () => {
    const file = fileInputEl.files?.[0];
    fileInputEl.value = '';
    if (file) await onFileLoaded(file);
  });

  dropzoneEl.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzoneEl.classList.add('is-dragover');
  });
  dropzoneEl.addEventListener('dragleave', () => {
    dropzoneEl.classList.remove('is-dragover');
  });
  dropzoneEl.addEventListener('drop', async (e) => {
    e.preventDefault();
    dropzoneEl.classList.remove('is-dragover');
    const file = e.dataTransfer?.files?.[0];
    if (file) await onFileLoaded(file);
  });
}

/* ---------------- Google Drive ---------------- */

function renderDriveFileList(files) {
  const listEl = $('drive-file-list');
  const emptyEl = $('drive-empty-note');
  listEl.replaceChildren();

  if (!files || files.length === 0) {
    emptyEl.hidden = false;
    return;
  }
  emptyEl.hidden = true;

  for (const file of files) {
    const row = document.createElement('div');
    row.className = 'drive-file-row';

    const info = document.createElement('div');
    info.className = 'drive-file-info';

    const nameEl = document.createElement('div');
    nameEl.className = 'drive-file-name';
    nameEl.textContent = file.name;

    const metaEl = document.createElement('div');
    metaEl.className = 'drive-file-meta';
    const dateStr = formatModifiedDate(file.modifiedTime);
    const sizeStr = file.size > 0 ? `${(file.size / 1024).toFixed(1)} KiB` : '';
    metaEl.textContent = [dateStr, sizeStr].filter(Boolean).join(' · ');

    info.appendChild(nameEl);
    if (metaEl.textContent) info.appendChild(metaEl);

    const openBtn = document.createElement('button');
    openBtn.type = 'button';
    openBtn.className = 'btn btn-sm btn-primary';
    openBtn.textContent = 'Open';
    openBtn.addEventListener('click', () => handleOpenDriveFile(file.id));

    row.appendChild(info);
    row.appendChild(openBtn);
    listEl.appendChild(row);
  }
}

async function handleBrowseDriveFiles() {
  const statusEl = $('dec-load-status');
  const clientId = getConfiguredClientId();
  if (!clientId) {
    $('drive-settings-details').open = true;
    setBanner(statusEl, 'warn', 'Configure your Google OAuth Client ID first.');
    return;
  }
  if (!isDriveConnected()) {
    try {
      startDriveAuth({ clientId, intent: 'list' });
    } catch (err) {
      setBanner(statusEl, 'err', err.message || 'Could not start Google Drive sign-in.');
    }
    return;
  }

  setBusy(true);
  setBanner(statusEl, 'warn', 'Loading vault files from Google Drive…');
  try {
    const files = await listDriveVaultFiles();
    renderDriveFileList(files);
    $('drive-list-wrap').hidden = false;
    setBanner(statusEl, '', '');
  } catch (err) {
    if (err?.code === 'DRIVE_AUTH_EXPIRED') {
      updateDriveUi();
      setBanner(statusEl, 'warn', 'Google Drive session expired. Click Browse Drive files to reconnect.');
    } else {
      setBanner(statusEl, 'err', err.message || 'Failed to list Google Drive files.');
    }
  } finally {
    setBusy(false);
  }
}

async function handleOpenDriveFile(fileId) {
  const statusEl = $('dec-load-status');
  const clientId = getConfiguredClientId();
  if (!clientId) {
    $('drive-settings-details').open = true;
    setBanner(statusEl, 'warn', 'Configure your Google OAuth Client ID first.');
    return;
  }
  if (!isDriveConnected()) {
    try {
      startDriveAuth({ clientId, intent: 'open', fileId });
    } catch (err) {
      setBanner(statusEl, 'err', err.message || 'Could not start Google Drive sign-in.');
    }
    return;
  }

  setBusy(true);
  setBanner(statusEl, 'warn', 'Downloading vault file from Google Drive…');
  try {
    const file = await downloadDriveFile(fileId);
    const record = parsePrivadoFile(file.content);
    saveLastDriveFile({ id: file.id, name: file.name });
    updateDriveUi();
    $('drive-list-wrap').hidden = true;
    loadRecordIntoUnlock({
      record,
      filename: file.name,
      sourceKind: 'gdrive',
      driveFileId: file.id,
    });
  } catch (err) {
    if (err?.code === 'DRIVE_AUTH_EXPIRED') {
      updateDriveUi();
      setBanner(statusEl, 'warn', 'Google Drive session expired. Please reconnect.');
    } else {
      setBanner(statusEl, 'err', err.message || 'Could not open Google Drive file.');
    }
  } finally {
    setBusy(false);
  }
}

/* ---------------- Unlock & Edit ---------------- */

async function handleDecryptWithYubiKey() {
  const statusEl = $('dec-status');
  if (!state.parsedRecord) {
    setBanner(statusEl, 'err', 'Load a valid Privado encrypted file first.');
    return;
  }
  if (!state.env.supported) {
    setBanner(statusEl, 'err', state.env.reason);
    return;
  }

  let prfResult = null;
  setBusy(true);
  clearSessionUi();
  $('dec-plaintext').value = '';

  try {
    setBanner(statusEl, 'warn', 'Enter your FIDO2 PIN and touch your YubiKey when prompted…');
    prfResult = await evaluateYubiKeyPrf({
      credentialIdBytes: state.parsedRecord.prfCredId,
      prfSalt: state.parsedRecord.prfSalt,
    });
    const { plaintext, vaultSession } = await unlockWithPrf(
      state.parsedRecord,
      prfResult.prfRawBytes
    );
    showUnlockedResult(plaintext, vaultSession);
    setBanner($('dec-editor-status'), 'ok', 'Unlocked with YubiKey.');
  } catch (err) {
    if (err && err.name && err.name !== 'OperationError') {
      setBanner(statusEl, 'err', formatWebAuthnError(err));
    } else {
      setBanner(
        statusEl,
        'err',
        'YubiKey unlock failed. Ensure you used the matching YubiKey and that the file was not modified.'
      );
    }
  } finally {
    if (prfResult) zeroize(prfResult.prfRawBytes);
    setBusy(false);
  }
}

async function handleDecryptWithPassword() {
  const statusEl = $('dec-status');
  if (!state.parsedRecord) {
    setBanner(statusEl, 'err', 'Load a valid Privado encrypted file first.');
    return;
  }
  const password = $('dec-password').value;
  if (!password) {
    setBanner(statusEl, 'err', 'Please enter a recovery key or passphrase.');
    return;
  }

  setBusy(true);
  clearSessionUi();
  $('dec-plaintext').value = '';

  try {
    setBanner(statusEl, 'warn', 'Deriving recovery key with Argon2id…');
    const { plaintext, vaultSession } = await unlockWithPassword(
      state.parsedRecord,
      password,
      (progress) => {
        const pct = Math.min(100, Math.round(progress * 100));
        setBanner(statusEl, 'warn', `Deriving recovery key with Argon2id… ${pct}%`);
      }
    );
    $('dec-password').value = '';
    showUnlockedResult(plaintext, vaultSession);
    setBanner($('dec-editor-status'), 'ok', 'Unlocked with offline recovery key / passphrase.');
  } catch {
    setBanner(
      statusEl,
      'err',
      'Unlock failed. Check your recovery key / passphrase or verify the file was not modified.'
    );
  } finally {
    setBusy(false);
  }
}

async function handleSaveLocalEncrypted() {
  const statusEl = $('dec-editor-status');
  if (!state.vaultSession) {
    setBanner(statusEl, 'err', 'Unlock a Privado v2 file first to save updates.');
    return;
  }

  const plaintext = $('dec-plaintext').value;
  const outName = makeEncryptedFilename($('dec-save-filename').value || state.decSourceFilename);

  setBusy(true);
  try {
    const { serialized, record } = await reencryptWithVaultSession({
      plaintext,
      vaultSession: state.vaultSession,
    });
    state.parsedRecord = record;
    state.decSourceFilename = outName;
    $('editor-filename').textContent = outName;
    $('dec-save-filename').value = outName;
    $('dec-saved-output').value = serialized;
    $('dec-saved-output-wrap').hidden = false;
    triggerTextDownload(outName, serialized);
    setBanner(
      statusEl,
      'ok',
      `Downloaded "${outName}" with a fresh payload key, salt, nonce, and 4 KiB padding.`
    );
    resetIdleTimer();
  } catch (err) {
    setBanner(statusEl, 'err', err?.message || 'Failed to save encrypted file.');
  } finally {
    setBusy(false);
  }
}

async function handleSaveDriveEncrypted(asNewCopy = false) {
  const statusEl = $('dec-editor-status');
  if (!state.vaultSession) {
    setBanner(statusEl, 'err', 'Unlock a Privado v2 file first to save updates.');
    return;
  }
  if (!isDriveConnected()) {
    updateDriveUi();
    setBanner(
      statusEl,
      'warn',
      'Google Drive session is not active or expired. Click "Download .privado.txt" first so you do not lose your edits, then reconnect Drive.'
    );
    return;
  }

  const plaintext = $('dec-plaintext').value;
  const outName = makeEncryptedFilename($('dec-save-filename').value || state.decSourceFilename);
  const targetId = asNewCopy ? null : state.driveFileId;

  setBusy(true);
  setBanner(statusEl, 'warn', 'Encrypting and saving to Google Drive…');
  try {
    const { serialized, record } = await reencryptWithVaultSession({
      plaintext,
      vaultSession: state.vaultSession,
    });
    const saved = await saveDriveFile({
      fileId: targetId,
      name: outName,
      content: serialized,
    });
    state.parsedRecord = record;
    state.driveFileId = saved.id;
    state.sourceKind = 'gdrive';
    state.decSourceFilename = saved.name;
    saveLastDriveFile({ id: saved.id, name: saved.name });
    $('editor-filename').textContent = saved.name;
    $('dec-save-filename').value = saved.name;
    $('dec-saved-output').value = serialized;
    $('dec-saved-output-wrap').hidden = false;
    updateDriveUi();
    setBanner(
      statusEl,
      'ok',
      `Saved "${saved.name}" to Google Drive with a fresh payload key, salt, nonce, and 4 KiB padding.`
    );
    resetIdleTimer();
  } catch (err) {
    if (err?.code === 'DRIVE_AUTH_EXPIRED') {
      updateDriveUi();
      setBanner(
        statusEl,
        'warn',
        'Google Drive session expired before uploading. Click "Download .privado.txt" to keep your edits safely, then reconnect Drive.'
      );
    } else {
      setBanner(statusEl, 'err', err?.message || 'Failed to save to Google Drive.');
    }
  } finally {
    setBusy(false);
  }
}

/* ---------------- Setup & New Vault Wizard ---------------- */

function getSelectedRecoverySecret() {
  if (!$('enc-gen-key-box').hidden && $('enc-gen-key-value').textContent) {
    return {
      secret: $('enc-gen-key-value').textContent,
      kind: 'generated',
    };
  }
  return {
    secret: $('enc-password').value,
    kind: 'custom',
  };
}

function validateStep1() {
  const { secret, kind } = getSelectedRecoverySecret();
  if (kind === 'generated') {
    if (!$('enc-key-saved-confirm').checked) {
      return { ok: false, error: 'Confirm that you have stored the generated recovery key offline safely.' };
    }
    return { ok: true, kind, secret };
  }
  const confirm = $('enc-password-confirm').value;
  if (secret.length < MIN_PASSWORD_LEN) {
    return {
      ok: false,
      error: `Generate a 260-bit recovery key or enter a custom passphrase of at least ${MIN_PASSWORD_LEN} characters.`,
    };
  }
  if (secret !== confirm) {
    return { ok: false, error: 'Custom passphrase and confirmation do not match.' };
  }
  return { ok: true, kind, secret };
}

function handleSetupNext() {
  const statusEl = $('setup-step1-status');
  const check = validateStep1();
  if (!check.ok) {
    setBanner(statusEl, 'err', check.error);
    return;
  }
  setBanner(statusEl, '', '');

  const sel = $('enc-passkey-select');
  const pkLabel = sel.options[sel.selectedIndex]?.textContent || 'Discover on YubiKey';
  const recoveryLabel = check.kind === 'generated' ? '260-bit recovery key' : 'Custom passphrase';
  $('setup-summary-pill').textContent = `YubiKey: ${pkLabel} · Recovery: ${recoveryLabel}`;
  setSetupStep(2);
  resetIdleTimer();
}

async function handleRegisterPasskey() {
  const statusEl = $('setup-step1-status');
  if (!state.env.supported) {
    setBanner(statusEl, 'err', state.env.reason);
    return;
  }
  setBusy(true);
  setBanner(
    statusEl,
    'warn',
    'Follow your browser prompt, enter your FIDO2 PIN, and touch your YubiKey to register a passkey…'
  );
  try {
    const entry = await registerYubiKeyPasskey($('enc-new-label').value);
    saveStoredPasskey(entry);
    refreshPasskeySelect(entry.idB64);
    const note = entry.prfConfirmed
      ? 'Passkey registered with PRF confirmed.'
      : 'Passkey registered. (PRF support will be confirmed when encrypting.)';
    setBanner(statusEl, 'ok', `${note} Saved "${entry.label}".`);
  } catch (err) {
    setBanner(statusEl, 'err', formatWebAuthnError(err));
  } finally {
    setBusy(false);
  }
}

function handleGenerateRecoveryKey() {
  const key = generateRecoveryKey();
  $('enc-gen-key-value').textContent = key;
  $('enc-gen-key-box').hidden = false;
  $('enc-key-saved-confirm').checked = false;
  $('enc-password').value = '';
  $('enc-password-confirm').value = '';
  $('enc-custom-pw-details').open = false;
  setBanner(
    $('setup-step1-status'),
    'warn',
    'Generated a 260-bit recovery key. Store it offline safely and check the confirmation box to continue.'
  );
  resetIdleTimer();
}

async function handleEncryptNewVault() {
  const statusEl = $('enc-status');
  const resultCard = $('enc-result-card');
  if (!state.env.supported) {
    setBanner(statusEl, 'err', state.env.reason);
    return;
  }

  const check = validateStep1();
  if (!check.ok) {
    setSetupStep(1);
    setBanner($('setup-step1-status'), 'err', check.error);
    return;
  }

  const plaintext = $('enc-plaintext').value;
  const plaintextBytes = encodeUtf8(plaintext);
  const tooLarge = plaintextBytes.length > MAX_PLAINTEXT_BYTES;
  zeroize(plaintextBytes);
  if (tooLarge) {
    setBanner(statusEl, 'err', `Plaintext exceeds maximum size (${MAX_PLAINTEXT_BYTES} bytes).`);
    return;
  }

  const selected = $('enc-passkey-select').value;
  let credIdBytes = null;
  if (selected && selected !== DISCOVER_OPTION) {
    try {
      credIdBytes = fromBase64Url(selected);
    } catch {
      setBanner(statusEl, 'err', 'Selected passkey ID is invalid. Go back to Step 1 and re-select.');
      return;
    }
  }

  const prfSalt = new Uint8Array(32);
  globalThis.crypto.getRandomValues(prfSalt);

  let prfResult = null;
  setBusy(true);
  resultCard.hidden = true;
  $('enc-output').value = '';

  try {
    // IMPORTANT: Call WebAuthn immediately inside the user click gesture before Argon2id runs.
    setBanner(statusEl, 'warn', 'Step 1/2: Enter your FIDO2 PIN and touch your YubiKey…');
    prfResult = await evaluateYubiKeyPrf({
      credentialIdBytes: credIdBytes,
      prfSalt,
    });

    if (selected === DISCOVER_OPTION) {
      const discoveredIdB64 = toBase64Url(prfResult.credentialIdBytes);
      const existing = loadStoredPasskeys().find((p) => p.idB64 === discoveredIdB64);
      if (!existing) {
        saveStoredPasskey({
          idB64: discoveredIdB64,
          label: $('enc-new-label').value || 'Discovered YubiKey',
        });
      }
      refreshPasskeySelect(discoveredIdB64);
    }

    const mib = Math.round(DEFAULT_ARGON2.m / 1024);
    setBanner(statusEl, 'warn', `Step 2/2: Deriving offline recovery key with Argon2id (${mib} MiB)…`);
    const { serialized } = await encryptText({
      plaintext,
      password: check.secret,
      prfCredId: prfResult.credentialIdBytes,
      prfSalt,
      prfRawBytes: prfResult.prfRawBytes,
      argon2Params: DEFAULT_ARGON2,
      onArgon2Progress(progress) {
        const pct = Math.min(100, Math.round(progress * 100));
        setBanner(statusEl, 'warn', `Step 2/2: Deriving offline recovery key with Argon2id… ${pct}%`);
      },
    });

    $('enc-output').value = serialized;
    resultCard.hidden = false;
    $('enc-plaintext').value = '';
    $('enc-password').value = '';
    $('enc-password-confirm').value = '';
    dismissGeneratedRecoveryKey();
    updateDriveUi();
    setBanner(
      statusEl,
      'ok',
      'Vault encrypted (v2). Save it to Google Drive or download the .privado.txt file below.'
    );
    resetIdleTimer();
  } catch (err) {
    setBanner(statusEl, 'err', formatWebAuthnError(err));
  } finally {
    if (prfResult) zeroize(prfResult.prfRawBytes);
    zeroize(prfSalt);
    setBusy(false);
  }
}

async function handleSaveNewVaultToDrive() {
  const statusEl = $('enc-status');
  const content = $('enc-output').value;
  if (!content) return;
  if (!isDriveConnected()) {
    updateDriveUi();
    setBanner(statusEl, 'warn', 'Google Drive is not connected. Download the file locally or connect Drive on the Vault tab.');
    return;
  }

  const outName = makeEncryptedFilename($('enc-filename').value || state.encSourceFilename);
  setBusy(true);
  setBanner(statusEl, 'warn', 'Uploading encrypted vault to Google Drive…');
  try {
    const saved = await saveDriveFile({ fileId: null, name: outName, content });
    saveLastDriveFile({ id: saved.id, name: saved.name });
    updateDriveUi();
    setBanner(statusEl, 'ok', `Uploaded "${saved.name}" to Google Drive.`);
  } catch (err) {
    if (err?.code === 'DRIVE_AUTH_EXPIRED') {
      updateDriveUi();
      setBanner(statusEl, 'warn', 'Google Drive session expired. Please download the .privado.txt file locally.');
    } else {
      setBanner(statusEl, 'err', err?.message || 'Failed to upload to Google Drive.');
    }
  } finally {
    setBusy(false);
  }
}

/* ---------------- Init ---------------- */

async function init() {
  const originText = globalThis.location?.origin || 'unknown origin';
  $('origin-badge').textContent = originText;
  $('welcome-origin-inline').textContent = originText;
  $('enc-origin-inline').textContent = originText;
  $('drive-redirect-uri').value = getRedirectUri();
  $('drive-client-id-input').value = loadStoredClientId();

  state.env = await checkEnvironment();
  if (!state.env.supported) {
    setBanner($('env-banner'), 'err', state.env.reason);
  } else if (state.env.prfHint === 'unsupported') {
    setBanner(
      $('env-banner'),
      'warn',
      'This browser reported that WebAuthn PRF may not be supported. Recovery key unlock still works.'
    );
  }

  refreshPasskeySelect();
  updateDriveUi();
  setBusy(false);

  // Idle auto-lock listeners
  for (const evt of ['pointerdown', 'keydown', 'input']) {
    document.addEventListener(evt, () => resetIdleTimer(), { passive: true });
  }

  // Navigation
  $('nav-vault').addEventListener('click', () => {
    showView('vault');
    if (state.vaultState === 'editor' && state.vaultSession) {
      showVaultState('editor');
    } else if (state.parsedRecord) {
      showVaultState('unlock');
    } else {
      showVaultState('load');
    }
  });
  $('nav-setup').addEventListener('click', () => {
    showView('setup');
    setSetupStep(state.setupStep);
  });

  // Welcome screen
  $('welcome-open-btn').addEventListener('click', () => {
    showView('vault');
    showVaultState('load');
  });
  $('welcome-create-btn').addEventListener('click', () => {
    showView('setup');
    setSetupStep(1);
  });

  // Google Drive controls
  $('drive-disconnect-btn').addEventListener('click', async () => {
    await revokeDriveToken();
    updateDriveUi();
    $('drive-list-wrap').hidden = true;
    setBanner($('dec-load-status'), 'ok', 'Disconnected from Google Drive.');
  });
  $('drive-open-settings-btn').addEventListener('click', () => {
    $('drive-settings-details').open = true;
    $('drive-client-id-input').focus();
  });
  $('drive-client-save-btn').addEventListener('click', () => {
    try {
      const saved = saveStoredClientId($('drive-client-id-input').value);
      $('drive-client-id-input').value = saved;
      updateDriveUi();
      setBanner($('dec-load-status'), 'ok', 'Saved Google OAuth Client ID.');
    } catch (err) {
      setBanner($('dec-load-status'), 'err', err.message || 'Invalid Client ID.');
    }
  });
  $('drive-client-clear-btn').addEventListener('click', () => {
    clearStoredClientId();
    $('drive-client-id-input').value = '';
    updateDriveUi();
    setBanner($('dec-load-status'), 'ok', 'Cleared saved Google OAuth Client ID.');
  });
  $('drive-redirect-copy-btn').addEventListener('click', () =>
    copyText($('drive-redirect-uri').value, $('dec-load-status'), false)
  );
  $('drive-open-btn').addEventListener('click', handleBrowseDriveFiles);
  $('drive-browse-btn').addEventListener('click', handleBrowseDriveFiles);
  $('drive-refresh-btn').addEventListener('click', handleBrowseDriveFiles);
  $('drive-close-list-btn').addEventListener('click', () => {
    $('drive-list-wrap').hidden = true;
  });
  $('drive-quick-open-btn').addEventListener('click', () => {
    const last = loadLastDriveFile();
    if (last) {
      handleOpenDriveFile(last.id);
    } else {
      clearLastDriveFile();
      updateDriveUi();
      handleBrowseDriveFiles();
    }
  });

  // Load state: paste & local file
  $('dec-ciphertext').addEventListener('input', updatePasteStatus);
  $('dec-paste-continue-btn').addEventListener('click', () => {
    try {
      const record = parsePrivadoFile($('dec-ciphertext').value);
      loadRecordIntoUnlock({
        record,
        filename: 'pasted-vault.privado.txt',
        sourceKind: 'paste',
        driveFileId: null,
      });
    } catch (err) {
      setBanner($('dec-load-status'), 'err', err.message || 'Invalid encrypted file format.');
    }
  });
  $('dec-clear-input-btn').addEventListener('click', () => {
    $('dec-ciphertext').value = '';
    updatePasteStatus();
    setBanner($('dec-load-status'), '', '');
  });
  wireDropzone($('dec-dropzone'), $('dec-file-input'), $('dec-choose-btn'), async (file) => {
    try {
      const content = await readTextFile(file, MAX_ENCRYPTED_TEXT_BYTES);
      const record = parsePrivadoFile(content);
      const safeName = sanitizeFilename(file.name, 'vault.privado.txt');
      loadRecordIntoUnlock({
        record,
        filename: safeName,
        sourceKind: 'local',
        driveFileId: null,
      });
    } catch (err) {
      setBanner($('dec-load-status'), 'err', err.message || 'Could not read valid Privado file.');
    }
  });

  // Unlock state
  $('unlock-change-btn').addEventListener('click', () => {
    resetLoadedVault({ clearPaste: false });
    setBanner($('dec-status'), '', '');
    showVaultState('load');
  });
  $('dec-yubikey-btn').addEventListener('click', handleDecryptWithYubiKey);
  $('dec-password-btn').addEventListener('click', handleDecryptWithPassword);
  $('dec-password').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !$('dec-password-btn').disabled) {
      handleDecryptWithPassword();
    }
  });

  // Editor state
  $('dec-lock-btn').addEventListener('click', () => {
    resetLoadedVault({ clearPaste: true });
    setBanner($('dec-editor-status'), '', '');
    setBanner($('dec-load-status'), 'ok', 'Vault locked and cleared from memory.');
    showVaultState('load');
    resetIdleTimer();
  });
  $('dec-save-encrypted-btn').addEventListener('click', handleSaveLocalEncrypted);
  $('dec-save-drive-btn').addEventListener('click', () => handleSaveDriveEncrypted(false));
  $('dec-save-drive-new-btn').addEventListener('click', () => handleSaveDriveEncrypted(true));
  $('dec-saved-copy-btn').addEventListener('click', () =>
    copyText($('dec-saved-output').value, $('dec-editor-status'), false)
  );
  $('dec-saved-download-btn').addEventListener('click', () => {
    const outName = makeEncryptedFilename($('dec-save-filename').value || state.decSourceFilename);
    triggerTextDownload(outName, $('dec-saved-output').value);
  });
  $('dec-copy-btn').addEventListener('click', () =>
    copyText($('dec-plaintext').value, $('dec-editor-status'), true)
  );
  $('dec-download-btn').addEventListener('click', () => {
    const outName = makeDecryptedFilename(state.decSourceFilename);
    triggerTextDownload(outName, $('dec-plaintext').value);
  });
  $('dec-reencrypt-btn').addEventListener('click', () => {
    const plaintext = $('dec-plaintext').value;
    const nextName = makeEncryptedFilename(makeDecryptedFilename(state.decSourceFilename));
    resetLoadedVault({ clearPaste: true });
    $('enc-plaintext').value = plaintext;
    state.encSourceFilename = nextName;
    $('enc-filename').value = nextName;
    $('enc-output').value = '';
    $('enc-result-card').hidden = true;
    setBanner($('dec-editor-status'), '', '');
    setBanner($('enc-status'), '', '');
    setBanner($('setup-step1-status'), 'warn', 'Configure your new keys in Step 1. Your text is ready in Step 2.');
    showView('setup');
    setSetupStep(1);
    resetIdleTimer();
  });

  // Setup & New Vault wizard
  $('enc-passkey-select').addEventListener('change', updateForgetButton);
  $('enc-forget-btn').addEventListener('click', () => {
    const val = $('enc-passkey-select').value;
    if (val && val !== DISCOVER_OPTION) {
      removeStoredPasskey(val);
      refreshPasskeySelect();
      setBanner($('setup-step1-status'), 'ok', 'Removed saved passkey metadata from this browser.');
    }
  });
  $('enc-register-btn').addEventListener('click', handleRegisterPasskey);
  $('enc-gen-key-btn').addEventListener('click', handleGenerateRecoveryKey);
  $('enc-gen-key-copy-btn').addEventListener('click', () =>
    copyText($('enc-gen-key-value').textContent, $('setup-step1-status'), true)
  );
  $('enc-gen-key-dismiss-btn').addEventListener('click', () => {
    dismissGeneratedRecoveryKey();
    resetIdleTimer();
  });
  $('setup-next-btn').addEventListener('click', handleSetupNext);
  $('setup-back-btn').addEventListener('click', () => {
    setSetupStep(1);
    resetIdleTimer();
  });
  $('enc-clear-input-btn').addEventListener('click', () => {
    $('enc-plaintext').value = '';
    $('enc-output').value = '';
    $('enc-result-card').hidden = true;
    $('enc-file-label').textContent = 'Drop a UTF-8 text file here, choose a file, or type below.';
    setBanner($('enc-status'), '', '');
    resetIdleTimer();
  });
  wireDropzone($('enc-dropzone'), $('enc-file-input'), $('enc-choose-btn'), async (file) => {
    try {
      const content = await readTextFile(file, MAX_PLAINTEXT_BYTES);
      const safeName = sanitizeFilename(file.name, 'vault.txt');
      state.encSourceFilename = makeEncryptedFilename(safeName);
      $('enc-filename').value = state.encSourceFilename;
      $('enc-file-label').textContent = `Loaded: ${safeName}`;
      $('enc-plaintext').value = content;
      setBanner($('enc-status'), '', '');
      resetIdleTimer();
    } catch (err) {
      setBanner($('enc-status'), 'err', err.message || 'Could not read file as UTF-8 text.');
    }
  });
  $('enc-submit-btn').addEventListener('click', handleEncryptNewVault);
  $('enc-save-drive-btn').addEventListener('click', handleSaveNewVaultToDrive);
  $('enc-copy-btn').addEventListener('click', () =>
    copyText($('enc-output').value, $('enc-status'), false)
  );
  $('enc-download-btn').addEventListener('click', () => {
    const outName = makeEncryptedFilename($('enc-filename').value || state.encSourceFilename);
    triggerTextDownload(outName, $('enc-output').value);
  });

  // Handle Google OAuth redirect callback if present
  const cb = consumeDriveAuthCallback();
  if (cb.handled) {
    updateDriveUi();
    showView('vault');
    showVaultState('load');
    if (!cb.ok) {
      setBanner($('dec-load-status'), 'err', cb.error);
      return;
    }
    if (cb.intent === 'open' && cb.fileId) {
      await handleOpenDriveFile(cb.fileId);
    } else {
      await handleBrowseDriveFiles();
    }
    return;
  }

  // First-run Welcome when no saved passkey and no last Drive file
  if (loadStoredPasskeys().length === 0 && !loadLastDriveFile()) {
    showView('welcome');
  } else {
    showView('vault');
    showVaultState('load');
  }
}

init();
