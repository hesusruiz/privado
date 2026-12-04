import {
  DEFAULT_ARGON2,
  decryptWithPassword,
  decryptWithPrf,
  encryptText,
  zeroize,
} from './crypto.js';
import {
  MAX_ENCRYPTED_TEXT_BYTES,
  MAX_PLAINTEXT_BYTES,
  fromBase64Url,
  makeDecryptedFilename,
  makeEncryptedFilename,
  parsePrivadoFile,
  sanitizeFilename,
  toBase64Url,
} from './format.js';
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

const $ = (id) => document.getElementById(id);

const state = {
  env: { supported: true, reason: '', prfHint: 'unknown' },
  parsedRecord: null,
  decSourceFilename: 'secret.privado.txt',
  encSourceFilename: 'secret.txt',
  busy: false,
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

function switchTab(mode) {
  const isDecrypt = mode === 'decrypt';
  $('tab-decrypt').setAttribute('aria-selected', isDecrypt ? 'true' : 'false');
  $('tab-encrypt').setAttribute('aria-selected', isDecrypt ? 'false' : 'true');
  $('panel-decrypt').hidden = !isDecrypt;
  $('panel-encrypt').hidden = isDecrypt;
}

function setBusy(busy) {
  state.busy = busy;
  $('enc-submit-btn').disabled = busy || !state.env.supported;
  $('enc-register-btn').disabled = busy || !state.env.supported;
  updateDecryptButtons();
}

function updateDecryptButtons() {
  const ready = Boolean(state.parsedRecord) && !state.busy;
  $('dec-password-btn').disabled = !ready;
  $('dec-yubikey-btn').disabled = !ready || !state.env.supported;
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

function updateParsedEncryptedInput() {
  const raw = $('dec-ciphertext').value;
  const pill = $('dec-parse-status');
  if (!raw.trim()) {
    state.parsedRecord = null;
    pill.hidden = true;
    pill.textContent = '';
    updateDecryptButtons();
    return;
  }

  try {
    const record = parsePrivadoFile(raw);
    state.parsedRecord = record;
    const mib = Math.round(record.argon2Params.m / 1024);
    const credShort = toBase64Url(record.prfCredId).slice(0, 10);
    pill.hidden = false;
    pill.textContent = `Valid Privado v${record.version} · Argon2id ${mib} MiB (t=${record.argon2Params.t}, p=${record.argon2Params.p}) · YubiKey ${credShort}…`;
  } catch (err) {
    state.parsedRecord = null;
    pill.hidden = false;
    pill.textContent = `Format error: ${err.message}`;
  }
  updateDecryptButtons();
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
  const safeName = sanitizeFilename(filename, 'file.txt');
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

async function copyText(text, statusEl) {
  try {
    await navigator.clipboard.writeText(text);
    setBanner(statusEl, 'ok', 'Copied to clipboard.');
  } catch {
    setBanner(statusEl, 'warn', 'Clipboard access was blocked; please copy from the text box manually.');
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

async function handleRegisterPasskey() {
  const statusEl = $('enc-status');
  if (!state.env.supported) {
    setBanner(statusEl, 'err', state.env.reason);
    return;
  }
  setBusy(true);
  setBanner(statusEl, 'warn', 'Follow your browser prompt and touch your YubiKey to register a passkey…');
  try {
    const entry = await registerYubiKeyPasskey($('enc-new-label').value);
    saveStoredPasskey(entry);
    refreshPasskeySelect(entry.idB64);
    const note = entry.prfConfirmed
      ? 'Passkey registered with PRF confirmed.'
      : 'Passkey registered. (Your browser will confirm PRF support when encrypting.)';
    setBanner(statusEl, 'ok', `${note} Saved "${entry.label}" for future encryptions.`);
  } catch (err) {
    setBanner(statusEl, 'err', formatWebAuthnError(err));
  } finally {
    setBusy(false);
  }
}

async function handleEncrypt() {
  const statusEl = $('enc-status');
  const resultCard = $('enc-result-card');
  if (!state.env.supported) {
    setBanner(statusEl, 'err', state.env.reason);
    return;
  }

  const plaintext = $('enc-plaintext').value;
  const password = $('enc-password').value;
  const confirm = $('enc-password-confirm').value;

  const plaintextBytes = new TextEncoder().encode(plaintext);
  if (plaintextBytes.length > MAX_PLAINTEXT_BYTES) {
    setBanner(statusEl, 'err', `Plaintext exceeds maximum size (${MAX_PLAINTEXT_BYTES} bytes).`);
    return;
  }
  if (password.length < MIN_PASSWORD_LEN) {
    setBanner(statusEl, 'err', `Please enter a password of at least ${MIN_PASSWORD_LEN} characters.`);
    return;
  }
  if (password !== confirm) {
    setBanner(statusEl, 'err', 'Password and confirmation do not match.');
    return;
  }

  const selected = $('enc-passkey-select').value;
  let credIdBytes = null;
  if (selected && selected !== DISCOVER_OPTION) {
    try {
      credIdBytes = fromBase64Url(selected);
    } catch {
      setBanner(statusEl, 'err', 'Selected passkey ID is invalid. Please register or select another.');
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
    setBanner(statusEl, 'warn', 'Step 1/2: Touch your YubiKey when prompted to derive the PRF key…');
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

    setBanner(statusEl, 'warn', 'Step 2/2: Deriving password key with Argon2id (64 MiB)…');
    const { serialized } = await encryptText({
      plaintext,
      password,
      prfCredId: prfResult.credentialIdBytes,
      prfSalt,
      prfRawBytes: prfResult.prfRawBytes,
      argon2Params: DEFAULT_ARGON2,
      onArgon2Progress(progress) {
        const pct = Math.min(100, Math.round(progress * 100));
        setBanner(statusEl, 'warn', `Step 2/2: Deriving password key with Argon2id… ${pct}%`);
      },
    });

    $('enc-output').value = serialized;
    resultCard.hidden = false;
    $('enc-password').value = '';
    $('enc-password-confirm').value = '';
    setBanner(statusEl, 'ok', 'File encrypted. Both YubiKey and password can independently decrypt it.');
  } catch (err) {
    setBanner(statusEl, 'err', formatWebAuthnError(err));
  } finally {
    if (prfResult) zeroize(prfResult.prfRawBytes);
    setBusy(false);
  }
}

async function handleDecryptWithYubiKey() {
  const statusEl = $('dec-status');
  const resultCard = $('dec-result-card');
  if (!state.parsedRecord) {
    setBanner(statusEl, 'err', 'Load or paste a valid Privado encrypted file first.');
    return;
  }
  if (!state.env.supported) {
    setBanner(statusEl, 'err', state.env.reason);
    return;
  }

  let prfResult = null;
  setBusy(true);
  resultCard.hidden = true;
  $('dec-plaintext').value = '';

  try {
    setBanner(statusEl, 'warn', 'Touch your YubiKey when prompted…');
    prfResult = await evaluateYubiKeyPrf({
      credentialIdBytes: state.parsedRecord.prfCredId,
      prfSalt: state.parsedRecord.prfSalt,
    });
    const plaintext = await decryptWithPrf(state.parsedRecord, prfResult.prfRawBytes);
    $('dec-plaintext').value = plaintext;
    resultCard.hidden = false;
    setBanner(statusEl, 'ok', 'Decrypted successfully with YubiKey.');
  } catch (err) {
    if (err && err.name && err.name !== 'OperationError') {
      setBanner(statusEl, 'err', formatWebAuthnError(err));
    } else {
      setBanner(
        statusEl,
        'err',
        'YubiKey decryption failed. Ensure you used the matching YubiKey and that the file was not modified.'
      );
    }
  } finally {
    if (prfResult) zeroize(prfResult.prfRawBytes);
    setBusy(false);
  }
}

async function handleDecryptWithPassword() {
  const statusEl = $('dec-status');
  const resultCard = $('dec-result-card');
  if (!state.parsedRecord) {
    setBanner(statusEl, 'err', 'Load or paste a valid Privado encrypted file first.');
    return;
  }
  const password = $('dec-password').value;
  if (!password) {
    setBanner(statusEl, 'err', 'Please enter a password.');
    return;
  }

  setBusy(true);
  resultCard.hidden = true;
  $('dec-plaintext').value = '';

  try {
    setBanner(statusEl, 'warn', 'Deriving password key with Argon2id…');
    const plaintext = await decryptWithPassword(state.parsedRecord, password, (progress) => {
      const pct = Math.min(100, Math.round(progress * 100));
      setBanner(statusEl, 'warn', `Deriving password key with Argon2id… ${pct}%`);
    });
    $('dec-plaintext').value = plaintext;
    $('dec-password').value = '';
    resultCard.hidden = false;
    setBanner(statusEl, 'ok', 'Decrypted successfully with password.');
  } catch {
    setBanner(
      statusEl,
      'err',
      'Decryption failed. Check your password or verify the file was not modified.'
    );
  } finally {
    setBusy(false);
  }
}

async function init() {
  const originText = globalThis.location?.origin || 'unknown origin';
  $('origin-badge').textContent = originText;
  $('enc-origin-inline').textContent = originText;

  state.env = await checkEnvironment();
  if (!state.env.supported) {
    setBanner($('env-banner'), 'err', state.env.reason);
  } else if (state.env.prfHint === 'unsupported') {
    setBanner(
      $('env-banner'),
      'warn',
      'This browser reported that WebAuthn PRF may not be supported. Password decryption still works.'
    );
  }

  refreshPasskeySelect();
  setBusy(false);

  $('tab-decrypt').addEventListener('click', () => switchTab('decrypt'));
  $('tab-encrypt').addEventListener('click', () => switchTab('encrypt'));

  $('enc-passkey-select').addEventListener('change', updateForgetButton);
  $('enc-forget-btn').addEventListener('click', () => {
    const val = $('enc-passkey-select').value;
    if (val && val !== DISCOVER_OPTION) {
      removeStoredPasskey(val);
      refreshPasskeySelect();
      setBanner($('enc-status'), 'ok', 'Removed saved passkey metadata from this browser.');
    }
  });
  $('enc-register-btn').addEventListener('click', handleRegisterPasskey);
  $('enc-submit-btn').addEventListener('click', handleEncrypt);

  $('enc-copy-btn').addEventListener('click', () => copyText($('enc-output').value, $('enc-status')));
  $('enc-download-btn').addEventListener('click', () => {
    const outName = makeEncryptedFilename($('enc-filename').value || state.encSourceFilename);
    triggerTextDownload(outName, $('enc-output').value);
  });

  $('dec-ciphertext').addEventListener('input', updateParsedEncryptedInput);
  $('dec-yubikey-btn').addEventListener('click', handleDecryptWithYubiKey);
  $('dec-password-btn').addEventListener('click', handleDecryptWithPassword);
  $('dec-password').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !$('dec-password-btn').disabled) {
      handleDecryptWithPassword();
    }
  });

  $('dec-copy-btn').addEventListener('click', () => copyText($('dec-plaintext').value, $('dec-status')));
  $('dec-download-btn').addEventListener('click', () => {
    const outName = makeDecryptedFilename(state.decSourceFilename);
    triggerTextDownload(outName, $('dec-plaintext').value);
  });
  $('dec-reencrypt-btn').addEventListener('click', () => {
    $('enc-plaintext').value = $('dec-plaintext').value;
    const nextName = makeDecryptedFilename(state.decSourceFilename);
    state.encSourceFilename = nextName;
    $('enc-filename').value = nextName;
    $('enc-output').value = '';
    $('enc-result-card').hidden = true;
    setBanner($('enc-status'), '', '');
    switchTab('encrypt');
  });
  $('dec-lock-btn').addEventListener('click', () => {
    $('dec-plaintext').value = '';
    $('dec-password').value = '';
    $('dec-ciphertext').value = '';
    $('dec-result-card').hidden = true;
    $('dec-file-label').textContent = 'Drop a .privado.txt file here, choose a file, or paste below.';
    state.decSourceFilename = 'secret.privado.txt';
    setBanner($('dec-status'), '', '');
    updateParsedEncryptedInput();
  });

  $('dec-clear-input-btn').addEventListener('click', () => {
    $('dec-ciphertext').value = '';
    $('dec-file-label').textContent = 'Drop a .privado.txt file here, choose a file, or paste below.';
    state.decSourceFilename = 'secret.privado.txt';
    setBanner($('dec-status'), '', '');
    updateParsedEncryptedInput();
  });

  $('enc-clear-input-btn').addEventListener('click', () => {
    $('enc-plaintext').value = '';
    $('enc-output').value = '';
    $('enc-result-card').hidden = true;
    $('enc-file-label').textContent = 'Drop a UTF-8 text file here, choose a file, or type/paste below.';
    setBanner($('enc-status'), '', '');
  });

  wireDropzone($('dec-dropzone'), $('dec-file-input'), $('dec-choose-btn'), async (file) => {
    try {
      const content = await readTextFile(file, MAX_ENCRYPTED_TEXT_BYTES);
      state.decSourceFilename = sanitizeFilename(file.name, 'secret.privado.txt');
      $('dec-file-label').textContent = `Loaded: ${state.decSourceFilename}`;
      $('dec-ciphertext').value = content;
      $('dec-result-card').hidden = true;
      $('dec-plaintext').value = '';
      setBanner($('dec-status'), '', '');
      updateParsedEncryptedInput();
    } catch (err) {
      setBanner($('dec-status'), 'err', err.message || 'Could not read file as UTF-8 text.');
    }
  });

  wireDropzone($('enc-dropzone'), $('enc-file-input'), $('enc-choose-btn'), async (file) => {
    try {
      const content = await readTextFile(file, MAX_PLAINTEXT_BYTES);
      const safeName = sanitizeFilename(file.name, 'secret.txt');
      state.encSourceFilename = safeName;
      $('enc-filename').value = safeName;
      $('enc-file-label').textContent = `Loaded: ${safeName}`;
      $('enc-plaintext').value = content;
      setBanner($('enc-status'), '', '');
    } catch (err) {
      setBanner($('enc-status'), 'err', err.message || 'Could not read file as UTF-8 text.');
    }
  });
}

init();
