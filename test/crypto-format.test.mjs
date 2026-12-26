import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_ARGON2,
  decryptWithPassword,
  decryptWithPrf,
  derivePasswordKek,
  derivePrfKek,
  encryptText,
  generateRecoveryKey,
  reencryptWithVaultSession,
  unlockWithPassword,
  unlockWithPrf,
} from '../src/crypto.js';
import {
  DRIVE_SCOPE,
  buildMultipartBody,
  parseOAuthHashParams,
  validateClientId,
  validateDriveFileId,
} from '../src/gdrive.js';
import {
  ARGON2_BOUNDS,
  FOOTER,
  HEADER,
  LEGACY_VERSION,
  PADDING_BLOCK_BYTES,
  SUPPORTED_VERSION,
  buildCanonicalAad,
  encodeUtf8,
  fromBase64Url,
  makeDecryptedFilename,
  makeEncryptedFilename,
  padPlaintext,
  parseArgon2Params,
  parsePrivadoFile,
  sanitizeFilename,
  serializePrivadoFile,
  toBase64Url,
  unpadPlaintext,
} from '../src/format.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function randomBytes(n) {
  return new Uint8Array(crypto.randomBytes(n));
}

function flipFirstByte(bytes) {
  const copy = new Uint8Array(bytes);
  copy[0] ^= 0x01;
  return copy;
}

async function createLegacyV1File({ plaintext, password, prfCredId, prfSalt, prfRawBytes, argon2Params }) {
  const { subtle } = globalThis.crypto;
  const dekBytes = randomBytes(32);
  const argon2Salt = randomBytes(16);
  const aesGcmNonce = randomBytes(12);

  const wrap = async (kek, aadStr) => {
    const nonce = randomBytes(12);
    const enc = new Uint8Array(
      await subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: encodeUtf8(aadStr) },
        kek,
        dekBytes
      )
    );
    const out = new Uint8Array(12 + enc.length);
    out.set(nonce, 0);
    out.set(enc, 12);
    return out;
  };

  const prfKek = await derivePrfKek(prfRawBytes, prfSalt);
  const prfWrappedDek = await wrap(prfKek, 'privado-v1-prf-wrap');
  const pwKek = await derivePasswordKek(password, argon2Salt, argon2Params);
  const pwWrappedDek = await wrap(pwKek, 'privado-v1-pw-wrap');

  const record = {
    version: LEGACY_VERSION,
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
  const dekKey = await subtle.importKey('raw', dekBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  record.ciphertext = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv: aesGcmNonce, additionalData: aad },
      dekKey,
      encodeUtf8(plaintext)
    )
  );
  return { record, serialized: serializePrivadoFile(record) };
}

test('base64url round-trip and strict rejection', () => {
  const sample = randomBytes(47);
  const encoded = toBase64Url(sample);
  assert.doesNotMatch(encoded, /[+/=]/);
  assert.deepEqual(fromBase64Url(encoded), sample);

  assert.throws(() => fromBase64Url(''));
  assert.throws(() => fromBase64Url('ab=='));
  assert.throws(() => fromBase64Url('ab+cd'));
  assert.throws(() => fromBase64Url('ab/cd'));
  assert.throws(() => fromBase64Url('a')); // invalid length mod 4 == 1
});

test('Argon2 params parser enforces format and DoS bounds', () => {
  assert.deepEqual(parseArgon2Params('id,v=19,m=131072,t=4,p=1'), { m: 131072, t: 4, p: 1 });
  assert.throws(() => parseArgon2Params('d,v=19,m=65536,t=3,p=1'));
  assert.throws(() => parseArgon2Params(`id,v=19,m=${ARGON2_BOUNDS.maxM + 1},t=3,p=1`));
  assert.throws(() => parseArgon2Params(`id,v=19,m=${ARGON2_BOUNDS.minM - 1},t=3,p=1`));
  assert.throws(() => parseArgon2Params(`id,v=19,m=65536,t=${ARGON2_BOUNDS.maxT + 1},p=1`));
  assert.throws(() => parseArgon2Params(`id,v=19,m=65536,t=3,p=${ARGON2_BOUNDS.maxP + 1}`));
});

test('filename sanitization strips traversal and unsafe characters', () => {
  assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFilename('..\\..\\Windows\\system.ini'), 'system.ini');
  assert.equal(sanitizeFilename('.hidden\x00file<>.txt'), 'hiddenfile.txt');
  assert.equal(sanitizeFilename('...'), 'document.txt');
  assert.equal(makeEncryptedFilename('notes.txt'), 'notes.privado.txt');
  assert.equal(makeDecryptedFilename('notes.privado.txt'), 'notes.txt');
});

test('4 KiB plaintext padding boundaries and strict unpadding validation', () => {
  const cases = [
    { len: 0, expected: 4096 },
    { len: 1, expected: 4096 },
    { len: 4092, expected: 4096 },
    { len: 4093, expected: 8192 },
    { len: 8188, expected: 8192 },
    { len: 8189, expected: 12288 },
  ];

  for (const { len, expected } of cases) {
    const input = randomBytes(len);
    const padded = padPlaintext(input);
    assert.equal(padded.length, expected);
    assert.deepEqual(unpadPlaintext(padded), input);
  }

  const valid = padPlaintext(encodeUtf8('hello'));
  const nonZeroPad = new Uint8Array(valid);
  nonZeroPad[nonZeroPad.length - 1] = 0x01;
  assert.throws(() => unpadPlaintext(nonZeroPad), /padding/i);

  assert.throws(() => unpadPlaintext(valid.subarray(0, 4095)));
  assert.throws(() => unpadPlaintext(new Uint8Array(4097)));

  const badLenPrefix = new Uint8Array(valid);
  new DataView(badLenPrefix.buffer).setUint32(0, 5000, false);
  assert.throws(() => unpadPlaintext(badLenPrefix));

  // Unaligned over-padded buffer must also be rejected
  const overPadded = new Uint8Array(8192);
  new DataView(overPadded.buffer).setUint32(0, 5, false);
  overPadded.set(encodeUtf8('hello'), 4);
  assert.throws(() => unpadPlaintext(overPadded));
});

test('generateRecoveryKey produces unambiguous 260-bit keys', () => {
  const k1 = generateRecoveryKey();
  const k2 = generateRecoveryKey();
  const re = /^[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){12}$/;
  assert.match(k1, re);
  assert.match(k2, re);
  assert.doesNotMatch(k1, /[01OI]/);
  assert.notEqual(k1, k2);
});

test('version 2 file format serialize/parse round-trip and CRLF tolerance', () => {
  const record = {
    version: SUPPORTED_VERSION,
    argon2Params: { m: 8192, t: 1, p: 1 },
    argon2Salt: randomBytes(16),
    pwWrappedVmk: randomBytes(60),
    prfCredId: randomBytes(32),
    prfSalt: randomBytes(32),
    prfWrappedVmk: randomBytes(60),
    payloadSalt: randomBytes(32),
    keyCommit: randomBytes(32),
    aesGcmNonce: randomBytes(12),
    ciphertext: randomBytes(PADDING_BLOCK_BYTES + 16),
  };

  const text = serializePrivadoFile(record);
  assert.ok(text.startsWith(`${HEADER}\nversion: 2\n`));
  assert.ok(text.includes(`\n${FOOTER}\n`));

  assert.deepEqual(parsePrivadoFile(text), record);

  const crlf = `\r\n${text.replace(/\n/g, '\r\n')}\r\n`;
  assert.deepEqual(parsePrivadoFile(crlf), record);
});

test('strict parser rejects malformed, unknown, duplicate, wrong-length, and unaligned v2 fields', () => {
  const valid = serializePrivadoFile({
    version: SUPPORTED_VERSION,
    argon2Params: { m: 8192, t: 1, p: 1 },
    argon2Salt: randomBytes(16),
    pwWrappedVmk: randomBytes(60),
    prfCredId: randomBytes(16),
    prfSalt: randomBytes(32),
    prfWrappedVmk: randomBytes(60),
    payloadSalt: randomBytes(32),
    keyCommit: randomBytes(32),
    aesGcmNonce: randomBytes(12),
    ciphertext: randomBytes(PADDING_BLOCK_BYTES + 16),
  });

  assert.throws(() => parsePrivadoFile(''));
  assert.throws(() => parsePrivadoFile(valid.replace(HEADER, '-----BEGIN OTHER-----')));
  assert.throws(() => parsePrivadoFile(valid.replace(FOOTER, '-----END OTHER-----')));
  assert.throws(() => parsePrivadoFile(valid.replace('version: 2', 'version: 3')));
  assert.throws(() => parsePrivadoFile(valid.replace('version: 2', 'version: 1')));
  assert.throws(() => parsePrivadoFile(valid.replace('version: 2', 'version: 2\nextra-key: foo')));
  assert.throws(() => parsePrivadoFile(valid.replace('version: 2', 'version: 2\nversion: 2')));
  assert.throws(() =>
    parsePrivadoFile(valid.replace('version: 2', `version: 2\npw-wrapped-dek: ${toBase64Url(randomBytes(60))}`))
  );
  assert.throws(() =>
    parsePrivadoFile(valid.replace(/payload-salt: [^\n]+/, `payload-salt: ${toBase64Url(randomBytes(16))}`))
  );
  assert.throws(() =>
    parsePrivadoFile(valid.replace(/key-commit: [^\n]+/, `key-commit: ${toBase64Url(randomBytes(16))}`))
  );
  assert.throws(() =>
    parsePrivadoFile(valid.replace(/aes-gcm-nonce: [^\n]+/, `aes-gcm-nonce: ${toBase64Url(randomBytes(11))}`))
  );
  assert.throws(() =>
    serializePrivadoFile({
      version: SUPPORTED_VERSION,
      argon2Params: { m: 8192, t: 1, p: 1 },
      argon2Salt: randomBytes(16),
      pwWrappedVmk: randomBytes(60),
      prfCredId: randomBytes(16),
      prfSalt: randomBytes(32),
      prfWrappedVmk: randomBytes(60),
      payloadSalt: randomBytes(32),
      keyCommit: randomBytes(32),
      aesGcmNonce: randomBytes(12),
      ciphertext: randomBytes(PADDING_BLOCK_BYTES + 17), // unaligned
    })
  );
});

test('v2 end-to-end encrypt, length hiding, 1-of-2 unlock, and full tamper rejection', async () => {
  const password = generateRecoveryKey();
  const prfCredId = randomBytes(32);
  const prfSalt = randomBytes(32);
  const prfRawBytes = randomBytes(32);

  // Verify length hiding for small vs medium plaintext inside first 4 KiB block
  const smallEnc = await encryptText({
    plaintext: '1234567890',
    password,
    prfCredId,
    prfSalt,
    prfRawBytes,
    argon2Params: { m: 8192, t: 1, p: 1 },
  });
  const medEnc = await encryptText({
    plaintext: 'x'.repeat(3000),
    password,
    prfCredId,
    prfSalt,
    prfRawBytes,
    argon2Params: { m: 8192, t: 1, p: 1 },
  });
  assert.equal(smallEnc.record.ciphertext.length, PADDING_BLOCK_BYTES + 16);
  assert.equal(medEnc.record.ciphertext.length, PADDING_BLOCK_BYTES + 16);

  for (const plaintext of ['', 'Hello Privado v2 🔐\nLine 2 — UTF-8: café 日本語', 'A'.repeat(5000)]) {
    const { serialized, record, vaultSession } = await encryptText({
      plaintext,
      password,
      prfCredId,
      prfSalt,
      prfRawBytes,
      argon2Params: { m: 8192, t: 1, p: 1 },
    });
    assert.equal(vaultSession.vmkHkdfKey.extractable, false);

    const parsed = parsePrivadoFile(serialized);
    assert.equal(parsed.version, 2);

    const byPw = await unlockWithPassword(parsed, password);
    assert.equal(byPw.plaintext, plaintext);
    assert.equal(byPw.vaultSession.vmkHkdfKey.extractable, false);

    const byPrf = await unlockWithPrf(parsed, prfRawBytes);
    assert.equal(byPrf.plaintext, plaintext);
    assert.equal(byPrf.vaultSession.vmkHkdfKey.extractable, false);

    assert.equal(await decryptWithPassword(parsed, password), plaintext);
    assert.equal(await decryptWithPrf(parsed, prfRawBytes), plaintext);

    await assert.rejects(() => unlockWithPassword(parsed, `${password}!`));
    await assert.rejects(() => unlockWithPrf(parsed, flipFirstByte(prfRawBytes)));

    // Tamper checks on every authenticated v2 field
    await assert.rejects(() =>
      unlockWithPrf({ ...parsed, argon2Params: { m: 8192, t: 2, p: 1 } }, prfRawBytes)
    );
    await assert.rejects(() =>
      unlockWithPrf({ ...parsed, argon2Salt: flipFirstByte(record.argon2Salt) }, prfRawBytes)
    );
    await assert.rejects(() =>
      unlockWithPrf({ ...parsed, pwWrappedVmk: flipFirstByte(record.pwWrappedVmk) }, prfRawBytes)
    );
    await assert.rejects(() =>
      unlockWithPassword({ ...parsed, prfCredId: flipFirstByte(record.prfCredId) }, password)
    );
    await assert.rejects(() =>
      unlockWithPassword({ ...parsed, prfSalt: flipFirstByte(record.prfSalt) }, password)
    );
    await assert.rejects(() =>
      unlockWithPassword({ ...parsed, prfWrappedVmk: flipFirstByte(record.prfWrappedVmk) }, password)
    );
    await assert.rejects(() =>
      unlockWithPassword({ ...parsed, payloadSalt: flipFirstByte(record.payloadSalt) }, password)
    );
    await assert.rejects(() =>
      unlockWithPassword({ ...parsed, keyCommit: flipFirstByte(record.keyCommit) }, password)
    );
    await assert.rejects(() =>
      unlockWithPassword({ ...parsed, aesGcmNonce: flipFirstByte(record.aesGcmNonce) }, password)
    );
    await assert.rejects(() =>
      unlockWithPassword({ ...parsed, ciphertext: flipFirstByte(record.ciphertext) }, password)
    );
  }
});

test('daily YubiKey-only re-encryption preserves wrapped VMK slots and rotates payload keys', async () => {
  const password = generateRecoveryKey();
  const prfCredId = randomBytes(32);
  const prfSalt = randomBytes(32);
  const prfRawBytes = randomBytes(32);

  const initial = await encryptText({
    plaintext: 'initial secret entry',
    password,
    prfCredId,
    prfSalt,
    prfRawBytes,
    argon2Params: { m: 8192, t: 1, p: 1 },
  });

  const parsedInitial = parsePrivadoFile(initial.serialized);
  const unlocked = await unlockWithPrf(parsedInitial, prfRawBytes);
  assert.equal(unlocked.plaintext, 'initial secret entry');

  const updatedPlaintext = 'initial secret entry\nadded bank login via YubiKey only';
  const saved = await reencryptWithVaultSession({
    plaintext: updatedPlaintext,
    vaultSession: unlocked.vaultSession,
  });
  const parsedSaved = parsePrivadoFile(saved.serialized);

  // Wrapped VMK slots and salts stay identical
  assert.deepEqual(parsedSaved.argon2Params, parsedInitial.argon2Params);
  assert.deepEqual(parsedSaved.argon2Salt, parsedInitial.argon2Salt);
  assert.deepEqual(parsedSaved.pwWrappedVmk, parsedInitial.pwWrappedVmk);
  assert.deepEqual(parsedSaved.prfCredId, parsedInitial.prfCredId);
  assert.deepEqual(parsedSaved.prfSalt, parsedInitial.prfSalt);
  assert.deepEqual(parsedSaved.prfWrappedVmk, parsedInitial.prfWrappedVmk);

  // Per-save payload fields MUST rotate
  assert.notDeepEqual(parsedSaved.payloadSalt, parsedInitial.payloadSalt);
  assert.notDeepEqual(parsedSaved.keyCommit, parsedInitial.keyCommit);
  assert.notDeepEqual(parsedSaved.aesGcmNonce, parsedInitial.aesGcmNonce);
  assert.notDeepEqual(parsedSaved.ciphertext, parsedInitial.ciphertext);

  // Both original offline recovery key and YubiKey decrypt the updated file
  assert.equal(await decryptWithPrf(parsedSaved, prfRawBytes), updatedPlaintext);
  assert.equal(await decryptWithPassword(parsedSaved, password), updatedPlaintext);
});

test('legacy version 1 files decrypt cleanly with vaultSession === null and reject tampering', async () => {
  const password = 'legacy-v1-long-passphrase-for-compat-check';
  const prfCredId = randomBytes(24);
  const prfSalt = randomBytes(32);
  const prfRawBytes = randomBytes(32);
  const plaintext = 'Legacy Privado v1 secret text 🔐';

  const { serialized, record } = await createLegacyV1File({
    plaintext,
    password,
    prfCredId,
    prfSalt,
    prfRawBytes,
    argon2Params: { m: 8192, t: 1, p: 1 },
  });

  const parsed = parsePrivadoFile(serialized);
  assert.equal(parsed.version, 1);

  const byPw = await unlockWithPassword(parsed, password);
  assert.equal(byPw.plaintext, plaintext);
  assert.equal(byPw.vaultSession, null);

  const byPrf = await unlockWithPrf(parsed, prfRawBytes);
  assert.equal(byPrf.plaintext, plaintext);
  assert.equal(byPrf.vaultSession, null);

  await assert.rejects(() =>
    unlockWithPassword({ ...parsed, prfSalt: flipFirstByte(record.prfSalt) }, password)
  );
  await assert.rejects(() =>
    unlockWithPrf({ ...parsed, pwWrappedDek: flipFirstByte(record.pwWrappedDek) }, prfRawBytes)
  );
  await assert.rejects(() =>
    unlockWithPassword({ ...parsed, ciphertext: flipFirstByte(record.ciphertext) }, password)
  );
});

test('default Argon2id (m=131072, t=4, p=1) v2 round-trip and timing check', async () => {
  const password = generateRecoveryKey();
  const prfCredId = randomBytes(24);
  const prfSalt = randomBytes(32);
  const prfRawBytes = randomBytes(32);
  const plaintext = 'Default Argon2id v2 parameter verification payload.';

  assert.deepEqual(DEFAULT_ARGON2, { m: 131072, t: 4, p: 1 });

  const t0 = performance.now();
  const { serialized } = await encryptText({
    plaintext,
    password,
    prfCredId,
    prfSalt,
    prfRawBytes,
    argon2Params: DEFAULT_ARGON2,
  });
  const encMs = performance.now() - t0;

  const parsed = parsePrivadoFile(serialized);
  const t1 = performance.now();
  const recovered = await decryptWithPassword(parsed, password);
  const decMs = performance.now() - t1;

  console.log(`Argon2id v2 (m=131072,t=4,p=1) timings: encrypt=${encMs.toFixed(0)}ms, decrypt=${decMs.toFixed(0)}ms`);
  assert.equal(recovered, plaintext);
  assert.equal(await decryptWithPrf(parsed, prfRawBytes), plaintext);
});

test('Google Drive validation, OAuth hash parsing, and multipart builder', () => {
  assert.equal(DRIVE_SCOPE, 'https://www.googleapis.com/auth/drive.file');

  assert.equal(
    validateClientId('  1234567890-abc_def.apps.googleusercontent.com  '),
    '1234567890-abc_def.apps.googleusercontent.com'
  );
  assert.throws(() => validateClientId(''));
  assert.throws(() => validateClientId('short'));
  assert.throws(() => validateClientId('invalid client id with spaces!'));

  assert.equal(validateDriveFileId('1aBcDeFgHiJkLmNoP_12345-xyz'), '1aBcDeFgHiJkLmNoP_12345-xyz');
  assert.throws(() => validateDriveFileId('../secret'));
  assert.throws(() => validateDriveFileId('abc?alt=media'));
  assert.throws(() => validateDriveFileId('id with spaces'));
  assert.throws(() => validateDriveFileId('1234'));

  assert.equal(parseOAuthHashParams(''), null);
  assert.equal(parseOAuthHashParams('#section-1'), null);
  const parsedOk = parseOAuthHashParams(
    '#access_token=tok_123&token_type=Bearer&expires_in=3600&state=st_abc'
  );
  assert.deepEqual(parsedOk, {
    accessToken: 'tok_123',
    tokenType: 'Bearer',
    expiresIn: '3600',
    state: 'st_abc',
    error: '',
    errorDescription: '',
  });
  const parsedErr = parseOAuthHashParams('#error=access_denied&error_description=User+cancelled');
  assert.equal(parsedErr.error, 'access_denied');
  assert.equal(parsedErr.errorDescription, 'User cancelled');

  const body = buildMultipartBody({
    metadata: { name: 'vault.privado.txt', mimeType: 'text/plain' },
    content: '-----BEGIN PRIVADO ENCRYPTED FILE-----\nUTF-8 café 🔐',
    boundary: 'privado_test_boundary_123',
  });
  assert.ok(body.includes('--privado_test_boundary_123\r\n'));
  assert.ok(body.includes('Content-Type: application/json; charset=UTF-8\r\n\r\n{"name":"vault.privado.txt","mimeType":"text/plain"}\r\n'));
  assert.ok(body.includes('UTF-8 café 🔐\r\n--privado_test_boundary_123--'));
  assert.throws(() =>
    buildMultipartBody({
      metadata: { name: 'vault.privado.txt' },
      content: 'contains privado_test_boundary_123 inside',
      boundary: 'privado_test_boundary_123',
    })
  );
});

test('built docs/index.html is standalone, CSP-hash-verified, minimal connect-src, and free of unsafe sinks', async () => {
  const htmlPath = path.join(rootDir, 'docs', 'index.html');
  const html = await fs.readFile(htmlPath, 'utf8');

  assert.doesNotMatch(html, /<script[^>]+src=/i);
  assert.doesNotMatch(html, /<link[^>]+href=/i);
  assert.doesNotMatch(html, /unsafe-inline|unsafe-eval/i);

  const cspMatch = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html);
  assert.ok(cspMatch, 'CSP meta tag must exist');
  const csp = cspMatch[1];
  assert.ok(
    csp.includes('connect-src https://www.googleapis.com https://oauth2.googleapis.com'),
    'CSP must restrict connect-src strictly to Google Drive & OAuth revoke endpoints'
  );
  assert.doesNotMatch(csp, /connect-src[^;]*\*/);

  const styleMatch = /<style>([\s\S]*?)<\/style>/.exec(html);
  const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(styleMatch && scriptMatch, 'Inline style and script blocks must exist');

  const styleHash = crypto.createHash('sha256').update(styleMatch[1], 'utf8').digest('base64');
  const scriptHash = crypto.createHash('sha256').update(scriptMatch[1], 'utf8').digest('base64');

  assert.ok(csp.includes(`style-src 'sha256-${styleHash}'`), 'CSP style-src hash mismatch');
  assert.ok(csp.includes(`script-src 'sha256-${scriptHash}'`), 'CSP script-src hash mismatch');

  const srcFiles = ['format.js', 'crypto.js', 'webauthn.js', 'gdrive.js', 'ui.js'];
  for (const file of srcFiles) {
    const content = await fs.readFile(path.join(rootDir, 'src', file), 'utf8');
    assert.doesNotMatch(
      content,
      /\b(innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\s*\(|new\s+Function|alert\s*\(|confirm\s*\(|prompt\s*\()/,
      `Unsafe pattern detected in src/${file}`
    );
  }

  const gdriveSrc = await fs.readFile(path.join(rootDir, 'src', 'gdrive.js'), 'utf8');
  assert.ok(gdriveSrc.includes("https://www.googleapis.com/auth/drive.file"));
  assert.doesNotMatch(gdriveSrc, /https:\/\/www\.googleapis\.com\/auth\/drive['"]/);

  const webauthnSrc = await fs.readFile(path.join(rootDir, 'src', 'webauthn.js'), 'utf8');
  const uvMatches = webauthnSrc.match(/userVerification:\s*'required'/g) || [];
  assert.equal(uvMatches.length, 2, 'Both registration and assertion must require userVerification');
  assert.doesNotMatch(webauthnSrc, /userVerification:\s*'preferred'/);
});
