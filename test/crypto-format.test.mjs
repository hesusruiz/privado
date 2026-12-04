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
  encryptText,
} from '../src/crypto.js';
import {
  ARGON2_BOUNDS,
  FOOTER,
  HEADER,
  fromBase64Url,
  makeDecryptedFilename,
  makeEncryptedFilename,
  parseArgon2Params,
  parsePrivadoFile,
  sanitizeFilename,
  serializePrivadoFile,
  toBase64Url,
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
  assert.deepEqual(parseArgon2Params('id,v=19,m=65536,t=3,p=1'), { m: 65536, t: 3, p: 1 });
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

test('file format serialize/parse round-trip and CRLF tolerance', () => {
  const record = {
    version: 1,
    argon2Params: { m: 8192, t: 1, p: 1 },
    argon2Salt: randomBytes(16),
    pwWrappedDek: randomBytes(60),
    prfCredId: randomBytes(32),
    prfSalt: randomBytes(32),
    prfWrappedDek: randomBytes(60),
    aesGcmNonce: randomBytes(12),
    ciphertext: randomBytes(130),
  };

  const text = serializePrivadoFile(record);
  assert.ok(text.startsWith(`${HEADER}\nversion: 1\n`));
  assert.ok(text.includes(`\n${FOOTER}\n`));

  const parsedLf = parsePrivadoFile(text);
  assert.deepEqual(parsedLf, record);

  const crlf = `\r\n${text.replace(/\n/g, '\r\n')}\r\n`;
  const parsedCrlf = parsePrivadoFile(crlf);
  assert.deepEqual(parsedCrlf, record);
});

test('strict parser rejects malformed, unknown, duplicate, and wrong-length fields', () => {
  const valid = serializePrivadoFile({
    version: 1,
    argon2Params: { m: 8192, t: 1, p: 1 },
    argon2Salt: randomBytes(16),
    pwWrappedDek: randomBytes(60),
    prfCredId: randomBytes(16),
    prfSalt: randomBytes(32),
    prfWrappedDek: randomBytes(60),
    aesGcmNonce: randomBytes(12),
    ciphertext: randomBytes(32),
  });

  assert.throws(() => parsePrivadoFile(''));
  assert.throws(() => parsePrivadoFile(valid.replace(HEADER, '-----BEGIN OTHER-----')));
  assert.throws(() => parsePrivadoFile(valid.replace(FOOTER, '-----END OTHER-----')));
  assert.throws(() => parsePrivadoFile(valid.replace('version: 1', 'version: 2')));
  assert.throws(() => parsePrivadoFile(valid.replace('version: 1', 'version: 1\nextra-key: foo')));
  assert.throws(() => parsePrivadoFile(valid.replace('version: 1', 'version: 1\nversion: 1')));
  assert.throws(() =>
    parsePrivadoFile(valid.replace(/prf-salt: [^\n]+/, `prf-salt: ${toBase64Url(randomBytes(16))}`))
  );
  assert.throws(() =>
    parsePrivadoFile(
      valid.replace(/aes-gcm-nonce: [^\n]+/, `aes-gcm-nonce: ${toBase64Url(randomBytes(11))}`)
    )
  );
});

test('end-to-end encrypt and 1-of-2 decrypt (password or PRF), plus full tamper rejection', async () => {
  const password = 'correct-horse-battery-staple-long-passphrase';
  const prfCredId = randomBytes(32);
  const prfSalt = randomBytes(32);
  const prfRawBytes = randomBytes(32);

  for (const plaintext of ['', 'Hello Privado 🔐\nLine 2 — UTF-8: café 日本語', 'A'.repeat(4096)]) {
    const start = performance.now();
    const { serialized, record } = await encryptText({
      plaintext,
      password,
      prfCredId,
      prfSalt,
      prfRawBytes,
      argon2Params: { m: 8192, t: 1, p: 1 },
    });
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs >= 0);

    const parsed = parsePrivadoFile(serialized);
    assert.equal(await decryptWithPassword(parsed, password), plaintext);
    assert.equal(await decryptWithPrf(parsed, prfRawBytes), plaintext);

    await assert.rejects(() => decryptWithPassword(parsed, `${password}!`));
    await assert.rejects(() => decryptWithPrf(parsed, flipFirstByte(prfRawBytes)));

    // Tamper checks on every authenticated field
    if (plaintext.length > 0) {
      await assert.rejects(() =>
        decryptWithPrf({ ...parsed, argon2Params: { m: 8192, t: 2, p: 1 } }, prfRawBytes)
      );
      await assert.rejects(() =>
        decryptWithPrf({ ...parsed, argon2Salt: flipFirstByte(record.argon2Salt) }, prfRawBytes)
      );
      await assert.rejects(() =>
        decryptWithPrf({ ...parsed, pwWrappedDek: flipFirstByte(record.pwWrappedDek) }, prfRawBytes)
      );
      await assert.rejects(() =>
        decryptWithPassword({ ...parsed, prfCredId: flipFirstByte(record.prfCredId) }, password)
      );
      await assert.rejects(() =>
        decryptWithPassword({ ...parsed, prfSalt: flipFirstByte(record.prfSalt) }, password)
      );
      await assert.rejects(() =>
        decryptWithPassword(
          { ...parsed, prfWrappedDek: flipFirstByte(record.prfWrappedDek) },
          password
        )
      );
      await assert.rejects(() =>
        decryptWithPassword({ ...parsed, aesGcmNonce: flipFirstByte(record.aesGcmNonce) }, password)
      );
      await assert.rejects(() =>
        decryptWithPassword({ ...parsed, ciphertext: flipFirstByte(record.ciphertext) }, password)
      );
    }
  }
});

test('default Argon2id (m=65536, t=3, p=1) round-trip and latency check', async () => {
  const password = 'very-long-passphrase-for-default-argon2id-check';
  const prfCredId = randomBytes(24);
  const prfSalt = randomBytes(32);
  const prfRawBytes = randomBytes(32);
  const plaintext = 'Default Argon2id parameter verification payload.';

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

  console.log(`Argon2id (m=65536,t=3,p=1) timings: encrypt=${encMs.toFixed(0)}ms, decrypt=${decMs.toFixed(0)}ms`);
  assert.equal(recovered, plaintext);
  assert.equal(await decryptWithPrf(parsed, prfRawBytes), plaintext);
});

test('built docs/index.html is standalone, CSP-hash-verified, and free of unsafe sinks', async () => {
  const htmlPath = path.join(rootDir, 'docs', 'index.html');
  const html = await fs.readFile(htmlPath, 'utf8');

  // Verify no external network loads or unsafe CSP directives
  assert.doesNotMatch(html, /<script[^>]+src=/i);
  assert.doesNotMatch(html, /<link[^>]+href=/i);
  assert.doesNotMatch(html, /unsafe-inline|unsafe-eval/i);

  const cspMatch = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html);
  assert.ok(cspMatch, 'CSP meta tag must exist');
  const csp = cspMatch[1];

  const styleMatch = /<style>([\s\S]*?)<\/style>/.exec(html);
  const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(styleMatch && scriptMatch, 'Inline style and script blocks must exist');

  const styleHash = crypto.createHash('sha256').update(styleMatch[1], 'utf8').digest('base64');
  const scriptHash = crypto.createHash('sha256').update(scriptMatch[1], 'utf8').digest('base64');

  assert.ok(csp.includes(`style-src 'sha256-${styleHash}'`), 'CSP style-src hash mismatch');
  assert.ok(csp.includes(`script-src 'sha256-${scriptHash}'`), 'CSP script-src hash mismatch');

  // Verify zero unsafe DOM or eval patterns in src/
  const srcFiles = ['format.js', 'crypto.js', 'webauthn.js', 'ui.js'];
  for (const file of srcFiles) {
    const content = await fs.readFile(path.join(rootDir, 'src', file), 'utf8');
    assert.doesNotMatch(
      content,
      /\b(innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\s*\(|new\s+Function|alert\s*\(|confirm\s*\(|prompt\s*\()/,
      `Unsafe pattern detected in src/${file}`
    );
  }
});
