# Privado

Simple standalone text file encryption tool in a single static `docs/index.html`, using **WebAuthn PRF** (YubiKey passkey) and **Argon2id** (password) so every encrypted file can be decrypted with **either** method alone.

## Features

- **Single self-contained `docs/index.html`**: Zero runtime CDN requests, works offline, and includes Argon2id (`@noble/hashes`) bundled directly into the page.
- **1-of-2 Unlock**:
  - **Encrypt** wraps a random 256-bit Data Encryption Key (DEK) independently with both your YubiKey passkey (WebAuthn PRF + HKDF-SHA-256) and your long password (Argon2id `m=65536, t=3, p=1`).
  - **Decrypt** unlocks using *either* your YubiKey *or* your password — never requiring both.
- **Cross-platform**: Designed for modern browsers supporting WebAuthn + PRF on **Android**, **Windows 11**, and **Linux**.
- **In-page editor & file workflow**: Drag-and-drop or open files, edit decrypted text in-page, copy, download, or re-encrypt directly.

## Running Locally or Hosting

WebAuthn requires a **secure context** (`https://...` or `http://localhost`). Browsers block WebAuthn when opening `index.html` directly via `file://`.

To run locally on `localhost`:

```bash
python3 -m http.server --bind 127.0.0.1 --directory docs 8000
```

Then open `http://localhost:8000` in your browser.

To host via GitHub Pages or a static CDN, publish the `docs/` folder directly (for GitHub Pages: **Settings → Pages → Source: Deploy from a branch**, folder `/docs`).

> **Important:** Passkeys created on a YubiKey are bound to the web origin (`https://your-domain` or `http://localhost:8000`). If you move the file to a different domain, your YubiKey passkey from the old origin will not match, and you can use the password option to decrypt and re-encrypt.

### Recommended Static Server / CDN Headers

The built `docs/index.html` includes a strict `<meta http-equiv="Content-Security-Policy">` using SHA-256 hashes. When hosting on a web server or CDN, also configure:

- `X-Frame-Options: DENY`
- `Content-Security-Policy: frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Cache-Control: no-store`

## Encrypted File Format (`version: 1`)

```text
-----BEGIN PRIVADO ENCRYPTED FILE-----
version: 1

argon2-params: id,v=19,m=65536,t=3,p=1
argon2-salt: <base64url(16 bytes)>
pw-wrapped-dek: <base64url(60 bytes: 12B nonce || 32B DEK || 16B GCM tag)>

prf-cred-id: <base64url(WebAuthn credential ID)>
prf-salt: <base64url(32 bytes)>
prf-wrapped-dek: <base64url(60 bytes: 12B nonce || 32B DEK || 16B GCM tag)>

aes-gcm-nonce: <base64url(12 bytes)>
ciphertext:
<base64url(AES-256-GCM ciphertext || 16B GCM tag), wrapped at 76 chars>
-----END PRIVADO ENCRYPTED FILE-----
```

All header, KDF, and wrapped-DEK fields are authenticated via deterministic `additionalData` (AAD) on the payload `AES-256-GCM` tag.

## Development (Build & Test)

```bash
npm install
npm run build
npm test
```
