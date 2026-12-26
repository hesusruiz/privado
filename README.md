# Privado

Simple standalone personal text vault in a single static `docs/index.html`, using **WebAuthn PRF** (YubiKey passkey with required FIDO2 PIN), **Argon2id** (offline emergency recovery key / passphrase), and optional **Google Drive** integration with zero external JavaScript SDKs.

## Features

- **Single self-contained `docs/index.html`**: Zero external `<script>` tags, strict SHA-256 hash-pinned CSP (`script-src` and `style-src`), and Argon2id (`@noble/hashes`) bundled directly into the page.
- **Focused, distraction-free workflow**:
  - **First-run Welcome** (shown on a fresh browser): choose **Open Existing Vault** or **Create New Vault**.
  - **Vault** (daily view): single-focus progression from **Open** (Google Drive or local file) → **Unlock** (YubiKey with FIDO2 PIN; emergency recovery key tucked neatly below) → **Unlocked Editor** (generous editor, instant save, prominent **Lock** button).
  - **Setup & New Vault** (2-step wizard, always accessible from the top bar): **Step 1** registers/selects your YubiKey and generates/confirms your 260-bit offline recovery key; **Step 2** captures initial content, encrypts, and saves to Google Drive or downloads locally.
- **Vault Master Key (`VMK`) + per-save Payload Encryption Key (`PEK`)**:
  - Wraps a random 256-bit `VMK` independently with both your YubiKey passkey (WebAuthn PRF + HKDF-SHA-512) and your offline emergency recovery key / passphrase (Argon2id `m=131072, t=4, p=1` + HKDF-SHA-512).
  - Daily saves preserve both wrapped-VMK slots and re-encrypt immediately with a fresh `payload-salt`, `PEK`, `key-commit`, `aes-gcm-nonce`, and 4 KiB block padding — no offline recovery key needed for daily edits.
- **Hardening for long-term cloud storage**:
  - Built-in **260-bit offline recovery key generator** (13×4 unambiguous Base32 characters).
  - **4 KiB plaintext block padding** to hide vault size and small edits.
  - **Key commitment (`key-commit`)** derived via HKDF-SHA-512 and verified in constant time.
  - **Slot-bound wrap AAD** and **canonical payload AAD** authenticating every header field, KDF parameter, salt, credential ID, and wrapped key.
  - **Required user verification (`userVerification: 'required'`)** requiring a FIDO2 PIN on the YubiKey.
  - **10-minute idle auto-lock** (clears vault session, sensitive fields, and revokes any active Drive token) and **best-effort 60-second clipboard clear**.
- **Optional Google Drive integration (zero external SDKs)**:
  - Talks directly to the Google Drive REST API v3 via `fetch()` using the least-privilege **`https://www.googleapis.com/auth/drive.file`** scope (Privado can only access vault files created or saved by Privado itself).
  - Uses OAuth 2.0 browser redirect auth with CSRF `state` validation and immediate URL fragment scrubbing — works cleanly on **Android**, **Windows 11**, and **Linux** without popup blockers.
  - Access tokens live strictly **in memory only** (never persisted to `localStorage` or `sessionStorage`).
  - CSP `connect-src` is restricted strictly to `https://www.googleapis.com https://oauth2.googleapis.com`.
- **Backward compatibility**: Decrypts legacy `version: 1` files cleanly and offers one-click migration via **Rotate keys / New vault**.

## Setting Up Google Drive (Optional)

1. In [Google Cloud Console](https://console.cloud.google.com/), create a project and enable the **Google Drive API**.
2. Configure the **OAuth consent screen** (External → add your own email as a test user, or publish as needed) with scope `https://www.googleapis.com/auth/drive.file`.
3. Under **Credentials → Create Credentials → OAuth client ID**, choose **Web application**.
4. Add your exact hosting URL (shown in Privado under **Google Drive settings → Authorized redirect URI**) to **Authorized redirect URIs** (for example `https://your-username.github.io/privado/` or `http://localhost:8000/`).
5. Either:
   - Paste the generated **Client ID** into **Google Drive settings** inside Privado (stored locally as non-secret metadata), **or**
   - Bake it into `docs/index.html` at build time:
     ```bash
     PRIVADO_GDRIVE_CLIENT_ID="your-client-id.apps.googleusercontent.com" npm run build
     ```

> **Note:** Under the `drive.file` scope, files uploaded to Google Drive outside of Privado will not appear in the Drive browser automatically. Open such a file once via **Local File** and click **Upload to Google Drive** once; afterward it appears on all your devices.

## Running Locally or Hosting

WebAuthn requires a **secure context** (`https://...` or `http://localhost`). Browsers block WebAuthn when opening `index.html` directly via `file://`.

```bash
python3 -m http.server --bind 127.0.0.1 --directory docs 8000
```

Then open `http://localhost:8000` in your browser.

To host via GitHub Pages or a static CDN, publish the `docs/` folder directly (for GitHub Pages: **Settings → Pages → Source: Deploy from a branch**, folder `/docs`).

> **Important:** Passkeys created on a YubiKey are bound to the web origin (`https://your-domain` or `http://localhost:8000`). If you move the file to a different domain, use your offline emergency recovery key to decrypt and rotate keys.

### Recommended Static Server / CDN Headers

The built `docs/index.html` includes a strict `<meta http-equiv="Content-Security-Policy">` using SHA-256 hashes. When hosting on a web server or CDN, also configure:

- `X-Frame-Options: DENY`
- `Content-Security-Policy: frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Cache-Control: no-store`

## Encrypted File Format (`version: 2`)

```text
-----BEGIN PRIVADO ENCRYPTED FILE-----
version: 2

argon2-params: id,v=19,m=131072,t=4,p=1
argon2-salt: <base64url(16 bytes)>
pw-wrapped-vmk: <base64url(60 bytes: 12B nonce || 32B VMK || 16B GCM tag)>

prf-cred-id: <base64url(WebAuthn credential ID)>
prf-salt: <base64url(32 bytes)>
prf-wrapped-vmk: <base64url(60 bytes: 12B nonce || 32B VMK || 16B GCM tag)>

payload-salt: <base64url(32 bytes)>
key-commit: <base64url(32 bytes)>
aes-gcm-nonce: <base64url(12 bytes)>
ciphertext:
<base64url(AES-256-GCM(pad4KiB(plaintext)) || 16B GCM tag), wrapped at 76 chars>
-----END PRIVADO ENCRYPTED FILE-----
```

Every header, KDF, wrapped-VMK, payload-salt, and key-commitment field is authenticated via deterministic `additionalData` (AAD) on the payload `AES-256-GCM` tag. Legacy `version: 1` files remain readable for decryption and upgrade.

## Development (Build & Test)

```bash
npm install
npm run build
npm test
```
