import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function sha256Base64(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('base64');
}

async function build() {
  const [template, styles] = await Promise.all([
    fs.readFile(path.join(rootDir, 'src', 'template.html'), 'utf8'),
    fs.readFile(path.join(rootDir, 'src', 'styles.css'), 'utf8'),
  ]);

  const gdriveClientId = (process.env.PRIVADO_GDRIVE_CLIENT_ID || '').trim();

  const result = await esbuild.build({
    entryPoints: [path.join(rootDir, 'src', 'ui.js')],
    bundle: true,
    format: 'iife',
    minify: true,
    target: ['chrome116', 'firefox132', 'safari18'],
    define: {
      __PRIVADO_GDRIVE_CLIENT_ID__: JSON.stringify(gdriveClientId),
    },
    write: false,
  });

  const script = result.outputFiles[0].text;
  if (/<\/script/i.test(script)) {
    throw new Error('Bundled script contains literal </script sequence; aborting build');
  }

  const styleHash = sha256Base64(styles);
  const scriptHash = sha256Base64(script);

  const csp = [
    "default-src 'none'",
    `script-src 'sha256-${scriptHash}'`,
    `style-src 'sha256-${styleHash}'`,
    "img-src 'none'",
    'connect-src https://www.googleapis.com https://oauth2.googleapis.com',
    "object-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
  ].join('; ');

  const html = template
    .replace('__CSP__', () => csp)
    .replace('__STYLES__', () => styles)
    .replace('__SCRIPT__', () => script);

  const outDir = path.join(rootDir, 'docs');
  await fs.mkdir(outDir, { recursive: true });
  const outPath = path.join(outDir, 'index.html');
  await fs.writeFile(outPath, html, 'utf8');

  const sizeKiB = (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1);
  console.log(`Built ${outPath} (${sizeKiB} KiB)`);
  console.log(`  style-src:  'sha256-${styleHash}'`);
  console.log(`  script-src: 'sha256-${scriptHash}'`);
}

build().catch((err) => {
  console.error(err);
  process.exit(1);
});
