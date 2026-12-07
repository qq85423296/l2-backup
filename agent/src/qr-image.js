import path from 'node:path';
import { spawn } from 'node:child_process';
import { stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const PNG_URI_RE = /^data:image\/png;base64,([A-Za-z0-9+/]+={0,2})$/;
const DEFAULT_MAX_OUTPUT_BYTES = 350_000;

function validAuthUrl(value, { allowHttp = false } = {}) {
  if (typeof value !== 'string' || !value || value.length > 1024 || /[\u0000-\u001f\u007f]/.test(value)) return false;
  try {
    const parsed = new URL(value);
    if (parsed.protocol === 'otpauth:') return parsed.hostname === 'totp' && !parsed.username && !parsed.password;
    return (parsed.protocol === 'https:' || (allowHttp && parsed.protocol === 'http:')) && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

function validPngDataUri(value) {
  if (typeof value !== 'string' || value.length > DEFAULT_MAX_OUTPUT_BYTES) return false;
  const match = PNG_URI_RE.exec(value);
  if (!match || match[1].length % 4 !== 0) return false;
  const bytes = Buffer.from(match[1], 'base64');
  return bytes.length >= 100 && bytes.length <= 256 * 1024
    && bytes.subarray(0, 8).toString('hex') === '89504e470d0a1a0a';
}

async function firstScriptDirectory(candidates) {
  for (const directory of candidates) {
    try {
      const script = await stat(path.join(directory, 'auth_qr_image.py'));
      if (script.isFile()) return directory;
    } catch {
      // Try the development fallback. Rendering is optional in either case.
    }
  }
  return null;
}

/**
 * Render an already validated HTTPS auth URL through the vendored Segno
 * wrapper. Only an argv array is used (never a shell); all failures degrade to
 * null so the textual authPageUrl remains usable.
 */
export async function renderQrImageDataUri(authPageUrl, {
  spawnImpl = spawn,
  pythonPath = 'python3',
  scriptDirectories = process.env.L2_QR_SCRIPT_DIR ? [path.resolve(process.env.L2_QR_SCRIPT_DIR)] : [],
  timeoutMs = 4000,
  maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES,
  allowHttp = false,
} = {}) {
  if (!validAuthUrl(authPageUrl, { allowHttp }) || typeof spawnImpl !== 'function') return null;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30_000
    || !Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 1024
    || maxOutputBytes > DEFAULT_MAX_OUTPUT_BYTES) return null;
  const scripts = await firstScriptDirectory(scriptDirectories);
  if (!scripts) return null;

  const program = [
    'import sys',
    'sys.path.insert(0, sys.argv[1])',
    'from auth_qr_image import render_data_uri',
    'value = render_data_uri(sys.argv[2])',
    'sys.stdout.write(value or "")',
  ].join(';');

  return new Promise((resolve) => {
    let child;
    try {
      child = spawnImpl(pythonPath, ['-I', '-B', '-c', program, scripts, authPageUrl], {
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch {
      resolve(null);
      return;
    }
    if (!child || typeof child.on !== 'function') {
      resolve(null);
      return;
    }
    let stdout = '';
    let stderrBytes = 0;
    let settled = false;
    let exceeded = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const timer = setTimeout(() => {
      exceeded = true;
      try { child.kill('SIGKILL'); } catch {}
      finish(null);
    }, timeoutMs);
    timer.unref?.();
    child.stdout?.setEncoding?.('utf8');
    child.stdout?.on?.('data', (chunk) => {
      if (settled || exceeded) return;
      stdout += String(chunk);
      if (Buffer.byteLength(stdout) > maxOutputBytes) {
        exceeded = true;
        try { child.kill('SIGKILL'); } catch {}
        finish(null);
      }
    });
    child.stderr?.on?.('data', (chunk) => {
      // Drain stderr without retaining or logging upstream/auth content.
      stderrBytes += chunk?.length || 0;
      if (stderrBytes > 16 * 1024) child.stderr.removeAllListeners('data');
    });
    child.on('error', () => finish(null));
    child.on('close', (code) => {
      if (code !== 0 || exceeded) {
        finish(null);
        return;
      }
      const value = stdout.trim();
      finish(validPngDataUri(value) ? value : null);
    });
  });
}

export { validPngDataUri as isValidQrPngDataUri };
