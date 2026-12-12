#!/usr/bin/env node
/**
 * Fail-closed, offline open-source boundary checker for the exported L2 core.
 *
 * The published core may contain only the local-fs provider and the generic
 * signed-plugin framework. Every third-party drive implementation, its protocol
 * / authorization / signing / business constructs, static parameters, fixtures
 * and documentation are closed source. This checker denies them in four places:
 *
 *   1. structure - unexpected top-level entries, files outside the export
 *                  manifest, provider implementation directories, artifacts
 *   2. paths     - vendor/private path segments and sensitive file names
 *   3. content   - endpoints, protocol headers, auth flows, signing constants
 *                  and shapes, static parameters, business fields, vendor
 *                  identifiers, private repository references, private keys,
 *                  personal absolute paths and unknown external hosts
 *   4. Git       - every local object (reachable or dangling): blob contents,
 *                  tree paths, commit messages, tags and ref names
 *
 * The scan is offline. It reads the local filesystem and runs local `git`
 * plumbing only; it never contacts a network, never reads credentials and never
 * prints matched content. Deny signatures are assembled from short fragments so
 * this file never matches its own rules; a startup self-test proves that.
 *
 * Usage:
 *   node scripts/check-open-boundary.mjs [treeRoot] [--history-root <gitRoot>]
 *
 * Exit codes: 0 clean, 1 violations, 2 scan failure (unreadable tree, missing
 * Git repository, unparsable export report or scanner self-match).
 */
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const SELF_PATH = fileURLToPath(import.meta.url);
const MAX_TEXT_BYTES = 8 * 1024 * 1024;
// Signed release packages travel as base64 text under releases/ because the
// repository must never contain a non-UTF8 git object. They are legitimately
// larger than ordinary text, so they get their own cap and are always decoded
// and scanned as their real bytes.
const MAX_RELEASE_B64_BYTES = 64 * 1024 * 1024;
const RELEASE_PACKAGE_RE = /^releases\/[A-Za-z0-9._-]+\.b64$/;
const MAX_VIOLATIONS_OUTPUT = 500;

// ---------------------------------------------------------------------------
// Deny signatures.
//
// Each signature is a list of fragments joined at load time. Fragments keep this
// checker from matching the signatures it defines, so the exported boundary
// script can be scanned like every other file with no path exemption.
// ---------------------------------------------------------------------------
const s = (...parts) => parts.join('');

const VENDOR_BRANDS = [
  [s('cm', 'cloud')],
  [s('cloud', '189')],
  [s('ali', 'pan')],
  [s('aliyun', 'drive')],
  [s('pan', '123')],
  [s('123', 'pan')],
  [s('123', '952')],
  [s('wo', 'pan')],
  [s('woo', 'zooo')],
  [s('lan', 'zou')],
  [s('pan', '115')],
  [s('uc', 'pan')],
  [s('qu', 'ark')],
  [s('bai', 'du')],
  [s('yun', '139')],
  [s('cai', 'yun')],
  [s('fei', 'xin')],
];

const VENDOR_CJK_BRANDS = [
  s('移动', '云盘'),
  s('中国移动', '云盘'),
  s('和', '彩云'),
  s('天翼', '云盘'),
  s('联通', '云盘'),
  s('阿里', '云盘'),
  s('百度', '网盘'),
  s('夸克', '网盘'),
  s('115', '网盘'),
  s('123', '云盘'),
  s('蓝奏', '云'),
  s('UC', '网盘'),
];

const CONTENT_RULES = [
  ['VENDOR_ENDPOINT_OR_PROTOCOL', [
    [s('yun.', '139.', 'com')],
    [s('aas.cai', 'yun.fei', 'xin.10086.cn')],
    [s('cloud.', '189', '.cn')],
    [s('open.e.', '189', '.cn')],
    [s('api.cloud.', '189', '.cn')],
    [s('upload.cloud.', '189', '.cn')],
    [s('m.cloud.', '189', '.cn')],
    [s('pan.bai', 'du.com')],
    [s('c3.pcs.bai', 'du.com')],
    [s('api.ali', 'pan.com')],
    [s('www.ali', 'pan.com')],
    [s('openapi.ali', 'pan.com')],
    [s('passport.aliyun', 'drive.com')],
    [s('auth.aliyun', 'drive.com')],
    [s('api.aliyun', 'drive.com')],
    [s('www.aliyun', 'drive.com')],
    [s('pan.qu', 'ark.cn')],
    [s('uop.qu', 'ark.cn')],
    [s('open-api-drive.qu', 'ark.cn')],
    [s('drive.qu', 'ark.cn')],
    [s('drive-pc.qu', 'ark.cn')],
    [s('su.qu', 'ark.cn')],
    [s('pan.wo', '.cn')],
    [s('tjupload.pan.wo', '.cn')],
    [s('panservice.mail.wo', '.cn')],
    [s('api.open.uc', '.cn')],
    [s('drive.uc', '.cn')],
    [s('pc-api.uc', '.cn')],
    [s('su.uc', '.cn')],
    [s('115', '.com')],
    [s('123', 'pan.', 'cn')],
    [s('123', '952.', 'com')],
    [s('woo', 'zooo.com')],
    [s('listfiles', '.action')],
    [s('getusersizeinfo', '.action')],
    [s('getfiledownloadurl', '.action')],
    [s('getsessionforpc', '.action')],
    [s('unifyloginforpc', '.action')],
    [s('keepusersession', '.action')],
    [s('createbatchtask', '.action')],
    [s('checkbatchtask', '.action')],
    [s('qrcodelogin', 'state.do')],
    [s('get', 'uuid.do')],
    [s('user/disk/quota/', 'detail')],
    [s('user/route/qry', 'routepolicy')],
    [s('user/third', 'login')],
  ]],
  ['VENDOR_HEADER_OR_PROTOCOL_PARAM', [
    [s('mcloud', '-sign')],
    [s('mcloud', '-skey')],
    [s('mcloud', '-route')],
    [s('mcloud', '-channel')],
    [s('mcloud', '-client')],
    [s('mcloud', '-version')],
    [s('x-huawei-', 'channelsrc')],
    [s('x-inner-', 'ntwk')],
    [s('x-m4c-', 'caller')],
    [s('x-m4c-', 'src')],
    [s('x-', 'deviceinfo')],
    [s('x-yun-', 'api-version')],
    [s('x-yun-', 'app-channel')],
    [s('x-yun-', 'channel-source')],
    [s('x-yun-', 'client-info')],
    [s('x-yun-', 'module-type')],
    [s('x-yun-', 'svc-type')],
    [s('inner-hcy-', 'router-https')],
    [s('cms-', 'device')],
    [s('x-yp-', 'client-id')],
    [s('x-yp-', 'access-token')],
    [s('x-pan-', 'token')],
    [s('x-pan-', 'tm')],
    [s('x-pan-', 'clientid')],
    [s('x-pan-', 'client-id')],
    [s('x-trim-', 'uid')],
    [s('x-oss-', 'callback')],
    [s('x-oss-', 'user-agent')],
    [s('x-oss-', 'date')],
    [s('x-', 'svctype')],
  ]],
  ['VENDOR_AUTH_FLOW', [
    [s('gettoken', 'forqrcodelogin')],
    [s('getserviceticket', 'byqrcodetoken')],
    [s('getrsa', 'publickey')],
    [s('third', 'login')],
    [s('qryroute', 'policy')],
    [s('authtoken', 'refresh')],
    [s('newlogin', '/qrcode')],
    [s('qrcode/generate', '.do')],
    [s('qrcode/query', '.do')],
    [s('auth-rebuild/', 'key')],
    [s('loginer', 'ropc')],
  ]],
  ['VENDOR_CRYPTO_OR_SIGNING', [
    [s('secret', '_api')],
    [s('rsa', '_mod')],
    [s('down', '_key')],
    [s('g_', 'kts')],
    [s('encodeuricomponent', '139')],
    [s('calc', 'sign')],
    [s('rand', '_charset')],
    [s('aes-128-', 'ecb')],
  ]],
  ['VENDOR_STATIC_PROTOCOL_PARAM', [
    [s('931714', '0619')],
    [s('100100', '0210')],
    [s('100100', '0021')],
    [s('dw5kzwz', 'pbmvk')],
    [s('||9|7.14.0|chrome|', '120.0.0.0|||windows 10||zh-cn|||')],
  ]],
  ['VENDOR_BUSINESS_STRUCTURE', [
    [s('share', 'code')],
    [s('share', 'id')],
    [s('share', 'password')],
    [s('share_', 'pwd')],
    [s('share_', 'password')],
    [s('share_', 'id')],
  ]],
  ['PRIVATE_REPOSITORY_REFERENCE', [
    [s('l2-storage', '-plugins')],
    [s('repositories/', 'private')],
    [s('api-inventory', '-all.json')],
    [s('drive-api-', 'inventory.json')],
    [s('interface-', 'deep-audit.md')],
    [s('json-', 'consumption.md')],
    [s('readme-', 'cloud-drives.md')],
    [s('mvp_', 'runbook.md')],
    [s('cm', 'cloud-', 'skill')],
    [s('tools/', 'runtime')],
    [s('yun', '139-', 'protocol.mjs')],
    [s('.export-staging', '-')],
  ]],
];

// Signature shapes: (URL-encode -> codepoint sort -> base64 -> chained MD5) and
// MD5-over-sorted-encoded-body are private provider signing algorithms, not
// generic backup crypto.
const SIGNING_SHAPE_RE = new RegExp([
  '(?:char',
  'CodeAt|code',
  'PointAt)',
  '[\\s\\S]{0,240}',
  '(?:\\.sort',
  '\\(\\s*\\)|sort',
  '\\()',
  '[\\s\\S]{0,240}',
  '(?:toString',
  '\\(\\s*[\'"]base',
  '64[\'"]\\s*\\)|base',
  '64)',
].join(''), 'i');

const PRIVATE_KEY_RE = /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY-----/;
// Historical revisions of this boundary checker define deny signatures as
// literals. They contain no provider implementation, so they are exempt from
// signature matching in Git history only (never from private-key matching).
const BOUNDARY_CHECKER_MARKER = s('OPEN_SOURCE', '_BOUNDARY');
const LOCAL_ABSOLUTE_PATH_RE = /(?:^|[\s"'(])(?:\/home\/[a-z]|\/Users\/[A-Za-z]|\/vol\d+\/|[A-Za-z]:\\\\+Users\\\\+|file:\/\/\/)/;
const URL_RE = /(?:https?|wss?|ftp):\/\/(?:[^\s/@]+@)?([a-z0-9][a-z0-9.-]*)/gi;

const ALLOWED_HOST_RES = [
  /^\d{1,3}(?:\.\d{1,3}){3}$/,
  /^[0-9a-f:]+$/i,
  /^(?:localhost|local)$/i,
  /^(?:[a-z0-9-]+\.)*(?:invalid|test|example|local|localhost)$/i,
  /^(?:[a-z0-9-]+\.)*example\.(?:com|org|net|cn)$/i,
  /^(?:www\.|gist\.|api\.)?github\.com$/i,
  /^raw\.githubusercontent\.com$/i,
  /^(?:www\.)?gitee\.com$/i,
  /^raw\.giteeusercontent\.com$/i,
  /^nodejs\.org$/i,
  /^repo\.huaweicloud\.com$/i,
  /^(?:registry\.npmjs\.org|registry\.npmmirror\.com|npmjs\.org|www\.npmjs\.org|docs\.npmjs\.com)$/i,
  /^(?:www\.)?apache\.org$/i,
  /^opencollective\.com$/i,
  /^tidelift\.com$/i,
];

// ---------------------------------------------------------------------------
// Path signatures.
// ---------------------------------------------------------------------------
const esc = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const brandAlternation = VENDOR_BRANDS.map((chunks) => esc(chunks.join(''))).join('|');
const PRIVATE_PROVIDER_PATH_RE = new RegExp(`(?:^|/)(?:${brandAlternation})(?:/|$|[._-])`, 'i');
const VENDOR_IDENTIFIER_RE = new RegExp(`(?<![a-z0-9])(?:${brandAlternation})(?![a-z0-9])`, 'i');
const PRIVATE_ARTIFACT_PATH_RE = new RegExp([
  s('(?:^|/)(?:api-inventory[^/]*|drive-api-', 'inventory[^/]*|interface-deep-audit[^/]*'),
  s('|json-', 'consumption[^/]*|readme-cloud-drives[^/]*|mvp_', 'runbook[^/]*'),
  s('|cm', 'cloud-', 'skill|tools/', 'runtime|deploy/', 'runtime|repositories/', 'private)(?:/|$|[._-])'),
].join(''), 'i');
const GENERATED_PATH_RE = new RegExp(`(?:^|/)(?:node_modules|dist|coverage|artifacts|test-results|playwright-report|${'\.export-' + 'staging-[^/]+'})(?:/|$)`);
const SENSITIVE_FILE_RE = new RegExp(`(?:^|/)(?:\\.env(?:$|\\.)|[^/]+\\.(?:pem|key|p12|pfx|jks|keystore|p8|ppk|db|sqlite|sqlite3|zip|tgz|tar|rar|7z|log)|id_rsa[^/]*|id_ed25519[^/]*|${'\\.export-' + 'staging[^/]*'})$`);

const TOP_LEVEL_ALLOWED = new Set([
  '.github', '.gitignore', 'CONTRIBUTING.md', 'EXPORT-REPORT.json', 'LICENSE', 'NOTICE',
  'README.md', 'SECURITY.md', 'admin-prototype', 'agent', 'docs', 'package.json', 'releases', 'scripts', 'server', 'start',
]);

const REQUIRED_FILES = [
  '.github/workflows/core-tests.yml',
  'CONTRIBUTING.md',
  'EXPORT-REPORT.json',
  'LICENSE',
  'NOTICE',
  'README.md',
  'SECURITY.md',
  'agent/src/local-fs.js',
  'agent/src/plugins/base-plugin.js',
  'agent/src/plugins/direct-runtime.js',
  'agent/src/plugins/external-loader.js',
  'agent/src/plugins/local-http.js',
  'agent/src/plugins/registry.js',
  'docs/EXPORT-STATUS.md',
  'docs/PLUGIN-FRAMEWORK.md',
  'package.json',
  'scripts/check-open-boundary.mjs',
  'server/src/services/plugin-packages.js',
  'server/src/services/provider-registry.js',
];

const PLUGIN_FRAMEWORK_DIR = 'agent/src/plugins';
const PLUGIN_FRAMEWORK_FILES = new Set([
  'base-plugin.js', 'direct-runtime.js', 'external-loader.js', 'local-http.js', 'registry.js',
  // Generic Agent-side sync/reload framework; contains no provider protocol.
  'plugin-sync.js',
]);
const TEXT_EXTENSIONS = /\.(?:js|mjs|cjs|ts|tsx|jsx|vue|py|json|md|txt|ya?ml|html|css|xml|sh|properties|ini|conf|toml|sql|graphql|gql|proto|csv|lock)$/i;
const TEXT_NAMES = new Set(['Dockerfile', 'Makefile', 'LICENSE', 'NOTICE', '.gitignore', '.dockerignore', '.editorconfig', 'start']);
// Dependency/build output is gitignored and never exported. Git objects remain
// authoritative for anything that was ever committed: committed copies are
// still denied by GENERATED_PATH_RE during the history scan.
const LOCAL_ONLY_DIRECTORIES = new Set([
  'node_modules', 'dist', 'coverage', 'artifacts', 'release', 'test-results', 'playwright-report',
]);

// ---------------------------------------------------------------------------
// Reporting.
// ---------------------------------------------------------------------------
const violations = [];
const counts = new Map();
const seen = new Set();
function record(location, target, rule, line) {
  const key = `${location}\u0000${target}\u0000${rule}`;
  if (seen.has(key)) return;
  seen.add(key);
  const entry = { location, path: target, rule };
  if (Number.isInteger(line)) entry.line = line;
  violations.push(entry);
  counts.set(rule, (counts.get(rule) || 0) + 1);
}

function lineAt(text, index) {
  let line = 1;
  for (let i = 0; i < index; i += 1) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

function firstMatchLine(text, lower, needle) {
  const index = lower.indexOf(needle);
  return index < 0 ? undefined : lineAt(text, index);
}

// Returns the rule names that match a text payload. Matched values are never
// returned or printed; only the rule name and location are evidence.
function contentRuleHits(text) {
  const hits = [];
  const lower = text.toLowerCase();
  for (const [rule, values] of CONTENT_RULES) {
    for (const chunks of values) {
      if (lower.includes(chunks.join(''))) { hits.push(rule); break; }
    }
  }
  if (VENDOR_IDENTIFIER_RE.test(text)) hits.push('VENDOR_IDENTIFIER');
  if (VENDOR_CJK_BRANDS.some((brand) => text.includes(brand))) hits.push('VENDOR_IDENTIFIER');
  if (PRIVATE_KEY_RE.test(text)) hits.push('PRIVATE_KEY');
  if (LOCAL_ABSOLUTE_PATH_RE.test(text)) hits.push('PERSONAL_ABSOLUTE_PATH');
  if (SIGNING_SHAPE_RE.test(text)) hits.push('VENDOR_SIGNING_SHAPE');
  for (const match of text.matchAll(URL_RE)) {
    const host = match[1].toLowerCase();
    if (!ALLOWED_HOST_RES.some((pattern) => pattern.test(host))) {
      if (!hits.includes('UNKNOWN_EXTERNAL_HOST')) hits.push('UNKNOWN_EXTERNAL_HOST');
      break;
    }
  }
  return hits;
}

function contentLine(text, rule) {
  const lower = text.toLowerCase();
  if (rule === 'VENDOR_IDENTIFIER') {
    const match = VENDOR_IDENTIFIER_RE.exec(text);
    if (match) return lineAt(text, match.index);
    for (const brand of VENDOR_CJK_BRANDS) {
      const index = text.indexOf(brand);
      if (index >= 0) return lineAt(text, index);
    }
    return undefined;
  }
  if (rule === 'PRIVATE_KEY') {
    const match = PRIVATE_KEY_RE.exec(text);
    return match ? lineAt(text, match.index) : undefined;
  }
  if (rule === 'PERSONAL_ABSOLUTE_PATH') {
    const match = LOCAL_ABSOLUTE_PATH_RE.exec(text);
    return match ? lineAt(text, match.index) : undefined;
  }
  if (rule === 'VENDOR_SIGNING_SHAPE') {
    const match = SIGNING_SHAPE_RE.exec(text);
    return match ? lineAt(text, match.index) : undefined;
  }
  if (rule === 'UNKNOWN_EXTERNAL_HOST') {
    for (const match of text.matchAll(URL_RE)) {
      const host = match[1].toLowerCase();
      if (!ALLOWED_HOST_RES.some((pattern) => pattern.test(host))) return lineAt(text, match.index);
    }
    return undefined;
  }
  for (const [name, values] of CONTENT_RULES) {
    if (name !== rule) continue;
    for (const chunks of values) {
      const line = firstMatchLine(text, lower, chunks.join(''));
      if (line !== undefined) return line;
    }
  }
  return undefined;
}

function scanContent(location, target, text) {
  for (const rule of contentRuleHits(text)) record(location, target, rule, contentLine(text, rule));
}

function scanPath(location, target, { skipTopLevel = false } = {}) {
  const normalized = target.split(path.sep).join('/');
  if (normalized.startsWith('/') || normalized.split('/').some((part) => part === '..' || part === '.' || part === '')) {
    record(location, target, 'UNSAFE_PATH');
    return;
  }
  if (/[\\\u0000-\u001f\u007f]/.test(normalized)) record(location, target, 'UNSAFE_PATH');
  const top = normalized.split('/')[0];
  if (!skipTopLevel && !TOP_LEVEL_ALLOWED.has(top)) record(location, target, 'UNEXPECTED_TOP_LEVEL_ENTRY');
  if (PRIVATE_PROVIDER_PATH_RE.test(normalized)) record(location, target, 'PRIVATE_PROVIDER_PATH');
  if (PRIVATE_ARTIFACT_PATH_RE.test(normalized)) record(location, target, 'PRIVATE_ARTIFACT_PATH');
  if (SENSITIVE_FILE_RE.test(normalized)) record(location, target, 'SENSITIVE_FILE_PATH');
  if (GENERATED_PATH_RE.test(normalized)) record(location, target, 'GENERATED_ARTIFACT_PATH');
}

// ---------------------------------------------------------------------------
// Tree scan.
// ---------------------------------------------------------------------------
const treeFiles = new Set();
let treeFileCount = 0;
function scanTreeFile(absolute, relative) {
  treeFileCount += 1;
  treeFiles.add(relative);
  scanPath('tree', relative);
  const name = path.posix.basename(relative);
  let stat;
  try { stat = lstatSync(absolute); } catch (error) { throw new Error(`TREE_STAT_FAILED ${relative}: ${error.message}`); }
  if (RELEASE_PACKAGE_RE.test(relative)) {
    // Never trust the encoded text: decode with strict validation and scan the
    // decoded package bytes under the normal content rules. A package that
    // cannot be decoded is itself a boundary violation.
    if (stat.size > MAX_RELEASE_B64_BYTES) { record('release-package', relative, 'OVERSIZED_RELEASE_PACKAGE'); return; }
    let encoded;
    try { encoded = readFileSync(absolute, 'utf8'); } catch (error) { throw new Error(`TREE_READ_FAILED ${relative}: ${error.message}`); }
    const cleaned = encoded.replace(/[\s]+/g, '');
    if (!cleaned || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || cleaned.length % 4 !== 0) {
      record('release-package', relative, 'RELEASE_BASE64_INVALID');
      return;
    }
    const decoded = Buffer.from(cleaned, 'base64');
    if (!decoded.length || decoded.toString('base64').replace(/=+$/, '') !== cleaned.replace(/=+$/, '')) {
      record('release-package', relative, 'RELEASE_BASE64_INVALID');
      return;
    }
    scanContent('release-package', relative, decoded.toString('utf8'));
    return;
  }
  if (!TEXT_EXTENSIONS.test(name) && !TEXT_NAMES.has(name)) {
    record('tree', relative, 'UNSCANNED_FILE_TYPE');
    return;
  }
  if (stat.size > MAX_TEXT_BYTES) { record('tree', relative, 'OVERSIZED_TEXT'); return; }
  let data;
  try { data = readFileSync(absolute); } catch (error) { throw new Error(`TREE_READ_FAILED ${relative}: ${error.message}`); }
  if (data.includes(0)) { record('tree', relative, 'BINARY_OR_UNSCANNABLE_TEXT'); return; }
  const text = data.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(data)) { record('tree', relative, 'INVALID_UTF8'); return; }
  scanContent('tree', relative, text);
}

function walkTree(directory, prefix = '', depth = 0) {
  let entries;
  try { entries = readdirSync(directory, { withFileTypes: true }); } catch (error) { throw new Error(`TREE_READDIR_FAILED ${prefix || '.'}: ${error.message}`); }
  for (const entry of entries) {
    const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
    const absolute = path.join(directory, entry.name);
    if (depth === 0 && entry.name === '.git') continue;
    if (entry.isSymbolicLink()) { record('tree', relative, 'SYMLINK_DENIED'); continue; }
    if (entry.isDirectory()) {
      if (LOCAL_ONLY_DIRECTORIES.has(entry.name)) continue;
      if (entry.name === '.git') { record('tree', relative, 'VCS_DIRECTORY_DENIED'); continue; }
      if (relative === PLUGIN_FRAMEWORK_DIR) {
        const names = readdirSync(absolute, { withFileTypes: true });
        for (const child of names) {
          if (child.isDirectory()) record('tree', `${relative}/${child.name}`, 'PROVIDER_IMPLEMENTATION_DIRECTORY');
          else if (child.isFile() && !PLUGIN_FRAMEWORK_FILES.has(child.name)) record('tree', `${relative}/${child.name}`, 'PROVIDER_IMPLEMENTATION_FILE');
        }
      }
      walkTree(absolute, relative, depth + 1);
      continue;
    }
    if (!entry.isFile()) { record('tree', relative, 'SPECIAL_FILE_DENIED'); continue; }
    scanTreeFile(absolute, relative);
  }
}

// ---------------------------------------------------------------------------
// Structure scan: export manifest, required framework files, report claims.
// ---------------------------------------------------------------------------
function readExportReport() {
  const reportPath = path.join(treeRoot, 'EXPORT-REPORT.json');
  let raw;
  try { raw = readFileSync(reportPath, 'utf8'); } catch { record('tree', 'EXPORT-REPORT.json', 'EXPORT_REPORT_MISSING'); return null; }
  let report;
  try { report = JSON.parse(raw); } catch { record('tree', 'EXPORT-REPORT.json', 'INVALID_EXPORT_REPORT'); return null; }
  if (!report || typeof report !== 'object' || !Array.isArray(report.publicSourceManifest)) {
    record('tree', 'EXPORT-REPORT.json', 'INVALID_EXPORT_REPORT');
    return null;
  }
  return report;
}

function verifyStructure() {
  for (const required of REQUIRED_FILES) {
    if (!treeFiles.has(required)) record('tree', required, 'REQUIRED_FILE_MISSING');
  }
  const report = readExportReport();
  if (!report) return;
  const manifest = new Set();
  for (const entry of report.publicSourceManifest) {
    const relative = entry && entry.path;
    if (typeof relative !== 'string' || !relative || relative.startsWith('/') || relative.split('/').some((part) => part === '..' || part === '.' || part === '')) {
      record('tree', 'EXPORT-REPORT.json', 'INVALID_EXPORT_REPORT');
      continue;
    }
    manifest.add(relative);
    if (!treeFiles.has(relative)) record('tree', relative, 'MANIFEST_FILE_MISSING');
  }
  if (typeof report.status !== 'string' || !/^[A-Z][A-Z0-9_]*$/.test(report.status)) {
    record('tree', 'EXPORT-REPORT.json', 'INVALID_EXPORT_REPORT');
  }
  if (report.commitOrPushPerformed !== false) record('tree', 'EXPORT-REPORT.json', 'EXPORT_REPORT_INVALID_CLAIM');
  if (report.buildabilityClaimed !== false) record('tree', 'EXPORT-REPORT.json', 'EXPORT_REPORT_INVALID_CLAIM');
  // A BUILDABLE claim may only exist together with a clean boundary scan. The
  // scan result is not known yet, so this is checked after the scans below.
}

function verifyReportStatusAgainstScan(report) {
  if (!report || typeof report.status !== 'string' || !report.status.startsWith('BUILDABLE')) return;
  if (!violations.length) return;
  record('tree', 'EXPORT-REPORT.json', 'BUILDABLE_REPORT_WITH_BOUNDARY_VIOLATIONS');
}

function verifyStatusDoc(report) {
  if (!report || typeof report.status !== 'string') return;
  let text;
  try { text = readFileSync(path.join(treeRoot, 'docs/EXPORT-STATUS.md'), 'utf8'); } catch { return; }
  const matches = [...text.matchAll(/状态：\*\*([A-Z][A-Z0-9_]*)\*\*/g)];
  if (!matches.length) { record('tree', 'docs/EXPORT-STATUS.md', 'EXPORT_STATUS_DOC_UNREADABLE'); return; }
  const declared = matches[0][1];
  if (matches.length > 1 || declared !== report.status) {
    record('tree', 'docs/EXPORT-STATUS.md', 'EXPORT_STATUS_DOC_MISMATCH');
  }
  if (declared.startsWith('BUILDABLE') && violations.length) {
    record('tree', 'docs/EXPORT-STATUS.md', 'BUILDABLE_REPORT_WITH_BOUNDARY_VIOLATIONS');
  }
}

// ---------------------------------------------------------------------------
// Git object scan. Scans every local object, reachable or dangling, with no
// network access. Blobs, trees, commits, tags and ref names are all inspected.
// ---------------------------------------------------------------------------
function git(args) {
  const result = spawnSync('git', ['-C', historyRoot, ...args], {
    encoding: 'buffer',
    maxBuffer: 1024 * 1024 * 1024,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' },
  });
  if (result.error || result.status !== 0) {
    throw new Error(`GIT_SCAN_FAILED ${args.join(' ')}: ${result.error?.message || result.stderr?.toString('utf8').slice(0, 500)}`);
  }
  return result.stdout;
}

function isBoundaryCheckerSource(text) {
  return text.includes(BOUNDARY_CHECKER_MARKER) && text.startsWith('#!/usr/bin/env node');
}

function scanHistoryBlobContent(label, data) {
  if (data.length > MAX_TEXT_BYTES) { record('git-object', label, 'OVERSIZED_OR_INVALID_HISTORY_BLOB'); return; }
  if (data.includes(0)) { record('git-object', label, 'BINARY_HISTORY_OBJECT'); return; }
  const text = data.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(data)) { record('git-object', label, 'INVALID_UTF8_HISTORY_OBJECT'); return; }
  if (isBoundaryCheckerSource(text)) {
    const match = PRIVATE_KEY_RE.exec(text);
    if (match) record('git-object', label, 'PRIVATE_KEY', lineAt(text, match.index));
    return;
  }
  scanContent('git-object', label, text);
}

function scanGit() {
  const top = git(['rev-parse', '--show-toplevel']).toString('utf8').trim();
  if (path.resolve(top) !== historyRoot) {
    throw new Error(`GIT_ROOT_MISMATCH expected=${historyRoot} actual=${top}`);
  }
  // A shallow clone cannot prove the complete local history is clean; treat it
  // as a scan failure instead of silently passing on partial evidence.
  if (git(['rev-parse', '--is-shallow-repository']).toString('utf8').trim() !== 'false') {
    throw new Error('GIT_HISTORY_SHALLOW; fetch the full history (fetch-depth: 0) before scanning');
  }
  const stats = { blobs: 0, trees: 0, commits: 0, tags: 0 };
  const annotatedTagOids = new Set();
  const refs = git(['for-each-ref', '--format=%(refname)']).toString('utf8').split('\n');
  for (const ref of refs) {
    if (!ref) continue;
    if (ref.startsWith('refs/tags/')) annotatedTagOids.add(git(['rev-parse', ref]).toString('utf8').trim());
    if (VENDOR_IDENTIFIER_RE.test(ref) || PRIVATE_PROVIDER_PATH_RE.test(ref) || PRIVATE_ARTIFACT_PATH_RE.test(ref)) {
      record('git-ref', ref, 'PRIVATE_PROVIDER_REF');
    }
  }
  const pathByOid = new Map();
  const reachable = git(['rev-list', '--objects', '--all']).toString('utf8').split('\n');
  for (const row of reachable) {
    if (!row) continue;
    const split = row.indexOf(' ');
    if (split < 0) continue;
    const oid = row.slice(0, split);
    const file = row.slice(split + 1);
    if (!file) continue; // commits are listed as "<oid> " with no path
    if (!pathByOid.has(oid)) pathByOid.set(oid, file);
    // rev-list also prints an annotated tag object followed by its ref name.
    // That name is metadata, not a repository top-level file; tag contents are
    // still scanned below, and every blob/tree path remains fully checked.
    if (!annotatedTagOids.has(oid)) scanPath('git-history-path', file);
  }
  const commitTreeOids = new Set();
  for (const commitOid of git(['rev-list', '--all']).toString('utf8').split('\n')) {
    if (!commitOid) continue;
    const header = git(['cat-file', 'commit', commitOid]).toString('utf8');
    const treeLine = /^tree ([0-9a-f]{40})$/m.exec(header);
    if (treeLine) commitTreeOids.add(treeLine[1]);
  }
  const listing = git(['cat-file', '--batch-all-objects', '--batch-check=%(objectname) %(objecttype) %(objectsize)']).toString('utf8');
  for (const row of listing.split('\n')) {
    if (!row) continue;
    const [oid, type, sizeText] = row.split(' ');
    const size = Number(sizeText);
    if (!Number.isSafeInteger(size) || size < 0) { record('git-object', oid, 'OVERSIZED_OR_INVALID_HISTORY_BLOB'); continue; }
    if (type === 'blob') {
      stats.blobs += 1;
      if (size > MAX_TEXT_BYTES) { record('git-object', oid, 'OVERSIZED_OR_INVALID_HISTORY_BLOB'); continue; }
      scanHistoryBlobContent(pathByOid.get(oid) || `blob:${oid}`, git(['cat-file', 'blob', oid]));
    } else if (type === 'tree') {
      stats.trees += 1;
      // Every tree is inspected, reachable or dangling, so committed symlinks
      // and submodules cannot hide from the path scan.
      const base = pathByOid.get(oid);
      const isRootTree = commitTreeOids.has(oid);
      const relativeTree = !base && !isRootTree;
      const entries = git(['ls-tree', '-r', '-z', oid]).toString('utf8').split('\0');
      for (const entry of entries) {
        if (!entry) continue;
        const tab = entry.indexOf('\t');
        if (tab < 0) continue;
        const [mode] = entry.slice(0, tab).split(' ');
        const file = entry.slice(tab + 1);
        if (!file) continue;
        const full = isRootTree || relativeTree ? file : `${base}/${file}`;
        if (mode === '120000') record('git-history-path', full, 'SYMLINK_IN_HISTORY');
        if (mode === '160000') record('git-history-path', full, 'SUBMODULE_IN_HISTORY');
        scanPath('git-history-path', full, { skipTopLevel: relativeTree });
      }
    } else if (type === 'commit') {
      stats.commits += 1;
      const raw = git(['cat-file', 'commit', oid]).toString('utf8');
      const blank = raw.indexOf('\n\n');
      const message = blank >= 0 ? raw.slice(blank + 2) : raw;
      scanContent('git-commit', oid, message);
    } else if (type === 'tag') {
      stats.tags += 1;
      scanContent('git-tag', oid, git(['cat-file', 'tag', oid]).toString('utf8'));
    }
  }
  return stats;
}

// ---------------------------------------------------------------------------
// Startup self-test: the checker must never match its own deny signatures.
// ---------------------------------------------------------------------------
function selfTest() {
  const data = readFileSync(SELF_PATH);
  const text = data.toString('utf8');
  const hits = contentRuleHits(text);
  if (hits.length) throw new Error(`SCANNER_SELF_MATCH ${hits.join(',')}`);
}

// ---------------------------------------------------------------------------
// Main.
// ---------------------------------------------------------------------------
function parseArgs(argv) {
  const historyIndex = argv.indexOf('--history-root');
  let historyRoot = process.cwd();
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--history-root') {
      if (!argv[i + 1]) throw new Error('--history-root requires a path');
      historyRoot = argv[i + 1];
      i += 1;
      continue;
    }
    if (argv[i].startsWith('--')) throw new Error(`Unknown option ${argv[i]}`);
    positional.push(argv[i]);
  }
  return { treeRoot: path.resolve(positional[0] || process.cwd()), historyRoot: path.resolve(historyRoot) };
}

let treeRoot = process.cwd();
let historyRoot = process.cwd();
let scanned;
try {
  const options = parseArgs(process.argv.slice(2));
  treeRoot = options.treeRoot;
  historyRoot = options.historyRoot;
  selfTest();
  const rootStat = lstatSync(treeRoot);
  if (!rootStat.isDirectory()) throw new Error(`TREE_ROOT_NOT_DIRECTORY ${treeRoot}`);
  walkTree(treeRoot);
  verifyStructure();
  const report = readExportReport();
  const gitStats = scanGit();
  verifyReportStatusAgainstScan(report);
  verifyStatusDoc(report);
  scanned = {
    treeFiles: treeFileCount,
    gitBlobs: gitStats.blobs,
    gitCommits: gitStats.commits,
    gitTrees: gitStats.trees,
    gitTags: gitStats.tags,
  };
} catch (error) {
  console.error(JSON.stringify({ status: 'OPEN_SOURCE_BOUNDARY_FAILED', fatal: String(error.message) }, null, 2));
  process.exit(2);
}

const byRule = Object.fromEntries([...counts.entries()].sort(([a], [b]) => a.localeCompare(b)));
if (violations.length) {
  console.error(JSON.stringify({
    status: 'OPEN_SOURCE_BOUNDARY_FAILED',
    count: violations.length,
    scanned,
    byRule,
    violations: violations.slice(0, MAX_VIOLATIONS_OUTPUT),
  }, null, 2));
  process.exit(1);
}
console.log(`OPEN_SOURCE_BOUNDARY_OK localFsOnly=true genericPluginFramework=true treeFiles=${scanned.treeFiles} gitObjects=${scanned.gitBlobs + scanned.gitCommits + scanned.gitTrees + scanned.gitTags} network=false`);
