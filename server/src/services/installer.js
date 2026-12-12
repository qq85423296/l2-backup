import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { execFile } from 'node:child_process'
import { ApiError } from '../lib/errors.js'
import { sha256 } from '../lib/crypto.js'
import { nowIso, transaction } from '../db.js'
import { scopedNode } from '../policy.js'
import { requirePermission } from './access-control.js'
import { configuredTrustedPublicKeys } from './plugin-packages.js'

export const MAX_INSTALLATION_LOGS_PER_NODE = 200
export const MAX_INSTALLATION_MESSAGE_LENGTH = 2000
const SAFE_NODE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/
const SAFE_TOKEN = /^[A-Za-z0-9_-]{20,512}$/
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]+/g
const SECRET_ASSIGNMENT = /((?:enrollment[_-]?token|agent[_-]?token|backup[_-]?master[_-]?key|master[_-]?key|auth[_-]?key|data[_-]?key|token|password|secret)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi
const TOKEN_ARGUMENT = /(--token(?:=|\s+))(?:"[^"]*"|'[^']*'|[^\s]+)/gi
const TOKEN_QUERY = /([?&](?:enrollmentToken|agentToken|token|key)=)[^&#\s]+/gi

// This response is deliberately static. Deployment-specific coordinates and
// credentials exist only in installer arguments on the target machine.
export const INSTALLER_SCRIPT = String.raw`#!/usr/bin/env bash
# L2云备份 agent installer. No server address or credential is embedded here.
set -Eeuo pipefail
set +x
umask 077

SERVER=''
NODE_ID=''
NODE_NAME=''
TOKEN=''
SOURCE_ROOT=''
INSTALL_DIR='/opt/l2-cloud-backup-agent'
DATA_DIR='/var/lib/l2-cloud-backup-agent'
SERVICE_NAME='l2-cloud-backup-agent.service'
LOG_SEQUENCE=0
CURRENT_STEP='参数校验'
WORK_DIR=''

usage() {
  cat <<'USAGE'
用法: install.sh --server URL --node-id ID --token TOKEN [选项]

必需参数:
  --server URL       控制中心 HTTP(S) 基础地址
  --node-id ID       控制中心创建的节点 ID
  --token TOKEN      当前一次性注册令牌（不会写入日志）

选项:
  --name NAME        节点显示名称（默认为节点 ID）
  --install-dir DIR  程序安装目录（默认 /opt/l2-cloud-backup-agent）
  --data-dir DIR     私有数据目录（默认 /var/lib/l2-cloud-backup-agent）
  --allow-root DIR   允许备份的源目录（必填）
  -h, --help         显示本帮助

生成的 BACKUP_MASTER_KEY 只保留在本机。请安全备份 0600 权限的密钥文件
和服务环境文件：丢失它们将导致加密备份无法恢复。控制中心不会收到主密钥。
备份下载目录默认为数据目录下的 downloads，由 Agent 自动创建并经心跳上报。
外部插件目录默认为数据目录下的 plugins，由安装器创建（0700），升级与重装
不清空其中已安装插件；Agent 通过心跳声明自动同步控制面分发的插件。
USAGE
}

fail() {
  local message="$1"
  printf '[installer] ERROR: %s\n' "$message" >&2
  send_log "ERROR: $message"
  exit 1
}

send_log() {
  # Messages passed to this function are static and contain no argument values.
  # The token is accepted only in the JSON request body and is sent on stdin so
  # it does not appear in curl's process arguments or in captured curl output.
  local message="$1"
  local payload
  LOG_SEQUENCE=$((LOG_SEQUENCE + 1))
  payload=$(printf '{"nodeId":"%s","token":"%s","message":"%s","sequence":%d}' \
    "$NODE_ID" "$TOKEN" "$message" "$LOG_SEQUENCE")
  printf '%s' "$payload" | curl --fail --silent --show-error \
    --connect-timeout 5 --max-time 10 \
    --header 'Content-Type: application/json' --data-binary @- \
    --url "$SERVER/api/agent-installer/log" >/dev/null 2>&1 || true
}

log_step() {
  printf '[installer] %s\n' "$1"
  send_log "$1"
}

on_error() {
  local status=$?
  trap - ERR
  printf '[installer] 错误：步骤 %s 失败\n' "$CURRENT_STEP" >&2
  send_log "错误：安装步骤 $CURRENT_STEP 失败"
  exit "$status"
}

cleanup() {
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then rm -rf -- "$WORK_DIR"; fi
}

download() {
  local url="$1"
  local output="$2"
  curl --fail --location --silent --show-error --retry 3 \
    --connect-timeout 15 --max-time 600 \
    --header "X-Agent-Node-Id: $NODE_ID" --header "X-Agent-Enrollment-Token: $TOKEN" \
    --output "$output" --url "$url"
}

download_official() {
  local url="$1"
  local output="$2"
  curl --fail --location --silent --show-error --retry 3 \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --connect-timeout 15 --max-time 600 --output "$output" --url "$url"
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "缺少必需命令：$1"
}

validate_directory() {
  local value="$1"
  local label="$2"
  [[ "$value" =~ ^/[A-Za-z0-9._/-]+$ ]] || fail "$label 必须是安全的 POSIX 绝对路径"
  [[ "$value" != '/' && "$value" != */ && "$value" != *//* ]] || fail "$label 不是规范化路径"
  [[ "$value" != */.. && "$value" != */../* && "$value" != */. && "$value" != */./* ]] \
    || fail "$label 不得包含 . 或 .. 路径段"
}

verify_artifact() {
  local archive="$1"
  local checksum_file="$2"
  local expected actual
  expected=$(awk 'NR == 1 { print $1 }' "$checksum_file")
  [[ "$expected" =~ ^[0-9A-Fa-f]{64}$ ]] || fail 'Agent 校验文件无效'
  expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
  actual=$(sha256sum "$archive" | awk '{ print $1 }')
  [[ "$actual" == "$expected" ]] || fail 'Agent 安装包 SHA-256 校验失败'
}

verify_official_archive() {
  local archive="$1"
  local sums="$2"
  local archive_name="$3"
  local expected actual
  expected=$(awk -v name="$archive_name" '$2 == name { print $1 }' "$sums")
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || fail '官方 Node.js SHASUMS 条目缺失'
  actual=$(sha256sum "$archive" | awk '{ print $1 }')
  [[ "$actual" == "$expected" ]] || fail '官方 Node.js SHA-256 校验失败'
}

verify_trusted_keys() {
  # The downloaded manifest must parse as JSON and every entry must be a real
  # Ed25519 public key (SPKI PEM or 32-byte base64) under a safe keyId. An empty
  # key list stays valid so unsigned-only deployments keep working; any invalid
  # JSON or non-Ed25519 key fails the whole installation. Normalized bytes are
  # captured into shell memory only; they are never printed or sent to send_log.
  local source_file="$1"
  local normalized
  normalized=$(L2_TRUSTED_KEYS_FILE="$source_file" "$NODE_BIN" <<'NODE'
const fs = require('node:fs')
const { createPublicKey } = require('node:crypto')
const SAFE_KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/
let parsed
try { parsed = JSON.parse(fs.readFileSync(process.env.L2_TRUSTED_KEYS_FILE, 'utf8')) } catch { process.exit(1) }
const keys = Array.isArray(parsed) ? parsed : (parsed && Array.isArray(parsed.keys) ? parsed.keys : null)
if (!keys) process.exit(1)
for (const item of keys) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) process.exit(1)
  if (typeof item.keyId !== 'string' || !SAFE_KEY_ID.test(item.keyId)) process.exit(1)
  if (typeof item.publicKey !== 'string' || !item.publicKey) process.exit(1)
  try {
    let key
    if (item.publicKey.includes('-----BEGIN PUBLIC KEY-----')) key = createPublicKey(item.publicKey)
    else {
      const raw = Buffer.from(item.publicKey, 'base64')
      if (raw.length !== 32 || raw.toString('base64') !== item.publicKey) throw new Error('invalid key')
      key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') } })
    }
    if (key.asymmetricKeyType !== 'ed25519') process.exit(1)
  } catch { process.exit(1) }
}
process.stdout.write(JSON.stringify({ keys: keys.map(item => ({ keyId: item.keyId, publicKey: item.publicKey })) }))
NODE
  ) || return 1
  [[ -n "$normalized" ]] || return 1
  printf '%s\n' "$normalized"
}

select_node() {
  local candidate version_home node_archive node_arch sums archive_path
  if candidate=$(command -v node 2>/dev/null) && \
    "$candidate" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 24 ? 0 : 1)' \
    >/dev/null 2>&1; then
    NODE_BIN="$candidate"
    return
  fi

  for candidate in "$INSTALL_DIR"/runtime/node-v24.*-linux-*/bin/node; do
    if [[ -x "$candidate" ]] && "$candidate" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 24 ? 0 : 1)' >/dev/null 2>&1; then
      NODE_BIN="$candidate"
      log_step '复用已安装的 Node.js 运行时'
      return
    fi
  done

  case "$(uname -m)" in
    x86_64|amd64) node_arch='x64' ;;
    aarch64|arm64) node_arch='arm64' ;;
    armv7l) node_arch='armv7l' ;;
    *) fail '当前 CPU 架构没有可用的官方 Node.js 24 二进制' ;;
  esac

  log_step '正在下载官方 Node.js 24 与已发布 SHASUMS256.txt'
  sums="$WORK_DIR/SHASUMS256.txt"
  download_official 'https://nodejs.org/dist/latest-v24.x/SHASUMS256.txt' "$sums"
  node_archive=$(awk -v arch="$node_arch" \
    '$2 ~ ("^node-v24\\.[0-9]+\\.[0-9]+-linux-" arch "\\.tar\\.gz$") { print $2 }' "$sums")
  [[ "$node_archive" =~ ^node-v24\.[0-9]+\.[0-9]+-linux-(x64|arm64|armv7l)\.tar\.gz$ ]] \
    || fail '无法选定唯一的官方 Node.js 24 归档'
  archive_path="$WORK_DIR/$node_archive"
  download_official "https://nodejs.org/dist/latest-v24.x/$node_archive" "$archive_path"
  verify_official_archive "$archive_path" "$sums" "$node_archive"
  mkdir -p "$WORK_DIR/node-runtime"
  tar -xzf "$archive_path" -C "$WORK_DIR/node-runtime" --strip-components=1 \
    --no-same-owner --no-same-permissions
  install -d -m 0755 "$INSTALL_DIR/runtime"
  version_home="$INSTALL_DIR/runtime/$(printf '%s' "$node_archive" | sed 's/\.tar\.gz$//')"
  if [[ ! -x "$version_home/bin/node" ]]; then
    [[ ! -e "$version_home" ]] || fail 'Node.js 运行时目标已存在但不完整'
    mv "$WORK_DIR/node-runtime" "$version_home"
  fi
  NODE_BIN="$version_home/bin/node"
  "$NODE_BIN" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 24 ? 0 : 1)' \
    >/dev/null 2>&1 || fail '下载的 Node.js 运行时不满足 24 或更高版本'
  log_step '官方 Node.js 24 校验和运行时验证通过'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server|--node-id|--name|--install-dir|--data-dir|--token|--allow-root)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      case "$1" in
        --server) SERVER="$2" ;;
        --node-id) NODE_ID="$2" ;;
        --name) NODE_NAME="$2" ;;
        --install-dir) INSTALL_DIR="$2" ;;
        --data-dir) DATA_DIR="$2" ;;
        --token) TOKEN="$2" ;;
        --allow-root) SOURCE_ROOT="$2" ;;
      esac
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

[[ -n "$SERVER" && -n "$NODE_ID" && -n "$TOKEN" ]] || { usage >&2; exit 2; }
[[ -n "$NODE_NAME" ]] || NODE_NAME="$NODE_ID"
[[ "$SERVER" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] || fail '--server 必须是不含凭据、查询或片段的 HTTP(S) 地址'
SERVER=$(printf '%s' "$SERVER" | sed 's:/*$::')
[[ "$SERVER" != 'http:' && "$SERVER" != 'https:' ]] || fail '--server 地址不完整'
[[ "$NODE_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$ ]] || fail '--node-id 格式无效'
[[ "$TOKEN" =~ ^[A-Za-z0-9_-]{20,512}$ ]] || fail '--token 格式无效'
[[ "$NODE_NAME" =~ ^[^\"\\[:cntrl:]]{1,200}$ ]] || fail '--name 含有无效字符'
validate_directory "$INSTALL_DIR" '--install-dir'
validate_directory "$DATA_DIR" '--data-dir'
validate_directory "$SOURCE_ROOT" '--allow-root'
[[ $(id -u) -eq 0 ]] || fail '安装 systemd 服务需要 root 权限'

for required in curl awk sed tar sha256sum systemctl uname mktemp install stat tr; do require_command "$required"; done
trap on_error ERR
trap cleanup EXIT

log_step '安装参数校验通过'
CURRENT_STEP='目录准备'
install -d -m 0755 "$INSTALL_DIR"
# The plugin directory is independent persistent data: installers and upgrades
# must never clear it, so it is created next to state/repository/restore and is
# not touched again by any later step of this script.
install -d -m 0700 "$DATA_DIR" "$DATA_DIR/state" "$DATA_DIR/repository" "$DATA_DIR/restore" "$DATA_DIR/plugins"
if [[ ! -d "$SOURCE_ROOT" ]]; then install -d -m 0755 "$SOURCE_ROOT"; fi
[[ ! -L "$SOURCE_ROOT" ]] || fail '--allow-root 不得是符号链接'
WORK_DIR=$(mktemp -d)

CURRENT_STEP='Node 运行时'
NODE_BIN=''
select_node

CURRENT_STEP='Agent 下载'
log_step '正在下载 Agent 安装包与 SHA-256 校验值'
download "$SERVER/api/agent-installer/agent.tar.gz" "$WORK_DIR/agent.tar.gz"
download "$SERVER/api/agent-installer/agent.tar.gz.sha256" "$WORK_DIR/agent.tar.gz.sha256"
verify_artifact "$WORK_DIR/agent.tar.gz" "$WORK_DIR/agent.tar.gz.sha256"
log_step 'Agent 安装包 SHA-256 校验通过'

CURRENT_STEP='插件受信公钥'
# The control plane distributes its current Ed25519 plugin trust store to the
# fixed Agent fallback location (<pluginDir>/../control), so the same one-line
# command that installs the agent also installs signed-plugin verification.
# Download failure, invalid JSON, or a non-Ed25519 key fails the installation;
# an empty key list is valid so unsigned-only deployments keep working. An
# existing valid trust file is persistent node configuration: upgrades and
# reinstalls keep it byte-for-byte, and only a fresh node without one writes
# the downloaded manifest atomically. A control symlink is rejected before any
# write so a redirected control directory can never plant trust material
# outside $DATA_DIR.
TRUSTED_KEYS_FILE="$DATA_DIR/control/plugin-trusted-public-keys.json"
[[ ! -L "$DATA_DIR/control" ]] || fail '插件受信公钥目录不得是符号链接'
[[ ! -L "$TRUSTED_KEYS_FILE" && ! -L "$DATA_DIR/control/.plugin-trusted-public-keys.json.new" ]] \
  || fail '插件受信公钥目标不得是符号链接'
log_step '正在下载插件受信公钥清单'
download "$SERVER/api/agent-installer/plugin-trusted-public-keys.json" "$WORK_DIR/plugin-trusted-public-keys.json"
if ! NORMALIZED_TRUSTED_KEYS=$(verify_trusted_keys "$WORK_DIR/plugin-trusted-public-keys.json"); then
  fail '插件受信公钥清单无效：必须是 Ed25519 公钥的 JSON'
fi
if [[ -e "$DATA_DIR/control" ]]; then
  [[ -d "$DATA_DIR/control" ]] || fail '插件受信公钥目录无效'
else
  install -d -m 0700 "$DATA_DIR/control"
fi
if [[ -e "$TRUSTED_KEYS_FILE" ]]; then
  # Any existing path here must be a regular non-symlink file: a directory or
  # special placeholder would make the mv below "succeed" without ever
  # installing the trust store, so it fails closed instead.
  [[ -f "$TRUSTED_KEYS_FILE" && ! -L "$TRUSTED_KEYS_FILE" ]] || fail '已有插件受信公钥目标不是普通文件'
  # The preserved configuration is checked with the same Ed25519 rules; an
  # invalid existing file fails closed and is never silently replaced.
  if ! verify_trusted_keys "$TRUSTED_KEYS_FILE" >/dev/null; then
    fail '已有插件受信公钥文件无效：必须是 Ed25519 公钥的 JSON'
  fi
  log_step '已有插件受信公钥文件有效；升级与重装保持原样'
else
  printf '%s\n' "$NORMALIZED_TRUSTED_KEYS" > "$DATA_DIR/control/.plugin-trusted-public-keys.json.new"
  chmod 0600 "$DATA_DIR/control/.plugin-trusted-public-keys.json.new"
  mv "$DATA_DIR/control/.plugin-trusted-public-keys.json.new" "$TRUSTED_KEYS_FILE"
  log_step '插件受信公钥清单校验并写入完成'
fi

CURRENT_STEP='Agent 解包'
mkdir -p "$WORK_DIR/unpacked"
if tar -tzf "$WORK_DIR/agent.tar.gz" | awk 'BEGIN { bad=0 } /^\// || /(^|\/)\.\.($|\/)/ { bad=1 } END { exit bad ? 0 : 1 }'; then
  fail 'Agent 归档包含不安全路径'
fi
if tar -tvzf "$WORK_DIR/agent.tar.gz" | awk 'BEGIN { found=0 } $1 ~ /^[lh]/ { found=1 } END { exit found ? 0 : 1 }'; then
  fail 'Agent 归档不得包含符号链接或硬链接'
fi
tar -xzf "$WORK_DIR/agent.tar.gz" -C "$WORK_DIR/unpacked" --no-same-owner --no-same-permissions
[[ -f "$WORK_DIR/unpacked/agent/src/index.js" && ! -L "$WORK_DIR/unpacked/agent/src/index.js" ]] \
  || fail 'Agent 归档缺少 agent/src/index.js'

CURRENT_STEP='依赖预检'
# Keep argv[1] distinct from the imported entry so its CLI main does not run.
if ! "$NODE_BIN" --input-type=module -e 'await import((await import("node:url")).pathToFileURL(process.argv[2]).href)' l2-import-check "$WORK_DIR/unpacked/agent/src/index.js"; then
  fail 'Agent 运行时依赖不完整'
fi
log_step 'Agent 运行时导入验证通过'

CURRENT_STEP='文件安装'
# Stop the old process before changing its code or state. Preserve all previous
# application files until the complete replacement has activated successfully.
for component in package.json server agent; do
  [[ -e "$WORK_DIR/unpacked/$component" && ! -L "$INSTALL_DIR/$component" ]] \
    || fail 'Agent 应用组件缺失或目标是符号链接'
done
systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
install -d -m 0700 "$WORK_DIR/previous"
ACTIVATED_FILES=''
restore_application() {
  for activated in $ACTIVATED_FILES; do
    mv "$INSTALL_DIR/$activated" "$WORK_DIR/unpacked/$activated"
    [[ ! -e "$WORK_DIR/previous/$activated" ]] || mv "$WORK_DIR/previous/$activated" "$INSTALL_DIR/$activated"
  done
}
for component in package.json server agent; do
  if [[ -e "$INSTALL_DIR/$component" ]]; then
    if ! mv "$INSTALL_DIR/$component" "$WORK_DIR/previous/$component"; then
      restore_application
      fail '无法保留旧应用文件'
    fi
  fi
  if mv "$WORK_DIR/unpacked/$component" "$INSTALL_DIR/$component"; then
    ACTIVATED_FILES="$component $ACTIVATED_FILES"
  else
    [[ ! -e "$WORK_DIR/previous/$component" ]] || mv "$WORK_DIR/previous/$component" "$INSTALL_DIR/$component"
    restore_application
    fail '无法启用新的 Agent 文件；已恢复旧版本'
  fi
done
log_step 'Agent 文件安装完成'

CURRENT_STEP='凭据写入'
TOKEN_FILE="$DATA_DIR/enrollment.token"
MASTER_KEY_FILE="$DATA_DIR/backup-master-key"
ENVIRONMENT_FILE="$DATA_DIR/agent.env"
[[ ! -L "$TOKEN_FILE" && ! -L "$MASTER_KEY_FILE" && ! -L "$ENVIRONMENT_FILE" ]] \
  || fail '凭据目标不得是符号链接'
printf '%s\n' "$TOKEN" > "$DATA_DIR/.enrollment-token.new"
chmod 0600 "$DATA_DIR/.enrollment-token.new"
mv "$DATA_DIR/.enrollment-token.new" "$TOKEN_FILE"
if [[ -e "$MASTER_KEY_FILE" ]]; then
  [[ -f "$MASTER_KEY_FILE" ]] || fail '主密钥目标不是普通文件'
  chmod 0600 "$MASTER_KEY_FILE"
  MASTER_KEY=$(<"$MASTER_KEY_FILE")
else
  MASTER_KEY=$("$NODE_BIN" -e 'process.stdout.write("base64:" + require("node:crypto").randomBytes(32).toString("base64"))')
  printf '%s\n' "$MASTER_KEY" > "$DATA_DIR/.backup-master-key.new"
  chmod 0600 "$DATA_DIR/.backup-master-key.new"
  mv "$DATA_DIR/.backup-master-key.new" "$MASTER_KEY_FILE"
fi
[[ "$MASTER_KEY" =~ ^base64:[A-Za-z0-9+/]{43}=$ ]] || fail '现有本地主密钥格式无效'
chmod 0600 "$MASTER_KEY_FILE"
{
  printf 'AGENT_CONTROL_URL=%s\n' "$SERVER"
  printf 'AGENT_NODE_ID=%s\n' "$NODE_ID"
  printf 'AGENT_NODE_NAME="%s"\n' "$NODE_NAME"
  printf 'AGENT_STATE_DIR=%s\n' "$DATA_DIR/state"
  printf 'AGENT_DATA_DIR=%s\n' "$DATA_DIR"
  printf 'AGENT_INSTALL_DIR=%s\n' "$INSTALL_DIR"
  printf 'AGENT_SERVICE_NAME=%s\n' "$SERVICE_NAME"
  printf 'AGENT_SOURCE_ROOTS=%s\n' "$SOURCE_ROOT"
  printf 'AGENT_REPOSITORY_ROOT=%s\n' "$DATA_DIR/repository"
  printf 'AGENT_RESTORE_ROOT=%s\n' "$DATA_DIR/restore"
  printf 'AGENT_DOWNLOAD_ROOT=%s\n' "$DATA_DIR/downloads"
  printf 'L2_PLUGIN_DIR=%s\n' "$DATA_DIR/plugins"
  printf 'AGENT_ENROLLMENT_TOKEN_FILE=%s\n' "$TOKEN_FILE"
  printf 'BACKUP_MASTER_KEY=%s\n' "$MASTER_KEY"
  printf 'AGENT_PROVIDER=local-fs\n'
} > "$DATA_DIR/.agent.env.new"
chmod 0600 "$DATA_DIR/.agent.env.new"
mv "$DATA_DIR/.agent.env.new" "$ENVIRONMENT_FILE"
if [[ -e "$DATA_DIR/state/identity.json" ]]; then
  PREVIOUS_STATE=$(mktemp -d "$DATA_DIR/state.previous-XXXXXXXX")
  # A fresh installer token must establish a fresh identity even for the same
  # node ID. Keep the complete old state for recovery and preserve backup data.
  mv "$DATA_DIR/state" "$PREVIOUS_STATE/state"
  install -d -m 0700 "$DATA_DIR/state"
  log_step '已保留旧节点身份；将重新注册'
fi
log_step '受保护的令牌、本地备份密钥与服务环境已写入'
log_step '请安全备份本地 backup-master-key 与 agent.env；密钥丢失将无法恢复备份'

CURRENT_STEP='服务配置'
cat > "/etc/systemd/system/$SERVICE_NAME" <<UNIT
[Unit]
Description=L2云备份 Agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/agent
EnvironmentFile=$ENVIRONMENT_FILE
ExecStart=$NODE_BIN $INSTALL_DIR/agent/src/index.js
Restart=always
RestartSec=5
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "/etc/systemd/system/$SERVICE_NAME"
systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl restart "$SERVICE_NAME"
log_step 'systemd 服务已启用并启动'

CURRENT_STEP='注册'
for ((attempt = 0; attempt < 30; attempt += 1)); do
  [[ -f "$DATA_DIR/state/identity.json" ]] && break
  systemctl is-active --quiet "$SERVICE_NAME" || fail 'Agent 服务在注册完成前退出'
  sleep 2
done
if [[ -f "$DATA_DIR/state/identity.json" ]]; then
  rm -f -- "$TOKEN_FILE"
  log_step '注册完成；一次性令牌文件已删除'
else
  log_step '注册待完成；受保护的一次性令牌文件已保留'
fi
CURRENT_STEP='完成'
log_step 'Agent 安装完成'
`

export function ensureInstallerSchema(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS installation_logs (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    enrollment_token_id TEXT NOT NULL REFERENCES enrollment_tokens(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 1000000),
    message TEXT NOT NULL CHECK(length(message) BETWEEN 1 AND ${MAX_INSTALLATION_MESSAGE_LENGTH}),
    created_at TEXT NOT NULL,
    UNIQUE(enrollment_token_id, sequence)
  );
  CREATE INDEX IF NOT EXISTS idx_installation_logs_node ON installation_logs(node_id,created_at);`)
}

export function sanitizeInstallationMessage(value, token = '') {
  if (typeof value !== 'string' || !value.trim() || value.length > MAX_INSTALLATION_MESSAGE_LENGTH) {
    throw new ApiError(400, 'INSTALLER_LOG_INVALID', '安装日志 message 必须是 1–2000 字符的字符串')
  }
  let message = value
  if (token) message = message.split(token).join('[REDACTED]')
  message = message
    .replace(TOKEN_ARGUMENT, '$1[REDACTED]')
    .replace(SECRET_ASSIGNMENT, '$1[REDACTED]')
    .replace(TOKEN_QUERY, '$1[REDACTED]')
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]')
    .replace(CONTROL_CHARACTERS, ' ')
    .replace(/[ \t]{2,}/g, ' ')
    .trim()
  if (!message) throw new ApiError(400, 'INSTALLER_LOG_INVALID', '安装日志 message 脱敏后不能为空')
  return message
}

function validEnrollment(db, nodeId, token) {
  if (typeof nodeId !== 'string' || !SAFE_NODE_ID.test(nodeId) || typeof token !== 'string' || !SAFE_TOKEN.test(token)) {
    throw new ApiError(401, 'INSTALLER_AUTH_INVALID', '节点或注册令牌无效、过期或已使用')
  }
  const enrollment = db.prepare(`SELECT e.id,e.node_id FROM enrollment_tokens e
    JOIN nodes n ON n.id=e.node_id
    WHERE e.token_hash=? AND e.node_id=? AND e.used_at IS NULL AND e.expires_at>?
      AND n.enabled=1 AND n.deleted_at IS NULL`).get(sha256(token), nodeId, nowIso())
  if (!enrollment) throw new ApiError(401, 'INSTALLER_AUTH_INVALID', '节点或注册令牌无效、过期或已使用')
  return enrollment
}

export function recordInstallationLog(db, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'INSTALLER_LOG_INVALID', '安装日志请求体必须是 JSON 对象')
  }
  const token = typeof body.token === 'string' ? body.token : ''
  const enrollment = validEnrollment(db, body.nodeId, token)
  if (!Number.isSafeInteger(body.sequence) || body.sequence < 1 || body.sequence > 1000000) {
    throw new ApiError(400, 'INSTALLER_LOG_INVALID', '安装日志 sequence 必须是 1–1000000 的安全整数')
  }
  const message = sanitizeInstallationMessage(body.message, token)
  return transaction(db, () => {
    const existing = db.prepare('SELECT * FROM installation_logs WHERE enrollment_token_id=? AND sequence=?')
      .get(enrollment.id, body.sequence)
    if (existing) {
      if (existing.node_id !== enrollment.node_id || existing.message !== message) {
        throw new ApiError(409, 'INSTALLER_LOG_SEQUENCE_CONFLICT', '相同安装日志 sequence 不能携带不同内容')
      }
      return { accepted: true, duplicate: true, sequence: body.sequence }
    }
    const id = randomUUID()
    db.prepare(`INSERT INTO installation_logs(id,node_id,enrollment_token_id,sequence,message,created_at)
      VALUES(?,?,?,?,?,?)`).run(id, enrollment.node_id, enrollment.id, body.sequence, message, nowIso())
    db.prepare(`DELETE FROM installation_logs WHERE node_id=? AND rowid NOT IN (
      SELECT rowid FROM installation_logs WHERE node_id=? ORDER BY rowid DESC LIMIT ?
    )`).run(enrollment.node_id, enrollment.node_id, MAX_INSTALLATION_LOGS_PER_NODE)
    return { accepted: true, duplicate: false, sequence: body.sequence }
  })
}

export function listInstallationLogs(db, auth, nodeId) {
  const node = scopedNode(db, auth, nodeId)
  requirePermission(db, auth, 'run.read', { nodeId: node.id })
  const items = db.prepare(`SELECT id,sequence,message,created_at FROM (
      SELECT rowid,id,sequence,message,created_at FROM installation_logs
      WHERE node_id=? ORDER BY rowid DESC LIMIT ?
    ) ORDER BY rowid`).all(node.id, MAX_INSTALLATION_LOGS_PER_NODE)
    .map(row => ({ id: row.id, sequence: row.sequence, message: row.message, createdAt: row.created_at }))
  const enrollment = db.prepare('SELECT used_at FROM enrollment_tokens WHERE node_id=? ORDER BY rowid DESC LIMIT 1').get(nodeId)
  const registered = Boolean(node.agent_token_hash && enrollment?.used_at
    && node.last_heartbeat && node.last_heartbeat >= enrollment.used_at)
  return { items, registered }
}

export function serveInstallScript(req, res) {
  if (!['GET', 'HEAD'].includes(req.method)) throw new ApiError(405, 'METHOD_NOT_ALLOWED', '安装脚本仅支持 GET')
  const payload = Buffer.from(INSTALLER_SCRIPT)
  res.writeHead(200, {
    'Content-Type': 'text/x-shellscript; charset=utf-8',
    'Content-Length': payload.length,
    'Content-Disposition': 'inline; filename="install.sh"',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'",
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
  })
  res.end(req.method === 'HEAD' ? undefined : payload)
}

// Trust distribution within the installer boundary: the same enrollment-token
// contract as the agent artifacts (valid, unused, node-bound, enabled node).
// The response is the server's currently normalized Ed25519 plugin trust store
// ({ keys: [{ keyId, publicKey }] }); an empty key list is a valid response for
// unsigned-only deployments. Only keyId/publicKey ever leave the server — no
// private material and no environment values.
export function serveInstallerTrustedKeys(req, res, db, config) {
  if (!['GET', 'HEAD'].includes(req.method)) throw new ApiError(405, 'METHOD_NOT_ALLOWED', '插件受信公钥仅支持 GET')
  validEnrollment(db, req.headers['x-agent-node-id'], req.headers['x-agent-enrollment-token'])
  const payload = Buffer.from(JSON.stringify({ keys: configuredTrustedPublicKeys(config) }))
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': payload.length,
    'Content-Disposition': 'inline; filename="plugin-trusted-public-keys.json"',
    'Cache-Control': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
  })
  res.end(req.method === 'HEAD' ? undefined : payload)
}

const installerBuilds = new Map()

async function ensureCurrentInstallerArtifact(config) {
  const coreRoot = config.updateCoreRoot
  const artifactDir = config.installerArtifactDir
  if (!coreRoot || !artifactDir) throw new ApiError(503, 'INSTALLER_ARTIFACT_BUILD_FAILED', '当前 Agent 安装包生成路径未配置')
  const key = `${coreRoot}\0${artifactDir}`
  let building = installerBuilds.get(key)
  if (!building) {
    const builder = path.join(coreRoot, 'scripts', 'build-agent-installer.mjs')
    building = new Promise((resolve, reject) => {
      execFile(process.execPath, [builder, '--output', artifactDir], {
        cwd: coreRoot, timeout: 30000, maxBuffer: 1024 * 1024, windowsHide: true,
      }, error => error ? reject(error) : resolve())
    })
    installerBuilds.set(key, building)
  }
  try {
    await building
  } catch {
    installerBuilds.delete(key)
    throw new ApiError(503, 'INSTALLER_ARTIFACT_BUILD_FAILED', '当前 Agent 安装包生成失败，请检查程序目录写权限和 tar 命令')
  }
  return artifactDir
}

export async function serveInstallerArtifact(req, res, db, config, artifact) {
  if (!['GET', 'HEAD'].includes(req.method)) throw new ApiError(405, 'METHOD_NOT_ALLOWED', '安装制品仅支持 GET')
  validEnrollment(db, req.headers['x-agent-node-id'], req.headers['x-agent-enrollment-token'])
  const artifactDir = await ensureCurrentInstallerArtifact(config)
  const names = { archive: 'agent.tar.gz', checksum: 'agent.tar.gz.sha256' }
  const name = names[artifact]
  if (!name || !artifactDir) throw new ApiError(404, 'INSTALLER_ARTIFACT_NOT_FOUND', '安装制品不存在')
  let file
  try {
    const installerRoot = fs.realpathSync.native(artifactDir)
    const candidate = path.join(installerRoot, name)
    const real = fs.realpathSync.native(candidate)
    if (path.dirname(real) !== installerRoot || path.basename(real) !== name) throw new Error('unsafe artifact')
    const stat = fs.lstatSync(real)
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('unsafe artifact')
    file = { path: real, size: stat.size }
  } catch {
    throw new ApiError(404, 'INSTALLER_ARTIFACT_NOT_FOUND', '安装制品不存在')
  }
  res.writeHead(200, {
    'Content-Type': artifact === 'archive' ? 'application/gzip' : 'text/plain; charset=utf-8',
    'Content-Length': file.size,
    'Content-Disposition': `attachment; filename="${name}"`,
    'Cache-Control': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
  })
  if (req.method === 'HEAD') { res.end(); return }
  await new Promise((resolve, reject) => {
    const stream = createReadStream(file.path)
    stream.on('error', reject)
    stream.on('end', resolve)
    stream.pipe(res)
  })
}
