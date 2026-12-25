#!/usr/bin/env bash
set -euo pipefail
umask 022

# AuditCraft — Linux Chrome/Chromium/Brave/Edge Native Messaging Host Installer
# Usage: ./scripts/install-native-host.sh <32-char-extension-id> [user|system] [optional-bin-path]

EXT_ID="${1:-}"
SCOPE="${2:-user}"
CUSTOM_BIN="${3:-}"

if [[ "${EXT_ID}" == "--uninstall" ]]; then
  if [[ "${SCOPE}" != "user" && "${SCOPE}" != "system" ]]; then
    echo "ERROR: Invalid scope '${SCOPE}'. Expected 'user' or 'system'." >&2
    exit 1
  fi
  if [[ "${SCOPE}" == "system" ]]; then
    if [[ "${EUID}" -ne 0 ]]; then
      echo "ERROR: system uninstall requires root privileges (run with sudo)." >&2
      exit 1
    fi
    MANIFEST_DIRS=(
      "/etc/opt/chrome/native-messaging-hosts"
      "/etc/chromium/native-messaging-hosts"
      "/etc/opt/edge/native-messaging-hosts"
      "/etc/opt/BraveSoftware/Brave-Browser/native-messaging-hosts"
    )
    GENERATED_WRAPPER="/usr/local/bin/ormvaa-native-host"
  else
    if [[ "${EUID}" -eq 0 ]]; then
      echo "ERROR: Do not run user-scope uninstall as root." >&2
      exit 1
    fi
    MANIFEST_DIRS=(
      "${HOME}/.config/google-chrome/NativeMessagingHosts"
      "${HOME}/.config/chromium/NativeMessagingHosts"
      "${HOME}/.config/microsoft-edge/NativeMessagingHosts"
      "${HOME}/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
    )
    GENERATED_WRAPPER="${HOME}/.local/bin/ormvaa-native-host"
  fi
  for dir in "${MANIFEST_DIRS[@]}"; do
    target="${dir}/ma.ormvaa.cyberaudit.host.json"
    if [[ -e "${target}" && ! -L "${target}" ]]; then
      rm -f "${target}"
    fi
  done
  if [[ -e "${GENERATED_WRAPPER}" && ! -L "${GENERATED_WRAPPER}" ]]; then
    rm -f "${GENERATED_WRAPPER}"
  fi
  echo "Uninstalled ma.ormvaa.cyberaudit.host (${SCOPE} scope)."
  exit 0
fi

if [[ -z "${EXT_ID}" || ! "${EXT_ID}" =~ ^[a-p]{32}$ ]]; then
  echo "Usage: $0 <chrome-extension-id (32 lowercase a-p chars)> [user|system] [optional-bin-path]" >&2
  exit 1
fi

if [[ "${SCOPE}" != "user" && "${SCOPE}" != "system" ]]; then
  echo "ERROR: Invalid scope '${SCOPE}'. Expected 'user' or 'system'." >&2
  exit 1
fi

if [[ -n "${CUSTOM_BIN}" ]]; then
  if [[ "${CUSTOM_BIN}" != /* ]]; then
    BIN_PARENT="$(dirname "${CUSTOM_BIN}")"
    if [[ ! -d "${BIN_PARENT}" ]]; then
      echo "ERROR: Parent directory does not exist for custom binary: ${CUSTOM_BIN}" >&2
      exit 1
    fi
    BIN_TARGET="$(cd "${BIN_PARENT}" && pwd)/$(basename "${CUSTOM_BIN}")"
  else
    BIN_TARGET="${CUSTOM_BIN}"
  fi
elif [[ -x "/opt/ormvaa-cyber-audit/bin/AuditCraft" ]]; then
  BIN_TARGET="/opt/ormvaa-cyber-audit/bin/AuditCraft"
elif [[ -x "/opt/auditcraft/bin/AuditCraft" ]]; then
  BIN_TARGET="/opt/auditcraft/bin/AuditCraft"
elif [[ -x "/opt/ormvaa-cyber-audit/bin/OpenCyber" ]]; then
  BIN_TARGET="/opt/ormvaa-cyber-audit/bin/OpenCyber"
elif [[ -x "/opt/opencyber/bin/OpenCyber" ]]; then
  BIN_TARGET="/opt/opencyber/bin/OpenCyber"
else
  echo "ERROR: AuditCraft binary not found in /opt/ormvaa-cyber-audit/bin/AuditCraft or /opt/auditcraft/bin/AuditCraft." >&2
  echo "Install the .deb/.rpm package first, or pass the binary path as the 3rd argument." >&2
  exit 1
fi

if [[ ! -x "${BIN_TARGET}" ]]; then
  echo "ERROR: Target binary is not executable: ${BIN_TARGET}" >&2
  exit 1
fi

SYSTEM_WRAPPER="/usr/local/bin/ormvaa-native-host"
USE_EXISTING_LAUNCHER=0

verify_system_dir() {
  local dir="$1"
  if [[ -L "${dir}" ]]; then
    echo "ERROR: Refusing to install into symlinked directory: ${dir}" >&2
    exit 1
  fi
  if [[ -d "${dir}" ]]; then
    local mode owner
    mode="$(stat -c '%a' "${dir}")"
    owner="$(stat -c '%u' "${dir}")"
    if [[ "${owner}" -ne 0 ]] || (( (8#${mode} & 0022) != 0 )); then
      echo "ERROR: Unsafe permissions/ownership on ${dir} (owner=${owner}, mode=${mode}). Must be root-owned and not group/world-writable." >&2
      exit 1
    fi
  fi
}

verify_system_path_chain() {
  local cur="$1"
  while [[ -n "${cur}" && "${cur}" != "/" ]]; do
    verify_system_dir "${cur}"
    cur="$(dirname "${cur}")"
  done
}

verify_system_file() {
  local file="$1"
  if [[ -L "${file}" ]]; then
    echo "ERROR: Refusing to use symlinked system binary: ${file}" >&2
    exit 1
  fi
  local mode owner
  mode="$(stat -c '%a' "${file}")"
  owner="$(stat -c '%u' "${file}")"
  if [[ "${owner}" -ne 0 ]] || (( (8#${mode} & 0022) != 0 )); then
    echo "ERROR: Unsafe permissions/ownership on ${file} (owner=${owner}, mode=${mode})." >&2
    exit 1
  fi
}

assert_not_symlink() {
  local target="$1"
  if [[ -L "${target}" ]]; then
    echo "ERROR: Refusing to write through symbolic link: ${target}" >&2
    exit 1
  fi
}

ACTIVE_TMP_FILE=""
cleanup_tmp() {
  if [[ -n "${ACTIVE_TMP_FILE}" ]]; then
    rm -f "${ACTIVE_TMP_FILE}"
  fi
}
trap cleanup_tmp EXIT

atomic_write_file() {
  local dest="$1"
  local mode="$2"
  local content="$3"
  local dir
  dir="$(dirname "${dest}")"
  assert_not_symlink "${dir}"
  assert_not_symlink "${dest}"
  local tmp
  tmp="$(mktemp "${dir}/.opencyber-install.XXXXXX")"
  ACTIVE_TMP_FILE="${tmp}"
  printf '%s\n' "${content}" > "${tmp}"
  chmod "${mode}" "${tmp}"
  if [[ "${SCOPE}" == "system" ]]; then
    chown root:root "${tmp}"
  fi
  mv -f "${tmp}" "${dest}"
  ACTIVE_TMP_FILE=""
}

if [[ "${SCOPE}" == "system" ]]; then
  if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: system scope requires root privileges (run with sudo)." >&2
    exit 1
  fi
  MANIFEST_DIRS=(
    "/etc/opt/chrome/native-messaging-hosts"
    "/etc/chromium/native-messaging-hosts"
    "/etc/opt/edge/native-messaging-hosts"
    "/etc/opt/BraveSoftware/Brave-Browser/native-messaging-hosts"
  )
  EXISTING_LAUNCHER=""
  if [[ -z "${CUSTOM_BIN}" ]]; then
    if [[ -x "/opt/ormvaa-cyber-audit/bin/ormvaa-native-host" ]]; then
      EXISTING_LAUNCHER="/opt/ormvaa-cyber-audit/bin/ormvaa-native-host"
    elif [[ -x "/opt/auditcraft/bin/ormvaa-native-host" ]]; then
      EXISTING_LAUNCHER="/opt/auditcraft/bin/ormvaa-native-host"
    elif [[ -x "/opt/opencyber/bin/ormvaa-native-host" ]]; then
      EXISTING_LAUNCHER="/opt/opencyber/bin/ormvaa-native-host"
    fi
  fi
  if [[ -n "${EXISTING_LAUNCHER}" ]]; then
    WRAPPER_PATH="${EXISTING_LAUNCHER}"
    verify_system_path_chain "$(dirname "${WRAPPER_PATH}")"
    verify_system_file "${WRAPPER_PATH}"
    USE_EXISTING_LAUNCHER=1
  else
    WRAPPER_PATH="${SYSTEM_WRAPPER}"
    verify_system_path_chain "$(dirname "${WRAPPER_PATH}")"
    verify_system_path_chain "$(dirname "${BIN_TARGET}")"
    verify_system_file "${BIN_TARGET}"
  fi
else
  if [[ "${EUID}" -eq 0 ]]; then
    echo "ERROR: Do not run user-scope installation as root (it would write under /root). Run without sudo for user scope, or pass 'system'." >&2
    exit 1
  fi
  MANIFEST_DIRS=(
    "${HOME}/.config/google-chrome/NativeMessagingHosts"
    "${HOME}/.config/chromium/NativeMessagingHosts"
    "${HOME}/.config/microsoft-edge/NativeMessagingHosts"
    "${HOME}/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
  )
  WRAPPER_PATH="${HOME}/.local/bin/ormvaa-native-host"
fi

sh_quote() {
  local s="$1"
  printf "'%s'" "${s//\'/\'\\\'\'}"
}

if [[ "${USE_EXISTING_LAUNCHER}" -eq 0 ]]; then
  WRAPPER_DIR="$(dirname "${WRAPPER_PATH}")"
  assert_not_symlink "${WRAPPER_DIR}"
  mkdir -p "${WRAPPER_DIR}"
  if [[ "${SCOPE}" == "system" ]]; then
    verify_system_path_chain "${WRAPPER_DIR}"
    chown root:root "${WRAPPER_DIR}"
    chmod 0755 "${WRAPPER_DIR}"
  fi
  WRAPPER_CONTENT="$(printf '#!/bin/sh\nexec %s --native-host "$@"' "$(sh_quote "${BIN_TARGET}")")"
  atomic_write_file "${WRAPPER_PATH}" 0755 "${WRAPPER_CONTENT}"
fi

if command -v python3 >/dev/null 2>&1; then
  MANIFEST_JSON="$(python3 -c 'import json, sys; print(json.dumps({
      "name": "ma.ormvaa.cyberaudit.host",
      "description": "AuditCraft Chrome Native Messaging Host",
      "path": sys.argv[1],
      "type": "stdio",
      "allowed_origins": [f"chrome-extension://{sys.argv[2]}/"],
  }, indent=2))' "${WRAPPER_PATH}" "${EXT_ID}")"
else
  ESCAPED_WRAPPER="${WRAPPER_PATH//\\/\\\\}"
  ESCAPED_WRAPPER="${ESCAPED_WRAPPER//\"/\\\"}"
  MANIFEST_JSON=$(cat <<EOF
{
  "name": "ma.ormvaa.cyberaudit.host",
  "description": "AuditCraft Chrome Native Messaging Host",
  "path": "${ESCAPED_WRAPPER}",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://${EXT_ID}/"
  ]
}
EOF
)
fi

for dir in "${MANIFEST_DIRS[@]}"; do
  parent_dir="$(dirname "${dir}")"
  if [[ "${SCOPE}" == "system" ]]; then
    verify_system_path_chain "${dir}"
  else
    assert_not_symlink "${dir}"
  fi
  mkdir -p "${dir}"
  if [[ "${SCOPE}" == "system" ]]; then
    chown root:root "${parent_dir}" "${dir}"
    chmod 0755 "${parent_dir}" "${dir}"
  fi
  atomic_write_file "${dir}/ma.ormvaa.cyberaudit.host.json" 0644 "${MANIFEST_JSON}"
done

echo "Installed Native Messaging wrapper: ${WRAPPER_PATH} -> ${BIN_TARGET}"
echo "Installed manifests for extension '${EXT_ID}' in:"
printf '  - %s/ma.ormvaa.cyberaudit.host.json\n' "${MANIFEST_DIRS[@]}"

