#!/usr/bin/env bash
set -euo pipefail
umask 022

EXT_ID="${1:-}"
SCOPE="${2:-user}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DECISION_SOURCE="${SCRIPT_DIR}/python/opencyber_decision_host.py"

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
    WRAPPER_PATH="/opt/opencyber/bin/opencyber-decision-host"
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
    WRAPPER_PATH="${HOME}/.local/bin/opencyber-decision-host"
  fi
  for dir in "${MANIFEST_DIRS[@]}"; do
    target="${dir}/ma.ormvaa.cyberaudit.decision.json"
    if [[ -e "${target}" && ! -L "${target}" ]]; then
      rm -f "${target}"
    fi
  done
  for f in "${WRAPPER_PATH}" "${WRAPPER_PATH}.py"; do
    if [[ -e "${f}" && ! -L "${f}" ]]; then
      rm -f "${f}"
    fi
  done
  echo "Uninstalled ma.ormvaa.cyberaudit.decision (${SCOPE} scope)."
  exit 0
fi

if [[ -z "${EXT_ID}" || ! "${EXT_ID}" =~ ^[a-p]{32}$ ]]; then
  echo "Usage: $0 <chrome-extension-id (32 lowercase a-p chars)> [user|system]" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required in PATH." >&2
  exit 1
fi

if [[ "${SCOPE}" != "user" && "${SCOPE}" != "system" ]]; then
  echo "ERROR: Invalid scope '${SCOPE}'. Expected 'user' or 'system'." >&2
  exit 1
fi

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
  WRAPPER_PATH="/opt/opencyber/bin/opencyber-decision-host"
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
  WRAPPER_PATH="${HOME}/.local/bin/opencyber-decision-host"
fi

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

atomic_copy_file() {
  local src="$1"
  local dest="$2"
  local mode="$3"
  local dir
  dir="$(dirname "${dest}")"
  assert_not_symlink "${dir}"
  assert_not_symlink "${dest}"
  local tmp
  tmp="$(mktemp "${dir}/.opencyber-install.XXXXXX")"
  ACTIVE_TMP_FILE="${tmp}"
  cp "${src}" "${tmp}"
  chmod "${mode}" "${tmp}"
  if [[ "${SCOPE}" == "system" ]]; then
    chown root:root "${tmp}"
  fi
  mv -f "${tmp}" "${dest}"
  ACTIVE_TMP_FILE=""
}

if [[ "${SCOPE}" == "system" ]]; then
  verify_system_path_chain "$(dirname "${WRAPPER_PATH}")"
  PYTHON_BIN="/usr/bin/python3"
  if [[ ! -x "${PYTHON_BIN}" ]]; then
    PYTHON_BIN="$(command -v python3)"
  fi
  PYTHON_REAL="$(readlink -f "${PYTHON_BIN}")"
  if [[ -z "${PYTHON_REAL}" || ! -x "${PYTHON_REAL}" ]]; then
    echo "ERROR: Could not resolve a valid system python3 interpreter." >&2
    exit 1
  fi
  verify_system_path_chain "$(dirname "${PYTHON_REAL}")"
  verify_system_file "${PYTHON_REAL}"
else
  assert_not_symlink "$(dirname "${WRAPPER_PATH}")"
  PYTHON_BIN="$(command -v python3)"
  PYTHON_REAL="$(readlink -f "${PYTHON_BIN}" 2>/dev/null || printf '%s' "${PYTHON_BIN}")"
  if [[ -z "${PYTHON_REAL}" || ! -x "${PYTHON_REAL}" ]]; then
    echo "ERROR: Could not resolve a valid python3 interpreter." >&2
    exit 1
  fi
fi

mkdir -p "$(dirname "${WRAPPER_PATH}")"
if [[ "${SCOPE}" == "system" ]]; then
  chown root:root "$(dirname "$(dirname "${WRAPPER_PATH}")")" "$(dirname "${WRAPPER_PATH}")"
  chmod 0755 "$(dirname "$(dirname "${WRAPPER_PATH}")")" "$(dirname "${WRAPPER_PATH}")"
fi
sh_quote() {
  local s="$1"
  printf "'%s'" "${s//\'/\'\\\'\'}"
}

atomic_copy_file "${DECISION_SOURCE}" "${WRAPPER_PATH}.py" 0755
WRAPPER_CONTENT="$(printf '#!/bin/sh\nexec %s -I -u %s "$@"' "$(sh_quote "${PYTHON_REAL}")" "$(sh_quote "${WRAPPER_PATH}.py")")"
atomic_write_file "${WRAPPER_PATH}" 0755 "${WRAPPER_CONTENT}"

MANIFEST_JSON="$("${PYTHON_REAL}" -c 'import json, sys; print(json.dumps({
    "name": "ma.ormvaa.cyberaudit.decision",
    "description": "AuditCraft Python Gemini Decision Host",
    "path": sys.argv[1],
    "type": "stdio",
    "allowed_origins": [f"chrome-extension://{sys.argv[2]}/"],
}, indent=2))' "${WRAPPER_PATH}" "${EXT_ID}")"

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
  atomic_write_file "${dir}/ma.ormvaa.cyberaudit.decision.json" 0644 "${MANIFEST_JSON}"
done

echo "Installed Python Decision host: ${WRAPPER_PATH}"
echo "Configure Gemini credentials in ~/.config/opencyber/decision.json (chmod 600)."

