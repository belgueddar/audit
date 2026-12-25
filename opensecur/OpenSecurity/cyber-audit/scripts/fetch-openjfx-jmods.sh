#!/usr/bin/env bash
set -euo pipefail

# Download and cache official OpenJFX 25.0.5 jmods for modular jlink/jpackage runtimes.
# Maven OpenJFX artifacts in this tree are non-modular, so jlink cannot consume them.

VERSION="${OPENJFX_VERSION:-25.0.5}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${OPENJFX_JMODS_CACHE:-${ROOT_DIR}/target/openjfx-jmods}"
PLATFORM="${OPENJFX_PLATFORM:-}"

if [[ -z "${PLATFORM}" ]]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64|Linux-amd64) PLATFORM="linux-x64" ;;
    Linux-aarch64|Linux-arm64) PLATFORM="linux-aarch64" ;;
    Darwin-x86_64) PLATFORM="mac-x64" ;;
    Darwin-arm64) PLATFORM="mac-aarch64" ;;
    MINGW*|MSYS*|CYGWIN*) PLATFORM="windows-x64" ;;
    *) echo "Unsupported platform for OpenJFX jmods: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
fi

DEST="${CACHE_DIR}/${VERSION}/${PLATFORM}"
if compgen -G "${DEST}/javafx.controls.jmod" >/dev/null; then
  echo "${DEST}"
  exit 0
fi

mkdir -p "${DEST}"
ZIP="${CACHE_DIR}/openjfx-${VERSION}_${PLATFORM}_bin-jmods.zip"
URL="https://download2.gluonhq.com/openjfx/${VERSION}/openjfx-${VERSION}_${PLATFORM}_bin-jmods.zip"
if [[ -f "${ZIP}" ]] && unzip -tqq "${ZIP}" >/dev/null 2>&1; then
  echo "Using cached OpenJFX jmods archive ${ZIP}" >&2
else
  echo "Fetching OpenJFX jmods from ${URL}" >&2
  curl -fL --retry 5 --retry-delay 2 -C - --connect-timeout 20 --max-time 1800 -o "${ZIP}" "${URL}"
fi
unzip -qo "${ZIP}" -d "${CACHE_DIR}/extract-${VERSION}-${PLATFORM}"
JMOD_DIR="$(find "${CACHE_DIR}/extract-${VERSION}-${PLATFORM}" -type f -name 'javafx.controls.jmod' -printf '%h\n' | head -n 1)"
if [[ -z "${JMOD_DIR}" ]]; then
  echo "OpenJFX jmods archive did not contain javafx.controls.jmod" >&2
  exit 1
fi
cp -f "${JMOD_DIR}/"*.jmod "${DEST}/"
echo "${DEST}"
