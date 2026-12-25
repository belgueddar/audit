#!/usr/bin/env bash
set -euo pipefail

# AuditCraft — Linux jlink + jpackage Build Script (Java 25 LTS)
# Usage: ./scripts/build-jpackage.sh [app-image|deb|rpm|all]

PKG_TYPE="${1:-app-image}"
APP_NAME="ormvaa-cyber-audit"
APP_DISPLAY_NAME="AuditCraft"
APP_VERSION="2.1.0"
MAIN_CLASS="ma.ormvaa.cyberaudit.Main"
MAIN_JAR="${APP_NAME}-${APP_VERSION}.jar"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${ROOT_DIR}/target"
INPUT_DIR="${TARGET_DIR}/jpackage-input"
RUNTIME_IMAGE="${TARGET_DIR}/jlink-runtime"
OUTPUT_DIR="${TARGET_DIR}/jpackage-output"
ICON_PNG="${ROOT_DIR}/scripts/icons/ormvaa-audit.png"

# JDK modules plus modular OpenJFX. Maven OpenJFX jars are non-modular, so jlink
# consumes the official jmods fetched by scripts/fetch-openjfx-jmods.sh.
MODULES="java.base,java.desktop,java.logging,java.management,java.net.http,java.prefs,java.security.jgss,java.naming,java.xml,jdk.crypto.ec,jdk.charsets,jdk.localedata,jdk.unsupported,javafx.base,javafx.graphics,javafx.controls"

cd "${ROOT_DIR}"
if [[ "${SKIP_MVN_BUILD:-0}" == "1" ]]; then
  echo "[1/4] Reusing prebuilt jpackage-input assembly (SKIP_MVN_BUILD=1)..."
else
  echo "[1/4] Building Maven non-shaded jpackage-input assembly..."
  mvn -B clean verify
fi

if [[ ! -f "${INPUT_DIR}/${MAIN_JAR}" ]]; then
  echo "ERROR: Expected main jar not found at ${INPUT_DIR}/${MAIN_JAR}" >&2
  exit 1
fi

echo "[2/4] Generating custom Java 25 + OpenJFX runtime image via jlink..."
APP_IMAGE_STAGE="${TARGET_DIR}/jpackage-app-image"
RESOURCE_DIR="${TARGET_DIR}/jpackage-resources"
RPM_WORK_HOME="${TARGET_DIR}/rpmbuild-home"
JAVAFX_JMODS="$("${ROOT_DIR}/scripts/fetch-openjfx-jmods.sh")"
JPACKAGE_INPUT_STAGE="${TARGET_DIR}/jpackage-input-modular"
rm -rf "${RUNTIME_IMAGE}" "${OUTPUT_DIR}" "${APP_IMAGE_STAGE}" "${RESOURCE_DIR}" "${RPM_WORK_HOME}" "${JPACKAGE_INPUT_STAGE}"
mkdir -p "${OUTPUT_DIR}" "${RESOURCE_DIR}" "${JPACKAGE_INPUT_STAGE}"
if [[ -f "${ICON_PNG}" ]]; then
  cp "${ICON_PNG}" "${RESOURCE_DIR}/${APP_DISPLAY_NAME}.png"
fi

# Keep JavaFX on the jlink runtime; drop duplicate classpath jars from the packaged app image.
cp -a "${INPUT_DIR}/." "${JPACKAGE_INPUT_STAGE}/"
if [[ -d "${JPACKAGE_INPUT_STAGE}/lib" ]]; then
  find "${JPACKAGE_INPUT_STAGE}/lib" -maxdepth 1 -type f -name 'javafx-*.jar' -delete
fi
if [[ -f "${ROOT_DIR}/scripts/python/opencyber_decision_host.py" ]]; then
  mkdir -p "${JPACKAGE_INPUT_STAGE}/scripts/python"
  cp "${ROOT_DIR}/scripts/python/opencyber_decision_host.py" "${JPACKAGE_INPUT_STAGE}/scripts/python/opencyber_decision_host.py"
  chmod 0755 "${JPACKAGE_INPUT_STAGE}/scripts/python/opencyber_decision_host.py"
fi

STRIP_FLAG="--strip-java-debug-attributes"
if command -v objcopy >/dev/null 2>&1; then
  STRIP_FLAG="--strip-debug"
fi

JAVA_HOME_DIR="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v jlink)")")")}"
jlink \
  --module-path "${JAVA_HOME_DIR}/jmods:${JAVAFX_JMODS}" \
  --add-modules "${MODULES}" \
  "${STRIP_FLAG}" \
  --no-man-pages \
  --no-header-files \
  --compress=zip-6 \
  --output "${RUNTIME_IMAGE}"

build_app_image() {
  local dest_dir="$1"
  echo "[3/4] Building Linux app-image in '${dest_dir}' via jpackage..."
  mkdir -p "${dest_dir}"
  local extra_args=()
  if [[ -f "${ICON_PNG}" ]]; then
    extra_args+=(--icon "${ICON_PNG}")
  fi
  if [[ -f "${ROOT_DIR}/scripts/linux-native-host.properties" ]]; then
    extra_args+=(--add-launcher "ormvaa-native-host=${ROOT_DIR}/scripts/linux-native-host.properties")
  fi

  jpackage \
    --type "app-image" \
    --name "${APP_DISPLAY_NAME}" \
    --app-version "${APP_VERSION}" \
    --vendor "AuditCraft" \
    --description "Cross-platform endpoint cyber-hygiene auditor (CIS v8 / DGSSI)" \
    --input "${JPACKAGE_INPUT_STAGE}" \
    --main-jar "${MAIN_JAR}" \
    --main-class "${MAIN_CLASS}" \
    --runtime-image "${RUNTIME_IMAGE}" \
    --dest "${dest_dir}" \
    --java-options "--enable-native-access=ALL-UNNAMED,javafx.graphics" \
    --java-options "-XX:+UseZGC" \
    --java-options "-Dawt.useSystemAAFontSettings=on" \
    "${extra_args[@]}"
}

build_installer_from_image() {
  local type="$1"
  local image_dir="$2"
  echo "[3/4] Packaging Linux '${type}' from app-image via jpackage..."
  local env_prefix=()
  if [[ "${type}" == "rpm" ]] && { [[ ! -w /var/lib/rpm ]] || [[ ! -w /var/tmp ]]; }; then
    mkdir -p "${RPM_WORK_HOME}/rpmdb" "${RPM_WORK_HOME}/tmp"
    if [[ -n "${HOME:-}" && -f "${HOME}/.rpmmacros" ]]; then
      cp "${HOME}/.rpmmacros" "${RPM_WORK_HOME}/.rpmmacros"
    else
      : > "${RPM_WORK_HOME}/.rpmmacros"
    fi
    printf '\n%%_tmppath %s\n%%_dbpath %s\n' "${RPM_WORK_HOME}/tmp" "${RPM_WORK_HOME}/rpmdb" >> "${RPM_WORK_HOME}/.rpmmacros"
    env_prefix=(env "HOME=${RPM_WORK_HOME}")
  fi
  "${env_prefix[@]}" jpackage \
    --type "${type}" \
    --name "${APP_DISPLAY_NAME}" \
    --app-version "${APP_VERSION}" \
    --vendor "AuditCraft" \
    --description "Cross-platform endpoint cyber-hygiene auditor (CIS v8 / DGSSI)" \
    --app-image "${image_dir}" \
    --resource-dir "${RESOURCE_DIR}" \
    --dest "${OUTPUT_DIR}" \
    --linux-shortcut \
    --linux-menu-group "System;Security" \
    --linux-app-category "Security" \
    --linux-package-name "${APP_NAME}"
}

case "${PKG_TYPE}" in
  app-image)
    build_app_image "${OUTPUT_DIR}"
    ;;
  deb|rpm)
    build_app_image "${APP_IMAGE_STAGE}"
    build_installer_from_image "${PKG_TYPE}" "${APP_IMAGE_STAGE}/${APP_DISPLAY_NAME}"
    ;;
  all)
    build_app_image "${OUTPUT_DIR}"
    if command -v dpkg-deb >/dev/null 2>&1; then
      build_installer_from_image "deb" "${OUTPUT_DIR}/${APP_DISPLAY_NAME}"
    else
      echo "Skipping deb (dpkg-deb not installed)"
    fi
    if command -v rpmbuild >/dev/null 2>&1; then
      build_installer_from_image "rpm" "${OUTPUT_DIR}/${APP_DISPLAY_NAME}"
    else
      echo "Skipping rpm (rpmbuild not installed)"
    fi
    ;;
  *)
    echo "Unsupported package type: ${PKG_TYPE}. Use app-image | deb | rpm | all" >&2
    exit 1
    ;;
esac

if compgen -G "${OUTPUT_DIR}/*.deb" >/dev/null || compgen -G "${OUTPUT_DIR}/*.rpm" >/dev/null; then
  (
    cd "${OUTPUT_DIR}"
    sha256sum *.deb *.rpm 2>/dev/null > SHA256SUMS.txt || true
    if [[ -n "${GPG_KEY_ID:-}" ]] && command -v gpg >/dev/null 2>&1; then
      for pkg in *.deb *.rpm SHA256SUMS.txt; do
        [[ -f "${pkg}" ]] && gpg --batch --yes --local-user "${GPG_KEY_ID}" --armor --detach-sign "${pkg}"
      done
    fi
  )
fi

echo "[4/4] Done. Output written to ${OUTPUT_DIR}"

