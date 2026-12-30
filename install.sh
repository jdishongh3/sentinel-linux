#!/usr/bin/env bash
# User-space Linux Installer for Sentinel-Linux (zero sudo required!)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> [1/3] Compiling hardened zero-dependency C++20 core (libsentinel_core.so)..."
make -C "${ROOT_DIR}/native/sentinel-core" all

echo "==> [2/3] Installing launcher & shared library into ~/.local..."
mkdir -p "${HOME}/.local/bin" "${HOME}/.local/lib" \
         "${HOME}/.local/share/applications" \
         "${HOME}/.local/share/icons/hicolor/scalable/apps"

cp "${ROOT_DIR}/native/sentinel-core/libsentinel_core.so" "${HOME}/.local/lib/"
chmod +x "${ROOT_DIR}/bin/sentinel-linux"
ln -sf "${ROOT_DIR}/bin/sentinel-linux" "${HOME}/.local/bin/sentinel-linux"

echo "==> [3/3] Registering Linux desktop launcher (sentinel-linux.desktop)..."
cp "${ROOT_DIR}/packaging/sentinel-linux.svg" "${HOME}/.local/share/icons/hicolor/scalable/apps/sentinel-linux.svg"
EXEC_LINE="Exec=${HOME}/.local/bin/sentinel-linux gui"
while IFS= read -r line; do
  if [[ "${line}" == "Exec=sentinel-linux gui" ]]; then
    printf '%s\n' "${EXEC_LINE}"
  else
    printf '%s\n' "${line}"
  fi
done < "${ROOT_DIR}/packaging/sentinel-linux.desktop" > "${HOME}/.local/share/applications/sentinel-linux.desktop"

echo "Sentinel-Linux installed! Launch GUI via: sentinel-linux gui"
