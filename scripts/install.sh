#!/usr/bin/env bash
# User-space installer for `submate-agy-plugin` (macOS / Linux, NO sudo required).
# Enforces mandatory SHA-256 verification, dangerous-path protection, Tar-Slip/symlink pre-check,
# and atomic staging swap before touching any existing install.
set -euo pipefail

BUNDLE_PATH=""
CHECKSUMS_PATH=""
INSTALL_DIR="${HOME}/.submate-agy-plugin"
BIN_DIR="${HOME}/.local/bin"

require_opt_arg() {
  if [[ $# -lt 2 || -z "${2:-}" || "${2}" == --* ]]; then
    echo "Error: option '$1' requires a non-empty value." >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle) require_opt_arg "$@"; BUNDLE_PATH="$2"; shift 2 ;;
    --checksums) require_opt_arg "$@"; CHECKSUMS_PATH="$2"; shift 2 ;;
    --install-dir) require_opt_arg "$@"; INSTALL_DIR="$2"; shift 2 ;;
    --bin-dir) require_opt_arg "$@"; BIN_DIR="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${BUNDLE_PATH}" || -z "${CHECKSUMS_PATH}" ]]; then
  echo "Usage: install.sh --bundle <local-tar.gz> --checksums <local-SHA256SUMS.txt> [--install-dir DIR] [--bin-dir DIR]" >&2
  exit 1
fi

# 1. Verify Node.js >= 22.5.0
if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js >= 22.5.0 is required." >&2
  exit 1
fi
NODE_VER="$(node -p 'process.versions.node')"
NODE_MAJ="$(echo "${NODE_VER}" | cut -d. -f1)"
NODE_MIN="$(echo "${NODE_VER}" | cut -d. -f2)"
if [[ "${NODE_MAJ}" -lt 22 || ( "${NODE_MAJ}" -eq 22 && "${NODE_MIN}" -lt 5 ) ]]; then
  echo "Error: Node.js >= 22.5.0 is required (found v${NODE_VER})." >&2
  exit 1
fi

# 2. Validate INSTALL_DIR against dangerous paths (/, $HOME, ., .., ancestors of $HOME, non-empty unrelated dirs)
case "${INSTALL_DIR}" in
  ""|"/"|"."|".."|"./"|"../")
    echo "Fail-closed: refusing dangerous --install-dir '${INSTALL_DIR}'." >&2
    exit 1
    ;;
esac

RESOLVED_INSTALL="$(node -e 'const path=require("node:path"); process.stdout.write(path.resolve(process.argv[1]));' "${INSTALL_DIR}")"
RESOLVED_HOME="$(node -e 'const path=require("node:path"); process.stdout.write(path.resolve(process.argv[1]));' "${HOME}")"
RESOLVED_PWD="$(node -e 'const path=require("node:path"); process.stdout.write(path.resolve(process.argv[1]));' "$(pwd)")"

if [[ "${RESOLVED_INSTALL}" == "/" || "${RESOLVED_INSTALL}" == "${RESOLVED_HOME}" || "${RESOLVED_INSTALL}" == "${RESOLVED_PWD}" || "${RESOLVED_INSTALL}" == "/tmp" || "${RESOLVED_INSTALL}" == "/var" || "${RESOLVED_INSTALL}" == "/usr" ]]; then
  echo "Fail-closed: refusing dangerous --install-dir '${RESOLVED_INSTALL}'." >&2
  exit 1
fi
if [[ "${RESOLVED_HOME}" == "${RESOLVED_INSTALL}/"* ]]; then
  echo "Fail-closed: refusing ancestor of HOME '${RESOLVED_INSTALL}'." >&2
  exit 1
fi
if [[ -d "${RESOLVED_INSTALL}" ]]; then
  if [[ -n "$(ls -A "${RESOLVED_INSTALL}" 2>/dev/null || true)" && ! -f "${RESOLVED_INSTALL}/bin/submate-agy.mjs" ]]; then
    echo "Fail-closed: refusing to overwrite non-empty unrelated directory '${RESOLVED_INSTALL}'." >&2
    exit 1
  fi
fi

# 3. Fail-closed SHA-256 verification
[[ -f "${BUNDLE_PATH}" ]] || { echo "Bundle not found: ${BUNDLE_PATH}" >&2; exit 1; }
[[ -f "${CHECKSUMS_PATH}" ]] || { echo "SHA256SUMS.txt not found: ${CHECKSUMS_PATH}" >&2; exit 1; }

BUNDLE_NAME="$(basename "${BUNDLE_PATH}")"
EXPECTED_HASH="$(awk -v name="${BUNDLE_NAME}" '$2 == name || $2 == "*" name { print tolower($1); exit }' "${CHECKSUMS_PATH}")"
if [[ -z "${EXPECTED_HASH}" ]]; then
  echo "Fail-closed: no SHA-256 entry for '${BUNDLE_NAME}' in ${CHECKSUMS_PATH}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH="$(sha256sum "${BUNDLE_PATH}" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_HASH="$(shasum -a 256 "${BUNDLE_PATH}" | awk '{print tolower($1)}')"
else
  echo "Error: neither sha256sum nor shasum found." >&2
  exit 1
fi

if [[ "${ACTUAL_HASH}" != "${EXPECTED_HASH}" ]]; then
  echo "Fail-closed: SHA-256 mismatch for ${BUNDLE_NAME} (expected ${EXPECTED_HASH}, got ${ACTUAL_HASH})" >&2
  exit 1
fi

# 4. Pre-extraction Tar-Slip & symlink/hardlink/special-file check
TAR_VERBOSE="$(tar -tvzf "${BUNDLE_PATH}")"
while IFS= read -r line; do
  [[ -z "${line}" ]] && continue
  type_char="${line:0:1}"
  if [[ "${type_char}" != "-" && "${type_char}" != "d" ]]; then
    echo "Fail-closed: archive contains disallowed entry type '${type_char}': ${line}" >&2
    exit 1
  fi
  if [[ "${line}" == *" -> "* || "${line}" == *" link to "* ]]; then
    echo "Fail-closed: archive contains symlink or hardlink entry: ${line}" >&2
    exit 1
  fi
done <<< "${TAR_VERBOSE}"

TAR_NAMES="$(tar -tzf "${BUNDLE_PATH}")"
while IFS= read -r entry; do
  [[ -z "${entry}" ]] && continue
  if [[ "${entry}" == /* || "${entry}" == \\* || "${entry}" == *\\* || "${entry}" == ".." || "${entry}" == "../"* || "${entry}" == *"/.." || "${entry}" == *"/../"* ]]; then
    echo "Fail-closed: archive contains unsafe path '${entry}'" >&2
    exit 1
  fi
done <<< "${TAR_NAMES}"

# 5. Extract into temporary sibling staging dir, verify entrypoint, then atomically swap
PARENT_DIR="$(dirname "${RESOLVED_INSTALL}")"
mkdir -p "${PARENT_DIR}" "${BIN_DIR}"
STAGING_DIR="$(mktemp -d "${PARENT_DIR}/.submate-agy-staging.XXXXXX")"
BACKUP_DIR="${PARENT_DIR}/.submate-agy-backup.$$.$RANDOM"

cleanup() {
  rm -rf "${STAGING_DIR}"
}
trap cleanup EXIT

tar -xzf "${BUNDLE_PATH}" -C "${STAGING_DIR}"
if [[ ! -f "${STAGING_DIR}/bin/submate-agy.mjs" ]]; then
  echo "Fail-closed: extracted archive is missing bin/submate-agy.mjs" >&2
  exit 1
fi
chmod 755 "${STAGING_DIR}/bin/submate-agy.mjs"
if [[ -f "${STAGING_DIR}/bin/submate-agy-hook.mjs" ]]; then
  chmod 755 "${STAGING_DIR}/bin/submate-agy-hook.mjs"
fi

HAD_EXISTING=0
if [[ -e "${RESOLVED_INSTALL}" ]]; then
  mv "${RESOLVED_INSTALL}" "${BACKUP_DIR}"
  HAD_EXISTING=1
fi

if ! mv "${STAGING_DIR}" "${RESOLVED_INSTALL}"; then
  if [[ "${HAD_EXISTING}" -eq 1 && -e "${BACKUP_DIR}" && ! -e "${RESOLVED_INSTALL}" ]]; then
    mv "${BACKUP_DIR}" "${RESOLVED_INSTALL}"
  fi
  echo "Fail-closed: failed to swap staged install into '${RESOLVED_INSTALL}'" >&2
  exit 1
fi

if [[ "${HAD_EXISTING}" -eq 1 && -e "${BACKUP_DIR}" ]]; then
  rm -rf "${BACKUP_DIR}"
fi

ln -sf "${RESOLVED_INSTALL}/bin/submate-agy.mjs" "${BIN_DIR}/submate-agy"

echo "Installed submate-agy-plugin (SHA-256 verified: ${ACTUAL_HASH})"
echo "Location : ${RESOLVED_INSTALL}"
echo "Command  : ${BIN_DIR}/submate-agy help"
