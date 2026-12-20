#!/usr/bin/env bash
# Audit, print a hardening guide, and optionally apply safe fixes.
# Published as a versioned GitHub Release asset.
set -euo pipefail

REPO="securemyvps/securemyvps"
TAG="@VERSION@"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

tmp=""

cleanup() {
  if [[ -n "${tmp}" && -d "${tmp}" ]]; then
    rm -rf "${tmp}"
  fi
}

fail() {
  printf 'securemyvps harden: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

fetch() {
  local url="$1"
  local dest="$2"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 --connect-timeout 15 -o "${dest}" "${url}"
}

download_binary() {
  local arch="$1"
  local asset="securemyvps_${TAG}_linux_${arch}"
  local expected_version="${TAG#v}"
  local binary sums
  binary="${tmp}/${asset}"
  sums="${tmp}/SHA256SUMS.txt"
  fetch "${BASE_URL}/SHA256SUMS.txt" "${sums}"
  fetch "${BASE_URL}/${asset}" "${binary}"
  local expected actual
  expected="$(awk -v name="${asset}" '$2 == name { print $1; found = 1 } END { if (!found) exit 1 }' "${sums}")" \
    || fail "no SHA-256 entry for ${asset}"
  actual="$(sha256sum "${binary}" | awk '{print $1}')"
  [[ "${actual,,}" == "${expected,,}" ]] || fail "SHA-256 mismatch for ${asset}"
  chmod 0755 "${binary}"
  [[ "$("${binary}" version)" == "${expected_version}" ]] || fail "version mismatch"
  printf '%s' "${binary}"
}

main() {
  if [[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
    fail "use harden.sh from a GitHub Release, not the raw repo template"
  fi
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    fail "root is required. Re-run with: sudo bash"
  fi
  require_cmd curl
  require_cmd sha256sum
  require_cmd awk
  require_cmd uname
  require_cmd mktemp
  [[ "$(uname -s)" == "Linux" ]] || fail "Linux required"
  local arch
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) fail "unsupported architecture: $(uname -m)" ;;
  esac
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/securemyvps-harden.XXXXXX")"
  trap cleanup EXIT
  local bin
  bin="$(download_binary "${arch}")"
  printf 'securemyvps %s (%s): verified.\n' "${TAG}" "${arch}" >&2
  if [[ $# -eq 0 ]]; then
    set -- plan
  fi
  "${bin}" "$@"
}

main "$@"