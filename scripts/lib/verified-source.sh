#!/usr/bin/env bash

set -euo pipefail

dkbox_require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    printf 'Ошибка: требуется команда %s\n' "$1" >&2
    return 1
  }
}

dkbox_verify_git_blob() {
  local path="$1"
  local expected="$2"
  local size actual

  dkbox_require_command sha1sum
  size="$(wc -c < "$path" | tr -d '[:space:]')"
  actual="$({ printf 'blob %s\0' "$size"; cat "$path"; } | sha1sum | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    printf 'Ошибка: Git blob SHA не совпал для %s\n' "$path" >&2
    printf 'Ожидался: %s\nПолучен:  %s\n' "$expected" "$actual" >&2
    return 1
  fi
}

dkbox_download_verified_installer() {
  local url="$1"
  local expected_blob="$2"
  local destination="$3"

  dkbox_require_command curl
  curl --fail --location --silent --show-error --retry 3 \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --connect-timeout 15 --max-time 180 --speed-limit 1024 --speed-time 30 --retry-max-time 240 \
    --output "$destination" "$url"
  [[ -s "$destination" ]] || {
    printf 'Ошибка: загружен пустой файл %s\n' "$destination" >&2
    return 1
  }
  dkbox_verify_git_blob "$destination" "$expected_blob"
  chmod 0700 "$destination"
}
