#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/verified-source.sh
source "${SCRIPT_DIR}/lib/verified-source.sh"

VERSION="1.89.0"
INSTALLER_URL="https://raw.githubusercontent.com/lampac-nextgen/lampac/acbbcaac13922b573cd85d3f5e054d7e445d6084/install.sh"
INSTALLER_BLOB="dcb47d74a1a9f6c038ae38b4c5135eaa608ea58b"
RELEASE_ASSET_SHA256="e33429876124d0fd5e8961677a3c333f076c48d4e5cdfab1db77c8a2620c8ab1"
APPLY=0

usage() {
  cat <<'EOF'
Использование: install-lampac-official.sh [--apply]

Устанавливает Lampac NextGen нативно, без Docker. Без --apply показывает план.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Неизвестный аргумент: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

printf 'Lampac NextGen: официальный релиз %s, нативная установка без Docker\n' "$VERSION"
printf 'Загрузчик: %s\n' "$INSTALLER_URL"
printf 'Проверка загрузчика: Git blob SHA-1 %s\n' "$INSTALLER_BLOB"
printf 'Опубликованный SHA256 архива релиза: %s\n' "$RELEASE_ASSET_SHA256"
printf 'Архив будет проверен нашим curl-посредником до распаковки.\n'

if [[ "$APPLY" -ne 1 ]]; then
  printf 'Режим плана: система не изменена. Для установки добавьте --apply.\n'
  exit 0
fi

[[ ${EUID} -eq 0 ]] || { printf 'Ошибка: запустите с sudo/root.\n' >&2; exit 1; }
tmp_installer="$(mktemp /tmp/dkbox-lampac-install.XXXXXX.sh)"
shim_dir="$(mktemp -d /tmp/dkbox-lampac-curl.XXXXXX)"
trap 'rm -f "$tmp_installer"; rm -rf "$shim_dir"' EXIT
dkbox_download_verified_installer "$INSTALLER_URL" "$INSTALLER_BLOB" "$tmp_installer"
# Ubuntu 26 uses a small RAM-backed /tmp: archive + extracted release exceed it.
# Modify only staging paths after validating the exact upstream source.
python3 - "$tmp_installer" <<'PYTMP'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert '/tmp/lampac-nextgen.' in s and '/tmp/lampac-install-stage.' in s
s = s.replace('/tmp/lampac-', '/var/tmp/lampac-')
assert '  start_service\n  print_post_install' in s
s = s.replace('  start_service\n  print_post_install', '  : # wrapper configures loopback and modules before first start\n  print_post_install')
p.write_text(s)
PYTMP

real_curl="$(command -v curl)"
cat > "${shim_dir}/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

output=""
url=""
arguments=("$@")
for ((index = 0; index < ${#arguments[@]}; index++)); do
  case "${arguments[$index]}" in
    -o|--output)
      ((index++))
      output="${arguments[$index]:-}"
      ;;
    https://*) url="${arguments[$index]}" ;;
  esac
done

python3 "${DKBOX_CURL_HELPER}" "$@"
if [[ "$url" == "$DKBOX_LAMPAC_RELEASE_URL" && -n "$output" && "$output" != "/dev/null" ]]; then
  printf '%s  %s\n' "$DKBOX_LAMPAC_SHA256" "$output" | sha256sum --check --status || {
    printf 'Ошибка: SHA256 архива Lampac не совпал.\n' >&2
    exit 1
  }
  printf 'SHA256 архива Lampac подтверждён.\n'
fi
EOF
chmod 0700 "${shim_dir}/curl"

export DKBOX_REAL_CURL="$real_curl"
export DKBOX_CURL_HELPER="${SCRIPT_DIR}/installer_curl.py"
export DKBOX_LAMPAC_RELEASE_URL="https://github.com/lampac-nextgen/lampac/releases/download/${VERSION}/lampac-nextgen.zip"
export DKBOX_LAMPAC_SHA256="$RELEASE_ASSET_SHA256"

printf 'Загрузчик проверен. Запускается установка закреплённого релиза %s.\n' "$VERSION"
# The upstream installer creates the shared .NET runtime.  A caller may use
# umask 077 for private install logs; that mask makes dotnet root-only and
# prevents the lampac service account from starting it.  Limit the normal
# executable mask to this subprocess; keep our private files explicitly 0600.
# Bound lock waits for the upstream installer too, without changing system apt settings.
printf 'DPkg::Lock::Timeout "900";\n' > "${shim_dir}/apt.conf"
( umask 022; APT_CONFIG="${shim_dir}/apt.conf" PATH="${shim_dir}:${PATH}" LAMPAC_PORT=9118 bash "$tmp_installer" --tag "$VERSION" )
# Backup restore validates that shared application directories are traversable.
# An earlier installer run may have created the root with mode 0700.
chmod 0755 /opt/lampac

python3 - "${SCRIPT_DIR}" <<'PY'
import json
import os
import pathlib
import pwd
import grp
import sys
sys.path.insert(0, sys.argv[1])
from lampac_policy import apply

path = pathlib.Path("/opt/lampac/init.conf")
config = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
config = apply(config, [d.name for d in pathlib.Path('/opt/lampac/module').iterdir() if d.is_dir()])
temporary = path.with_suffix(".conf.dkbox-new")
temporary.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
os.chmod(temporary, 0o600)
os.chown(temporary, pwd.getpwnam("lampac").pw_uid, grp.getgrnam("lampac").gr_gid)
os.replace(temporary, path)
PY
systemctl restart lampac

printf 'Ожидание готовности Lampac на внутреннем порту 9118'
lampac_ready=0
for _ in $(seq 1 120); do
  if systemctl is-active --quiet lampac && curl --silent --show-error --fail \
      --max-time 2 --output /dev/null http://127.0.0.1:9118/; then
    lampac_ready=1
    break
  fi
  printf '.'
  sleep 1
done
printf '\n'
if [[ "$lampac_ready" -ne 1 ]]; then
  printf 'Ошибка: Lampac не начал принимать HTTP-запросы за 120 секунд.\n' >&2
  journalctl -u lampac --no-pager -n 40 >&2 || true
  exit 1
fi
printf 'Lampac установлен и запущен на внутреннем порту 9118.\n'
