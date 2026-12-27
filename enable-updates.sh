#!/usr/bin/env bash
set -euo pipefail
umask 077
RELEASE_VERSION='0.1.4-rc.66'
REPOSITORY='dan9154/dkbox2-install'
VERIFIER_SHA256='ee14be396e7691abe0fb4430cc00f78a220efc8482f6ba55778308655e996938'
VERIFY_ONLY=0
UPDATE=0
case "${1:-}" in
  --verify-only) VERIFY_ONLY=1 ;;
  --update) UPDATE=1 ;;
  --help|-h)
    printf 'Для уже подключённой ноды --update откроет меню из проверенного выпуска. Применение только после подтверждения.\n'
    printf 'Подключение обновлений к существующему native DKBOX без переустановки.\n'
    printf 'Конфигурации и доступы не заменяются; пакет обновляется отдельно через dkbox2-update.\n'
    exit 0 ;;
  '') ;;
  *) printf 'Неизвестный параметр. Используйте --help.\n' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2
if [[ "$VERIFY_ONLY" == 0 ]]; then
  [[ "$EUID" == 0 ]] || { printf 'Нужна root SSH-сессия.\n' >&2; exit 1; }
  [[ -f /etc/dkbox2/management.json && -f /opt/dkbox2/scripts/management_ui.py ]] || {
    printf 'Нужна существующая установка native DKBOX. Это не установщик чистой VPS.\n' >&2; exit 1;
  }
  . /etc/os-release
  [[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 24.04 && "$(uname -m)" == x86_64 ]] || {
    printf 'Подключение обновлений проверено для Ubuntu 24.04 amd64.\n' >&2; exit 1;
  }
  [[ "$(cat /proc/1/comm)" == systemd ]] || exit 1
  exec 9>/run/lock/dkbox2-bootstrap.lock
  flock -n 9 || { printf 'Установка уже выполняется.\n' >&2; exit 1; }
fi
for command in python3 openssl curl sha256sum; do
  command -v "$command" >/dev/null || { printf 'Нет команды: %s\n' "$command" >&2; exit 1; }
done

temp_dir=$(mktemp -d /var/tmp/dkbox2-download.XXXXXX)
trap 'rm -rf -- "$temp_dir"' EXIT
download() {
  curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error \
    --retry 3 --connect-timeout 15 --max-time 300 "$1" --output "$2"
}
base="https://github.com/${REPOSITORY}/releases/download/v${RELEASE_VERSION}"
printf 'Загрузка и проверка DKBOX %s…\n' "$RELEASE_VERSION"
download "${base}/dkbox2.tar.gz" "$temp_dir/dkbox2.tar.gz"
download "${base}/release.json" "$temp_dir/release.json"
download "${base}/release.sig" "$temp_dir/release.sig"
download "https://raw.githubusercontent.com/${REPOSITORY}/v${RELEASE_VERSION}/scripts/release_bundle.py" "$temp_dir/release_bundle.py"
printf '%s  %s\n' "$VERIFIER_SHA256" "$temp_dir/release_bundle.py" | sha256sum --check --status
cat > "$temp_dir/release.pub" <<'DKBOX_RELEASE_KEY'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAvKY+Zv6YOfUbLPWz+b6DC8Fwucq4+wyQLaJXK6Q8xI8=
-----END PUBLIC KEY-----
DKBOX_RELEASE_KEY
python3 - "$temp_dir" "$RELEASE_VERSION" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(p))
from release_bundle import stage
result=stage(p/'dkbox2.tar.gz',p/'release.json',p/'release.sig',p/'release.pub',p/'tree')
if result['version']!=sys.argv[2]:raise ValueError('Unexpected release version')
print('Подпись и состав проверены: '+str(result['files'])+' файлов.')
PY
if [[ "$VERIFY_ONLY" == 1 ]]; then
  printf 'Проверка завершена. Установка и службы не изменялись.\n'
  exit 0
fi
if [[ "$UPDATE" == 1 ]]; then
  cmp -s /etc/dkbox2-update/release.pub "$temp_dir/release.pub" || {
    printf 'Не совпадает ключ обновлений ноды.\n' >&2; exit 1;
  }
  python3 -I - "$temp_dir/release.json" <<'PY'
import json,sys
with open('/var/lib/dkbox2/runtime-updates/installed.json') as f: installed=json.load(f)
with open(sys.argv[1]) as f: candidate=json.load(f)
if candidate['sequence'] < installed['sequence']: raise SystemExit('Понижение версии запрещено')
PY
  python3 -EBs "$temp_dir/tree/scripts/runtime_update_entry.py" --verified-package "$temp_dir"
  exit 0
fi
python3 "$temp_dir/tree/scripts/runtime_update_onboard.py" --package "$temp_dir" --trusted-key "$temp_dir/release.pub" --repository "$REPOSITORY"
printf 'Обновления подключены. Код DKBOX, VPN-настройки и доступы не заменялись.\n'
printf 'Откройте dkbox2-update: подготовка → просмотр → применение → проверка → подтверждение.\n'
