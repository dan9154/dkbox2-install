#!/usr/bin/env bash
set -euo pipefail
umask 077

RELEASE_VERSION='0.1.4-rc.21'
REPOSITORY='dan9154/dkbox2-install'
VERIFIER_SHA256='ee14be396e7691abe0fb4430cc00f78a220efc8482f6ba55778308655e996938'
VERIFY_ONLY=0
case "${1:-}" in
  --verify-only) VERIFY_ONLY=1 ;;
  --help|-h)
    printf 'DKBOX %s: чистая Ubuntu 24.04 / 26.04 amd64, root, systemd, свои домены.\n' "$RELEASE_VERSION"
    printf 'Не обновляет существующий DKBOX. --verify-only проверяет загрузку без установки.\n'
    exit 0 ;;
  '') ;;
  *) printf 'Неизвестный параметр. Используйте --help.\n' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2

if [[ "$VERIFY_ONLY" == 0 ]]; then
  [[ "$EUID" == 0 ]] || { printf 'Запустите команду в root SSH-сессии.\n' >&2; exit 1; }
  for path in /opt/dkbox2 /etc/dkbox-xray /etc/x-ui /usr/local/x-ui /opt/lampac /etc/dkbox2 /etc/dkbox2-dns /var/lib/dkbox2/users; do
    [[ ! -e "$path" && ! -L "$path" ]] || { printf 'Существующие данные защищены: %s. Чистая установка отменена.\n' "$path" >&2; exit 1; }
  done
  . /etc/os-release
  [[ "${ID:-}" == ubuntu && ( "${VERSION_ID:-}" == 24.04 || "${VERSION_ID:-}" == 26.04 ) && "$(uname -m)" == x86_64 ]] || {
    printf 'Требуется Ubuntu 24.04 или 26.04 amd64.\n' >&2; exit 1;
  }
  [[ "$(cat /proc/1/comm)" == systemd ]] || { printf 'Требуется systemd.\n' >&2; exit 1; }
  [[ -t 0 ]] || { printf 'Требуется интерактивная SSH-сессия. Не передавайте скрипт через curl | bash.\n' >&2; exit 1; }
  exec 9>/run/lock/dkbox2-bootstrap.lock
  flock -n 9 || { printf 'Установка уже выполняется.\n' >&2; exit 1; }
  # A freshly booted Ubuntu guest may still be installing security updates.
  # Only retry contention on the package list. Never remove apt locks.
  printf 'DKBOX · 1/2 · Обновляем список пакетов Ubuntu. Мастер откроется автоматически.\n'
  wait_until=$((SECONDS + 900))
  until message=$(LC_ALL=C apt-get update -qq 2>&1); do
    printf '%s\n' "$message" >&2
    [[ "$message" == *'/var/lib/apt/lists/lock'* && $SECONDS -lt $wait_until ]] || exit 1
    printf 'Ubuntu обновляет список пакетов. Повтор через 5 секунд.\n'
    sleep 5
  done
  if [[ -n "$message" ]]; then printf '%s\n' "$message" >&2; fi
  printf 'DKBOX · 2/2 · Проверяем пакеты для запуска мастера.\n'
  printf 'Если Ubuntu уже устанавливает обновления, дождитесь освобождения apt (до 15 минут). Нажимать ничего не нужно.\n'
  # Keep native progress visible, including the elapsed dpkg lock wait.
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -o DPkg::Lock::Timeout=900 install -y python3 openssl ca-certificates curl
  total_memory=$(awk '/^(MemTotal|SwapTotal):/ {total+=$2} END {print total}' /proc/meminfo)
  if (( total_memory < 2097152 )); then
    swap_mib=$(( ((2097152 - total_memory + 524287) / 524288) * 512 ))
    printf 'Для установки не хватает RAM+swap. Добавить %s МиБ подкачки? [ДА/нет]: ' "$swap_mib"
    read -r swap_answer
    case "$swap_answer" in
      ''|да|ДА|yes|y|Y)
        swap_file=/var/swap/dkbox2.swap
        [[ ! -e "$swap_file" && ! -L "$swap_file" ]] || { printf 'Файл подкачки уже существует; проверьте его вручную.\n' >&2; exit 1; }
        available_kib=$(df --output=avail -k /var | tail -n 1)
        (( available_kib > 4194304 + swap_mib * 1024 )) || { printf 'Не хватает места для подкачки и установки.\n' >&2; exit 1; }
        install -d -m 0700 /var/swap
        ( set -o noclobber; : > "$swap_file" )
        chmod 0600 "$swap_file"
        fallocate -l "${swap_mib}M" "$swap_file"
        mkswap "$swap_file" >/dev/null
        swapon "$swap_file"
        printf '\n%s none swap sw 0 0\n' "$swap_file" >> /etc/fstab
        ;;
      *) printf 'Установка отменена: требуется не менее 2 ГиБ RAM+swap.\n' >&2; exit 1 ;;
    esac
  fi
fi
for command in python3 openssl curl sha256sum; do
  command -v "$command" >/dev/null || { printf 'Нет команды: %s\n' "$command" >&2; exit 1; }
done

temp_dir=$(mktemp -d /var/tmp/dkbox2-download.XXXXXX)
trap 'rm -rf -- "$temp_dir"' EXIT
download() {
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --location --silent --show-error \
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
adapter=dkbox-cluster-linux-amd64
if [[ -f "$temp_dir/tree/config/cluster-release.defaults.json" && "$(uname -m)" == x86_64 ]]; then
  download "${base}/$adapter" "$temp_dir/$adapter"
  python3 -I - "$temp_dir" "$adapter" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1])
asset=root/sys.argv[2]
expected=json.loads((root/'tree/config/cluster-release.defaults.json').read_bytes())
if (asset.name!=expected['asset'] or asset.stat().st_size!=expected['size']
        or hashlib.sha256(asset.read_bytes()).hexdigest()!=expected['sha256']):
    raise SystemExit('Модуль подписок не совпадает с подписанным выпуском. Установка отменена.')
print('Модуль подписок Linux amd64 проверен.')
PY
fi
if [[ "$VERIFY_ONLY" == 1 ]]; then
  printf 'Проверка завершена. Установка и службы не изменялись.\n'
  exit 0
fi
[[ ! -e /opt/dkbox2 && ! -L /opt/dkbox2 ]] || { printf '/opt/dkbox2 появился во время загрузки; установка отменена.\n' >&2; exit 1; }
find "$temp_dir/tree" -type d -exec chmod 0755 {} +
mv -T -- "$temp_dir/tree" /opt/dkbox2
printf 'Мастер запросит ваши домены, адрес VPS и параметры сервисов.\n'
printf 'Нужно минимум 2 ГиБ RAM+swap и 4 ГиБ свободного места для установки.\n'
# The installer runs independently of SSH. Keep its verified distribution after
# this bootstrap's EXIT trap removes the download directory.
install -d -m 0700 /var/lib/dkbox2/setup/distribution
if [[ -f "$temp_dir/$adapter" ]]; then
  install -m 0700 "$temp_dir/$adapter" "/var/lib/dkbox2/setup/distribution/$adapter"
fi
for artifact in dkbox2.tar.gz release.json release.sig; do
  install -m 0600 "$temp_dir/$artifact" "/var/lib/dkbox2/setup/distribution/$artifact"
done
printf '%s\n' "$REPOSITORY" > /var/lib/dkbox2/setup/distribution/repository
chmod 0600 /var/lib/dkbox2/setup/distribution/repository
install -m 0755 /opt/dkbox2/templates/dkbox2-setup /usr/local/bin/dkbox2-setup
python3 /opt/dkbox2/scripts/setup-native.py --apply
