#!/usr/bin/env python3
"""Full-screen DKBOX installer and primary-node control menu."""

from __future__ import annotations

import builtins
import getpass
import ipaddress
import json
import os
import pathlib
import re
import select
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone


ROOT = pathlib.Path(__file__).resolve().parents[1]
RUNTIME = pathlib.Path("/var/lib/dkbox-installer")
STATE = RUNTIME / "state.json"
PIPELINE = RUNTIME / "pipeline.json"
SECRETS = RUNTIME / "secrets.json"
LOG = pathlib.Path("/var/log/dkbox-install.log")
USER_MANAGER = ROOT / "scripts/manage-primary-users.py"
CONNECTION_MANAGER = ROOT / "scripts/manage-primary-connections.py"
MTPROTO_MANAGER = ROOT / "scripts/manage-mtproto.py"
ROUTING_MANAGER = ROOT / "scripts/manage-foreign-ru-block.py"
TORRSERVER_MANAGER = ROOT / "scripts/manage-torrserver.py"
LAMPAC_TORRSERVER_MANAGER = ROOT / "scripts/manage-lampac-torrserver.py"
LAMPAC_MODULE_MANAGER = ROOT / "scripts/manage-lampac-modules.py"
LAMPAC_AUTH_MANAGER = ROOT / "scripts/manage-lampac-auth.py"
BACKUP_MANAGER = ROOT / "scripts/manage-node-backups.py"
RECOVERY_MANAGER = ROOT / "scripts/restore-new-node.py"
NODE_REGISTRY_MANAGER = ROOT / "scripts/manage-node-registry.py"
NODE_ENROLLMENT_CLIENT = ROOT / "scripts/submit-node-enrollment.py"
NODE_XUI_SYNC = ROOT / "scripts/sync-3xui-node.py"
CASCADE_MANAGER = ROOT / "scripts/manage-cascade-connections.py"
NODE_JOB_MANAGER = ROOT / "scripts/manage-node-jobs.py"
SHARED_CASCADE_REGISTRY = RUNTIME / "cascade-registry.json"
STORAGE_CLEANUP_MANAGER = ROOT / "scripts/manage-storage-cleanup.py"
DIAGNOSTICS_MANAGER = ROOT / "scripts/diagnose-node.py"
DNS_STATUS = ROOT / "scripts/dns-status.py"
DNS_SETTINGS_MANAGER = ROOT / "scripts/manage-oxidns-settings.py"
SYSTEM_DNS_MANAGER = ROOT / "scripts/manage-system-dns.py"
XRAY_DNS_MANAGER = ROOT / "scripts/manage-xray-dns.py"
CLIENT_DNS_TRIAL_MANAGER = ROOT / "scripts/manage-client-dns-trial.py"
GUARD_COMMAND = pathlib.Path("/usr/local/bin/dkbox-guard")
COLORS = (
    "root=white,blue:window=white,blue:border=cyan,blue:"
    "shadow=black,black:title=yellow,blue:button=black,green:"
    "actbutton=white,red:checkbox=yellow,blue:actcheckbox=yellow,red:"
    "entry=black,white:label=white,blue:listbox=white,blue:"
    "actlistbox=black,cyan:textbox=white,blue:actsellistbox=black,green"
)
# A shared tmux session can report the desktop client's width while it is
# simultaneously viewed from a much narrower phone.  Keeping the content
# column compact prevents the phone client from doing its own ugly wrapping.
PLAIN_MAX_WIDTH = 48


class Cancelled(Exception):
    pass


class MainMenu(Exception):
    """Return immediately from any nested screen to the DKBOX main menu."""


def navigation_command(value: str) -> str:
    normalized = " ".join(value.strip().casefold().split())
    if normalized in {"назад", "back", "b"}:
        return "back"
    if normalized in {"меню", "menu", "главное меню", "main menu", "main", "м", "m"}:
        return "menu"
    return ""


def load(path: pathlib.Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Некорректный файл: {path}")
    return value


def public_service_domain(state: dict) -> str:
    """Return the public site/Lampac domain for any DKBOX node role."""
    domains = state.get("domains", {})
    if not isinstance(domains, dict):
        return ""
    return str(
        domains.get("primary")
        or domains.get("camouflage")
        or domains.get("panel")
        or ""
    ).strip()


def atomic_json(path: pathlib.Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)


class UI:
    def __init__(self) -> None:
        terminal = shutil.get_terminal_size(fallback=(100, 30))
        self.compact = terminal.columns < 80
        forced_plain = os.environ.get("DKBOX_PLAIN_UI", "").lower() in {"1", "yes", "true"}
        dialog_requested = os.environ.get("DKBOX_DIALOG_UI", "").lower() in {"1", "yes", "true"}
        self.plain = (
            forced_plain
            # The numbered ANSI interface is the default everywhere.  It is
            # predictable in Termius, MobaXterm, PowerShell, Linux consoles
            # and shared tmux sessions. Dialog mode remains an explicit opt-in.
            or not dialog_requested
            # Dialog/whiptail can remain alive while drawing a blank alternate
            # screen when tmux is shared between MobaXterm and mobile clients.
            # The numbered ANSI interface is fully functional and reliable in
            # that environment.
            or bool(os.environ.get("TMUX"))
            or not shutil.which("whiptail")
            or terminal.columns < 80
            or terminal.lines < 12
        )
        self.ansi = (
            sys.stdout.isatty()
            and os.environ.get("TERM", "") != "dumb"
            and "NO_COLOR" not in os.environ
        )
        self.env = {**os.environ, "NEWT_COLORS": COLORS}

    def _paint(self, code: str, text: str) -> str:
        if os.environ.get('DKBOX_ASCII') == '1':
            text = self._basic_symbols(text)
        return f"\033[{code}m{text}\033[0m" if self.ansi else text

    @staticmethod
    def _basic_symbols(text):
        """Keep Russian text readable on terminals without emoji fonts."""
        for symbol, replacement in {'✅':'[OK]', '🟢':'[OK]', '🔴':'[!]', '❌':'[!]',
                                    '🟡':'[?]', '⚠':'[!]', '⚪':'[-]', '→':'->',
                                    '←':'<-', '•':'-', '—':'-', '✓':'+', '○':'o'}.items():
            text = text.replace(symbol, replacement)
        return ''.join(c for c in text if ord(c) < 0x1f000 and c not in '\ufe0f\u200d')

    def _styled_line(self, line: str) -> str:
        stripped = line.lstrip()
        if not stripped:
            return line
        if stripped.startswith(("1. Откройте", "2. Для каждого имени")):
            return self._paint("1;36", line)
        if stripped.startswith(("3. Если записи нет", "4. Если запись уже")):
            return self._paint("1;32", line)
        if stripped.startswith("5. Если запись ведёт"):
            return self._paint("1;33", line)
        if stripped.startswith("6. Не удаляйте"):
            return self._paint("1;31", line)
        if stripped.startswith("Если используется Cloudflare"):
            return self._paint("1;32", line)
        if stripped.startswith("Proxy — оранжевое облако"):
            return self._paint("1;31", line)
        if stripped.startswith("Ниже указаны полные имена"):
            return self._paint("1;36", line)
        if stripped.startswith("Запись с тем же именем и правильным IP"):
            return self._paint("1;32", line)
        if stripped.startswith((
            "Запись с тем же именем, но другим IP", "AAAA с тем же именем",
        )):
            return self._paint("1;33", line)
        if stripped.startswith("Остальные DNS-записи домена не трогайте"):
            return self._paint("1;31", line)
        if stripped.startswith(("🚨", "🔴", "❌", "⛔", "ВНИМАНИЕ")) or "🔴" in stripped or "[СБОЙ]" in stripped:
            return self._paint("1;31", line)
        if stripped.startswith(("✅", "🟢")) or "🟢" in stripped or "[ВКЛ]" in stripped:
            return self._paint("1;32", line)
        if stripped.startswith(("⚠", "🟡", "⏳", "Важно:")) or "🟡" in stripped or "[НЕ ВЫКЛ]" in stripped:
            return self._paint("1;33", line)
        if stripped.startswith("⚪") or "[ВЫКЛ]" in stripped:
            return self._paint("0;37", line)
        if stripped.startswith((
            "Роль:", "Локация:", "IP:", "IP отправителя:", "Владелец:", "Пользователей:",
            "Маскировка:", "Прямые RU-подключения:",
        )):
            return self._paint("1;36", line)
        if stripped.startswith((
            "Подключения:", "Lampac:", "Встроенный TorrServer", "Отдельный TorrServer:",
            "Telegram MTProto:", "Happ Provider ID:", "Маршрутизация:",
        )):
            return self._paint("1;35", line)
        if "  →  " in line and "  •  " in line:
            return self._paint("1;32", line)
        if stripped.startswith("→ "):
            return self._paint("1;32", line)
        if re.fullmatch(r"[a-z][a-z0-9+.-]*://\S+", stripped, re.IGNORECASE):
            return self._paint("1;36", line)
        if stripped.startswith(("Назначение:", "◦ ", "Сервис:")):
            return self._paint("1;35", line)
        if stripped.startswith(("Тип:", "Имя:", "Значение:")):
            return self._paint("1;32", line)
        if stripped.startswith((
            "Если используется Cloudflare:", "Удалите старые", "Обычно это занимает",
            "Нажимайте «Установить»", "Сервер работает —", "Операция может занять",
        )):
            return self._paint("1;33", line)
        if stripped.startswith(("У DNS-провайдера", "Установка сама настроит")):
            return self._paint("1;36", line)
        if stripped.startswith(("SSH:", "Веб:", "Только SSH:")):
            return self._paint("1;36", line)
        if stripped.startswith(("Правила:", "Режим правил:", "Повторные нарушения:")):
            return self._paint("1;35", line)
        if stripped.startswith(("Адресов/сетей:", "Назначений банов:", "Назначений банов за период:")):
            return self._paint("1;33", line)
        if stripped.isupper() and any(character.isalpha() for character in stripped):
            return self._paint("1;36", line)
        if stripped.endswith(":") or stripped.startswith(("Сервер:", "Текущий режим:")):
            return self._paint("1;36", line)
        return self._paint("0;37", line)

    def _styled_text(self, text: str, width: int | None = None) -> str:
        output: list[str] = []
        for original in text.splitlines():
            if not original:
                output.append("")
                continue
            # A hard newline inside a URL makes terminal selection copy only
            # its first piece. Let the terminal soft-wrap this one line.
            is_link = bool(re.fullmatch(r"[a-z][a-z0-9+.-]*://\S+", original.strip(), re.IGNORECASE))
            wrapped = self._fit_text(original, width).splitlines() if width and not is_link else [original]
            styled = self._styled_line(original)
            match = re.match(r"\x1b\[([^m]+)m", styled)
            code = match.group(1) if match else ""
            output.extend(self._paint(code, line) if code else line for line in wrapped)
        return "\n".join(output)

    @staticmethod
    def _fit_text(text: str, width: int) -> str:
        """Wrap plain text before ANSI styling so narrow terminals never clip it."""
        output: list[str] = []
        for line in text.splitlines():
            if not line:
                output.append("")
                continue
            indent = len(line) - len(line.lstrip())
            output.extend(textwrap.wrap(
                line,
                width=max(24, width),
                subsequent_indent=" " * max(2, indent),
                replace_whitespace=False,
                drop_whitespace=True,
            ) or [""])
        return "\n".join(output)

    @staticmethod
    def _plain_width() -> int:
        terminal = shutil.get_terminal_size(fallback=(100, 30))
        return min(PLAIN_MAX_WIDTH, max(30, terminal.columns - 2))

    @staticmethod
    def _menu_code(label: str) -> str:
        if any(marker in label for marker in ("🚨", "🔴", "❌", "⛔", "Удалить", "Отключить")):
            return "1;31"
        if any(marker in label for marker in ("✅", "🟢", "[ВКЛ]")):
            return "1;32"
        if any(marker in label for marker in ("⚠", "🟡", "⏳", "🧪", "[НАБЛЮДЕНИЕ]", "[НЕ ВЫКЛ]")):
            return "1;33"
        if any(marker in label for marker in ("⚪", "[ВЫКЛ]")):
            return "0;37"
        return "1;36"

    @staticmethod
    def _menu_label(label):
        if os.environ.get("DKBOX_ASCII") == "1":
            return UI._basic_symbols(label).strip()
        if any(ord(c) >= 0x1f000 or c in "✓○⚪⚠✖✈️" for c in label[:4]):
            return label
        icons = [("порог", "🔢"), ("число", "🔢"), ("интервал", "⏱️"), ("промежуток", "⏱️"), ("срок", "📅"), ("повтор", "📈"), ("режим", "🎛️"), ("ssh", "🔐"), ("веб", "🌐"), ("guard", "🛡️"), ("mtproto", "✈️"), ("удал", "🗑️"), ("блок", "🚫"), ("довер", "✅"), ("пользоват", "👥"),
                 ("событ", "📋"), ("истор", "📋"), ("правил", "📐"), ("настрой", "⚙️"),
                 ("политик", "⚙️"), ("диагност", "🔎"), ("провер", "🔎"), ("обнов", "🔄"),
                 ("нод", "🌐"), ("подключ", "🔗"), ("каскад", "🔗"), ("копи", "💾"),
                 ("состояни", "📊"), ("сводк", "📊"), ("период", "📅"), ("угроз", "🚨") ]
        return next((icon + " " + label for word, icon in icons if word in label.lower()), label)

    def _menu_rows(self, items):
        width = self._plain_width()
        print(self._paint('0;34', '-' * width))
        for number, (_, label) in enumerate(items, 1):
            prefix = f'{number:>2}.'
            parts = self._fit_text(self._menu_label(label), max(20, width - 6)).splitlines()
            print(self._paint('1;36', prefix) + ' ' + self._paint(self._menu_code(label), parts[0]))
            for part in parts[1:]:
                print('    ' + self._paint(self._menu_code(label), part.lstrip()))

    def _navigation(self, cancel='Назад'):
        print(self._paint('0;34', '-' * self._plain_width()))
        print(self._paint('1;36', ' M.') + ' ' + self._paint('1;36', 'Главное меню')
              + ('     ' if self._plain_width() >= 36 else '\n ') + self._paint('1;36', '0.') + ' ' + self._paint('1;33', cancel))

    def _plain_heading(self, title: str, text: str = "") -> None:
        width = self._plain_width()
        print(self._paint("1;34", "\n" + "-" * width))
        title_lines = self._fit_text(self._menu_label(title), max(24, width - 6)).splitlines()
        for line in title_lines:
            print(self._paint("1;36", f"  {line}"))
        print(self._paint("1;34", "-" * width))
        if text:
            print(self._styled_text(text, width))

    @staticmethod
    def _geometry(preferred_height: int, preferred_width: int) -> tuple[str, str]:
        """Fit a dialog inside narrow SSH terminals instead of drawing off-screen."""
        terminal = shutil.get_terminal_size(fallback=(100, 30))
        available_width = max(10, terminal.columns - 2)
        available_height = max(6, terminal.lines - 2)
        return (
            str(min(preferred_height, available_height)),
            str(min(preferred_width, available_width)),
        )

    def _choice(self, args: list[str]) -> str:
        result = subprocess.run(
            ["whiptail", "--output-fd", "1", *args],
            stdout=subprocess.PIPE, stderr=None, text=True, env=self.env, check=False,
        )
        if result.returncode != 0:
            raise Cancelled
        return result.stdout.strip()

    def menu(self, title: str, text: str, items: list[tuple[str, str]], *, cancel: str = "Выход") -> str:
        if self.plain:
            # Only the dedicated application-exit row is represented by 0.
            # A node role may legitimately use the internal key ``exit``.
            visible_items = [
                item for item in items
                if not (item[0] == "exit" and item[1].startswith("🚪"))
            ]
            while True:
                self._plain_heading(title, text)
                width = self._plain_width()
                self._menu_rows(visible_items)
                self._navigation(cancel)
                answer = builtins.input(self._paint("1;33", "Выберите номер: ")).strip()
                command = navigation_command(answer)
                if answer == "0" or command == "back":
                    raise Cancelled
                if command == "menu":
                    raise MainMenu
                if answer.isdigit() and 1 <= int(answer) <= len(visible_items):
                    return visible_items[int(answer) - 1][0]
                print(self._styled_text(
                    "⚠ Введите номер, «назад» / back или «меню» / menu.",
                    self._plain_width(),
                ))
        flat = [part for item in items for part in item]
        height, width = self._geometry(22, 78)
        list_height = str(max(3, min(13, int(height) - 7)))
        return self._choice([
            "--title", title, "--backtitle", "DKBOX • управление сервером",
            "--ok-button", "Выбрать", "--cancel-button", cancel,
            "--menu", text, height, width, list_height, *flat,
        ])

    def input(self, title: str, text: str, default: str = "", *, danger: bool = False) -> str:
        paragraphs = text.split("\n\n")
        if self.plain:
            if danger and paragraphs:
                styled = ["🚨 " + paragraphs[0]]
                styled.extend("⚠ " + paragraph for paragraph in paragraphs[1:-1])
                if len(paragraphs) > 1:
                    styled.append("🔴 " + paragraphs[-1])
                display_text = "\n\n".join(styled)
            else:
                display_text = text
            self._plain_heading(title, display_text)
            suffix = f" [{default}]" if default else ""
            if default:
                print(self._paint("1;32", "Если значение верно — нажмите Enter."))
            print(
                f"{self._paint('1;36', 'M')} — главное меню; "
                f"{self._paint('1;31', '0')} — назад."
            )
            value = builtins.input(self._paint("1;33", f"Введите значение{suffix}: ")).strip()
            command = navigation_command(value)
            if value == "0" or command == "back":
                raise Cancelled
            if command == "menu":
                raise MainMenu
            return value or default
        height, width = self._geometry(11, 78)
        if danger and paragraphs:
            styled = [f"\\Z1{paragraphs[0]}\\Zn"]
            styled.extend(f"\\Z3{paragraph}\\Zn" for paragraph in paragraphs[1:-1])
            if len(paragraphs) > 1:
                styled.append(f"\\Z1{paragraphs[-1]}\\Zn")
            dialog_text = "\n\n".join(styled)
        else:
            dialog_text = text
        colors = ["--colors"] if danger else []
        return self._choice([
            "--title", title, "--backtitle", "DKBOX • мастер установки",
            *colors,
            "--ok-button", "Далее", "--cancel-button", "Назад",
            "--inputbox", dialog_text, height, width, default,
        ])

    def secret(self, title: str, text: str) -> str:
        """Read a short-lived secret without echoing it or placing it in argv."""
        if not self.plain:
            return self.input(title, text)
        self._plain_heading(title, text)
        print(
            f"{self._paint('1;36', 'M')} — главное меню; "
            f"{self._paint('1;31', '0')} — назад."
        )
        value = getpass.getpass(self._paint("1;33", "Введите значение: ")).strip()
        command = navigation_command(value)
        if value == "0" or command == "back":
            raise Cancelled
        if command == "menu":
            raise MainMenu
        return value

    def checklist(
        self, title: str, text: str, items: list[tuple[str, str, bool]], *, cancel: str = "Назад"
    ) -> set[str]:
        if self.plain:
            selected = {key for key, _label, enabled in items if enabled}
            while True:
                self._plain_heading(title, text)
                width = self._plain_width()
                for number, (key, label, _enabled) in enumerate(items, 1):
                    mark = self._paint("1;32", "✓") if key in selected else self._paint("0;37", "○")
                    prefix = f"{number}. [{mark}]"
                    parts = self._fit_text(self._menu_label(label), max(20, width - max(2, len(str(number))) - 7)).splitlines()
                    code = self._menu_code(label)
                    print(f"{self._paint('1;36', f'{number:>2}.')} [{mark}] {self._paint(code, parts[0])}")
                    continuation = " " * (max(2, len(str(number))) + 5)
                    for part in parts[1:]:
                        print(continuation + self._paint(code, part.lstrip()))
                print(self._paint("0;34", "-" * width))
                print(self._paint("1;36", "КАК ВЫБИРАТЬ"))
                print(f"Один пункт:  {self._paint('1;32', '3')}")
                print(f"Несколько:   {self._paint('1;32', '1 3 5')}")
                print(self._paint("1;32", "Enter — сохранить выбранное"))
                self._navigation(cancel)
                answer = builtins.input(self._paint("1;33", "Ваш выбор: ")).strip()
                command = navigation_command(answer)
                if answer == "0" or command == "back":
                    raise Cancelled
                if command == "menu":
                    raise MainMenu
                if not answer:
                    return selected
                if "," in answer:
                    print(self._paint("1;31", "Запятые использовать нельзя."))
                    print(f"Введите номера через пробел: {self._paint('1;32', '1 3 5')}.")
                    continue
                if answer.isdigit() and int(answer) > len(items) and len(answer) > 1:
                    spaced = " ".join(answer)
                    print(self._paint(
                        "1;31",
                        f"Нельзя вводить номера слитно: {answer}.",
                    ))
                    print(f"Через пробел:  {self._paint('1;32', spaced)}")
                    continue
                numbers = answer.split()
                if numbers and all(
                    part.isdigit() and 1 <= int(part) <= len(items) for part in numbers
                ):
                    for part in numbers:
                        key = items[int(part) - 1][0]
                        if key in selected:
                            selected.remove(key)
                        else:
                            selected.add(key)
                    continue
                print("Укажите существующие номера через пробел.")
        flat = [part for key, label, enabled in items for part in (key, label, "on" if enabled else "off")]
        height, width = self._geometry(24, 82)
        result = self._choice([
            "--title", title, "--backtitle", "DKBOX • управление пользователями",
            "--ok-button", "Готово", "--cancel-button", cancel,
            "--separate-output", "--checklist", text, height, width,
            str(max(4, min(14, int(height) - 8))), *flat,
        ])
        return set(shlex.split(result)) if result else set()

    def optional_limit(self, title: str, text: str) -> str:
        """Read an optional numeric limit: empty is unlimited and zero navigates back."""
        prompt = text + "\n\nEnter — без ограничения; 0 — назад."
        if self.plain:
            self._plain_heading(title, text)
            print(
                f"{self._paint('1;32', 'Enter')} — без ограничения; "
                f"{self._paint('1;31', '0')} — назад; "
                f"{self._paint('1;36', 'M')} — главное меню."
            )
            value = builtins.input(self._paint("1;33", "Введите число: ")).strip()
        else:
            height, width = self._geometry(13, 78)
            value = self._choice([
                "--title", title, "--backtitle", "DKBOX • управление пользователями",
                "--ok-button", "Далее", "--cancel-button", "Назад",
                "--inputbox", prompt, height, width, "",
            ]).strip()
        command = navigation_command(value)
        if value == "0" or command == "back":
            raise Cancelled
        if command == "menu":
            raise MainMenu
        return value or "0"

    def yesno(self, title: str, text: str, *, yes: str = "Продолжить", no: str = "Назад") -> bool:
        if self.plain:
            self._plain_heading(title, text)
            while True:
                print(self._paint("1;32", "1 / да / yes — " + yes))
                print(self._paint("1;31", "0 / нет / no — " + no))
                print(self._paint("1;36", "M / меню / menu — главное меню"))
                answer = builtins.input(self._paint("1;33", "Ваш выбор: ")).strip()
                command = navigation_command(answer)
                normalized = answer.casefold()
                if answer == "1" or normalized in {"да", "yes", "y"}:
                    return True
                if answer == "0" or normalized in {"нет", "no", "n"} or command == "back":
                    return False
                if command == "menu":
                    raise MainMenu
                print("Введите 1 / да / yes, 0 / нет / no или меню / menu.")
        height, width = self._geometry(18, 78)
        result = subprocess.run(
            ["whiptail", "--title", title, "--backtitle", "DKBOX • подтверждение",
             "--yes-button", yes, "--no-button", no, "--yesno", text, height, width],
            env=self.env, check=False,
        )
        return result.returncode == 0

    def message(self, title: str, text: str) -> None:
        if self.plain:
            self._plain_heading(title, text)
            print(self._paint("0;34", "-" * self._plain_width()))
            answer = builtins.input(
                self._paint("1;33", "Enter — продолжить; M / меню / menu — главное меню: ")
            )
            if navigation_command(answer) == "menu":
                raise MainMenu
            return
        height, width = self._geometry(22, 78)
        subprocess.run(
            ["whiptail", "--title", title, "--backtitle", "DKBOX • информация",
             "--ok-button", "Закрыть", "--msgbox", text, height, width],
            env=self.env, check=False,
        )

    def status(self, title: str, text: str) -> None:
        """Show non-blocking progress text while a synchronous operation runs."""
        if self.plain:
            self._plain_heading(title, "⏳ " + text)
            sys.stdout.flush()
            return
        height, width = self._geometry(10, 78)
        subprocess.run(
            ["whiptail", "--title", title, "--backtitle", "DKBOX • операция выполняется",
             "--infobox", text, height, width],
            env=self.env, check=False,
        )

    def textbox(self, title: str, text: str) -> None:
        if self.plain:
            self._plain_heading(title, text)
            print(self._paint("0;34", "-" * self._plain_width()))
            answer = builtins.input(
                self._paint("1;33", "Enter — назад; M / меню / menu — главное меню: ")
            )
            if navigation_command(answer) == "menu":
                raise MainMenu
            return
        descriptor, name = tempfile.mkstemp(prefix="dkbox-view-", text=True)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(text.rstrip() + "\n")
            height, width = self._geometry(25, 92)
            subprocess.run(
                ["whiptail", "--title", title, "--backtitle", "DKBOX • сведения",
                 "--ok-button", "Закрыть", "--scrolltext", "--textbox", name, height, width],
                env=self.env, check=False,
            )
        finally:
            pathlib.Path(name).unlink(missing_ok=True)

    def _plain_progress(self, complete: int, current: str, stages: int, *, finished: bool = False) -> None:
        """Draw a compact coloured progress card that stays readable in narrow terminals."""
        total = max(stages, 1)
        shown = total if finished else min(max(complete, 0), total)
        percent = 100 if finished else min(95, int(shown * 100 / total))
        width = self._plain_width()
        bar_width = max(12, min(24, width - 12))
        filled = bar_width if finished else int(bar_width * percent / 100)
        bar = (
            self._paint("1;32", "█" * filled)
            + self._paint("0;90", "░" * (bar_width - filled))
        )
        label = "Установка завершена" if finished else INSTALL_STAGE_LABELS.get(current, current or "Подготовка")
        state = "ГОТОВО" if finished else "СЕЙЧАС ВЫПОЛНЯЕТСЯ"
        state_colour = "1;32" if finished else "1;33"
        print()
        print(self._paint("1;36", f"ЭТАП {shown:02d} ИЗ {total:02d}  •  {percent:3d}%"))
        print(f"[{bar}]")
        print(self._paint(state_colour, f"{state}: {label}"), flush=True)

    def _plain_install_notice(self) -> None:
        """Highlight the long-running operation without relying on colour emoji support."""
        width = self._plain_width()
        rule = "!" * width
        print(self._paint("1;31", rule))
        print(self._paint("1;32", "ВАЖНО • УСТАНОВКА ИДЁТ АВТОМАТИЧЕСКИ"))
        print(self._paint("1;33", "Сервер работает. Не закрывайте терминал!"))
        print(self._paint("1;31", rule), flush=True)

    def gauge(self, title: str, process: subprocess.Popen, stages: int) -> int:
        if self.plain:
            self._plain_heading(title)
            self._plain_install_notice()
            previous = None
            while process.poll() is None:
                complete, current = progress()
                snapshot = (complete, current)
                if snapshot != previous:
                    self._plain_progress(complete, current, stages)
                    previous = snapshot
                time.sleep(1)
            process.wait()
            if process.returncode == 0:
                self._plain_progress(stages, "health-check", stages, finished=True)
                print(self._paint("1;36", "Далее выполняется внешняя проверка ноды."), flush=True)
            return int(process.returncode or 0)
        height, width = self._geometry(10, 78)
        gauge = subprocess.Popen(
            ["whiptail", "--title", title, "--backtitle", "DKBOX • установка",
             "--gauge", "Подготовка…", height, width, "0"],
            stdin=subprocess.PIPE, text=True, env=self.env,
        )
        try:
            while process.poll() is None:
                complete, current = progress()
                percent = min(95, int(complete * 100 / max(stages, 1)))
                message = f"Выполнено этапов: {complete} из {stages}"
                if current:
                    message += f"\nСейчас: {current}"
                try:
                    assert gauge.stdin is not None
                    gauge.stdin.write(f"XXX\n{percent}\n{message}\nXXX\n")
                    gauge.stdin.flush()
                except BrokenPipeError:
                    pass
                time.sleep(1)
            try:
                assert gauge.stdin is not None
                gauge.stdin.write("100\n")
                gauge.stdin.close()
            except BrokenPipeError:
                pass
            gauge.wait(timeout=5)
        finally:
            if gauge.poll() is None:
                gauge.terminate()
        return int(process.returncode or 0)


def progress() -> tuple[int, str]:
    try:
        journal = load(PIPELINE)
    except (OSError, ValueError, json.JSONDecodeError):
        return 0, "Подготовка файлов"
    records = journal.get("stages", [])
    complete = sum(item.get("status") == "complete" for item in records)
    current = next((str(item.get("name")) for item in records if item.get("status") == "running"), "")
    return complete, current


def public_ip() -> str:
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(url, timeout=8) as response:
                value = response.read(100).decode().strip()
            if value:
                return value
        except OSError:
            pass
    return ""


def country_flag(code: str) -> str:
    normalized = code.strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", normalized):
        return "🌍"
    return "".join(chr(0x1F1E6 + ord(letter) - ord("A")) for letter in normalized)


def detect_country() -> str:
    try:
        with urllib.request.urlopen("https://www.cloudflare.com/cdn-cgi/trace", timeout=8) as response:
            fields = dict(
                line.split("=", 1) for line in response.read(4096).decode("utf-8", errors="replace").splitlines()
                if "=" in line
            )
        code = fields.get("loc", "").strip().upper()
        return code if re.fullmatch(r"[A-Z]{2}", code) else ""
    except OSError:
        return ""


def pipeline_status() -> str:
    if not PIPELINE.exists():
        return "не устанавливалась"
    try:
        return str(load(PIPELINE).get("status", "неизвестно"))
    except (OSError, ValueError, json.JSONDecodeError):
        return "повреждён журнал"


INSTALL_STAGE_LABELS = {
    "preflight": "Предварительная проверка",
    "snapshot": "Страховочная копия",
    "base-packages": "Системные пакеты",
    "3x-ui": "3X-UI и Xray",
    "lampac": "Lampac",
    "certificate": "Домены и сертификаты",
    "secrets": "Закрытые данные",
    "configure": "Настройка служб",
    "connections": "Подключения",
    "mtproto": "Telegram MTProto",
    "security-baseline": "Защита сервера и BBR",
    "guard-observe": "Guard • подготовка",
    "guard-activate": "Guard • включение наших правил",
    "tunnel-check": "Сквозная проверка подключений • 5 из 5",
    "health-check": "Итоговая диагностика",
}

INSTALL_STAGE_HELP = {
    "preflight": "Сервер не прошёл предварительную проверку. Проверьте ОС, права root, интернет и свободное место.",
    "snapshot": "Не удалось создать страховочную копию. Установка не продолжена без возможности отката.",
    "base-packages": "Не удалось установить системные пакеты. Обычно причина — временная ошибка репозитория или сети.",
    "3x-ui": "Не удалось установить или запустить 3X-UI и Xray. Существующие этапы не подтверждены.",
    "lampac": "Не удалось установить или запустить Lampac. Остальные службы не объявлены готовыми.",
    "wildlife-site": "Не удалось установить маскировочный сайт. Проверьте журнал после безопасного выхода из мастера.",
    "certificate": "Не удалось подтвердить DNS или получить сертификат. Можно исправить домены и повторить только этот этап.",
    "secrets": "Не удалось безопасно создать закрытые данные. Неполные секреты не используются.",
    "configure": "Одна из служб не приняла конфигурацию. Предыдущая проверенная конфигурация остаётся под защитой отката.",
    "connections": "Не удалось создать или проверить подключения. Непроверенные ссылки пользователям не выдаются.",
    "mtproto": "Не удалось настроить Telegram MTProto. Проверьте его домен и повторите этап.",
    "node-enrollment": "Не удалось запустить службу регистрации дополнительных нод.",
    "security-baseline": "Сервер не прошёл проверку firewall, BBR или открытых портов. Установка не подтверждена.",
    "guard-observe": "Guard не запустил сбор событий в режиме наблюдения. Блокировки не включены.",
    "tunnel-check": (
        "Одно или несколько из пяти подключений не прошли DNS, SNI или реальную "
        "проверку трафика."
    ),
    "health-check": "Итоговая диагностика обнаружила неисправную службу. Установка не подтверждена.",
}


def journal_time(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return "не указано"
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return moment.strftime("%d.%m.%Y %H:%M %Z").strip()
    except ValueError:
        return text


def installation_journal_text() -> str:
    lines = []
    if PIPELINE.exists():
        journal = load(PIPELINE)
        status = str(journal.get("status", "unknown"))
        status_label = {
            "confirmed": "🟢 установка подтверждена",
            "awaiting-external-confirmation": "🟡 ожидает внешнего подтверждения",
            "failed-awaiting-automatic-rollback": "🔴 ошибка, включён защитный откат",
        }.get(status, f"⚪ {status}")
        lines.extend([
            "=== Основной журнал установки ===", status_label,
            f"Роль: {journal.get('role', 'не указана')}",
            f"Сервер: {journal.get('server_ip', 'не указан')}",
            f"Начало: {journal_time(journal.get('created_at'))}",
            f"Завершение: {journal_time(journal.get('completed_at'))}", "", "Этапы:",
        ])
        for index, stage in enumerate(journal.get("stages", []), 1):
            stage_status = str(stage.get("status", "unknown"))
            marker = {"complete": "✅", "running": "🔄", "failed": "❌"}.get(stage_status, "⚪")
            name = str(stage.get("name", "этап"))
            label = INSTALL_STAGE_LABELS.get(name, name)
            retry = " • завершено после повторной попытки" if stage_status == "complete" and stage.get("failed_at") else ""
            lines.append(f"{index:>2}. {marker} {label}{retry}")
        lines.extend(["", f"Файл этапов: {PIPELINE}"])
    else:
        lines.extend([
            "=== Основной журнал установки ===",
            "⚪ Установка через DKBOX на этой ноде ещё не запускалась.",
        ])

    lines.extend(["", "=== Текстовый вывод установщика ==="])
    if LOG.exists() and LOG.stat().st_size:
        content = LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        lines.extend(content[-200:])
        if len(content) > 200:
            lines.append(f"… показаны последние 200 из {len(content)} строк")
        lines.append(f"Файл: {LOG}")
    else:
        lines.extend([
            "ℹ️ Отдельный текстовый файл не создавался.",
            "Это нормально, если установка запускалась командой или восстанавливалась по этапам.",
            "Основной журнал выше остаётся полным и является главным источником состояния.",
        ])
    return "\n".join(lines)


def node_header() -> tuple[str, str]:
    if not STATE.exists():
        return (
            "⚪ Нода не установлена",
            "Начните новую установку или восстановите ноду из резервной копии.",
        )
    try:
        state = load(STATE)
    except (OSError, ValueError, json.JSONDecodeError):
        return "🔴 Ошибка состояния", "Файл состояния повреждён. Откройте диагностику."
    status = pipeline_status()
    if status == "confirmed":
        migration = state.get("migration") or {}
        if migration.get("status") == "awaiting-dns-switch":
            return (
                "🟡 Новая нода ожидает переключения DNS",
                f"Новый адрес: {state.get('server_ip')}   Старая нода не изменена.",
            )
        country = str(state.get("node_country", "")).strip().upper()
        location = f" {country_flag(country)} {country}" if re.fullmatch(r"[A-Z]{2}", country) else ""
        role_label = {
            "primary": "Главная нода",
            "entry": "Дополнительная нода • настроен RU-вход",
            "exit": "Дополнительная нода • настроен транзит / выход",
            "direct": "Универсальная дополнительная нода",
        }.get(str(state.get("role", "primary")), "Дополнительная нода")
        domains = state.get("domains", {})
        shown_domain = domains.get("primary") or domains.get("camouflage") or domains.get("panel") or "—"
        return (
            f"🟢{location} {role_label} готова",
            f"Сервер: {state.get('server_ip')}   Домен: {shown_domain}",
        )
    if status == "awaiting-external-confirmation":
        return "🟡 Нужна внешняя проверка", "Установка завершена локально, но защитный откат ещё активен."
    if status.startswith("failed"):
        return "🔴 Установка остановлена", "Исправьте ошибку и выберите «Продолжить установку»."
    return "🟡 Установка не завершена", f"Состояние: {status}"


def service_is_active(name: str) -> bool:
    result = subprocess.run(["systemctl", "is-active", "--quiet", name], check=False)
    return result.returncode == 0


def service_state(name: str) -> str:
    return "🟢 [ВКЛ]" if service_is_active(name) else "🔴 [СБОЙ]"


def status_text() -> str:
    title, subtitle = node_header()
    lines = [title, subtitle, "", "Службы:"]
    for service, label in (
        ("nginx", "Nginx"), ("x-ui", "3X-UI / Xray"), ("lampac", "Lampac"),
        ("happ-sub-adapter", "Подписки Happ / Incy"),
        ("dkbox-geo-update.timer", "Обновление геобаз"),
    ):
        lines.append(f"  {label:<27} {service_state(service)}")
    if STATE.exists():
        state = load(STATE)
        lines.extend(["", "Домены:"])
        for key, domain in sorted(state.get("domains", {}).items()):
            lines.append(f"  {key:<20} {domain}")
    lines.extend(["", f"Журнал установки: {pipeline_status()}"])
    return "\n".join(lines)


def dns_settings_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(DNS_SETTINGS_MANAGER), *arguments],
        capture_output=True, text=True, check=False, timeout=240,
    )
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка настройки DNS").strip()[-500:])
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер DNS вернул неверный ответ")
    return value


def dns_system_command(*arguments: str) -> dict:
    result = subprocess.run([sys.executable, str(SYSTEM_DNS_MANAGER), *arguments],
                            capture_output=True, text=True, check=False, timeout=90)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка системного DNS").strip()[-500:])
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер системного DNS вернул неверный ответ")
    return value


def dns_xray_command(*arguments: str) -> dict:
    result = subprocess.run([sys.executable, str(XRAY_DNS_MANAGER), *arguments],
                            capture_output=True, text=True, check=False, timeout=100)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка DNS Xray").strip()[-500:])
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер DNS Xray вернул неверный ответ")
    return value


def dns_client_trial_command(*arguments: str) -> dict:
    result = subprocess.run([sys.executable, str(CLIENT_DNS_TRIAL_MANAGER), *arguments],
                            capture_output=True, text=True, check=False, timeout=120)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка клиентского DNS").strip()[-500:])
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер клиентского DNS вернул неверный ответ")
    return value


def dns_domain_rules_menu(ui: UI, selected: str) -> None:
    def readable(rule: str) -> str:
        kind, _, domain = rule.partition(":")
        return ("только " if kind == "full" else "с поддоменами ") + domain

    while True:
        status = dns_settings_command("status", "--target", selected)
        rules = status["manual_rules"]
        description = ("Не блокировать: " + (", ".join(map(readable, rules["allow"])) or "нет") + "\n" +
                       "Блокировать: " + (", ".join(map(readable, rules["block"])) or "нет") + "\n" +
                       "Ручная блокировка имеет приоритет над исключением из загруженных списков.")
        try:
            choice = ui.menu("Ручные правила DNS", description,
                             [("allow", "✅ Не блокировать имя из списков"),
                              ("block", "⛔ Блокировать имя"),
                              ("remove_allow", "↩️ Удалить исключение"),
                              ("remove_block", "↩️ Удалить ручную блокировку")], cancel="Назад")
        except Cancelled:
            return
        if choice.startswith("remove_"):
            group = choice.removeprefix("remove_")
            if not rules[group]:
                ui.textbox("Ручные правила DNS", "В этом разделе нет правил.")
                continue
            try:
                rule = ui.menu("Удалить правило DNS", "Выберите только одно правило.",
                               [(entry, readable(entry)) for entry in rules[group]], cancel="Назад")
            except Cancelled:
                continue
        else:
            try:
                scope = ui.menu("Область правила", "Только указанное имя или оно вместе с поддоменами?",
                                [("full", "Только это имя"), ("domain", "Имя и все поддомены")], cancel="Назад")
                domain = ui.input("Домен для правила DNS", "Например: example.org", "")
            except Cancelled:
                continue
            rule = scope + ":" + domain
        field = choice + "_domain"
        plan = dns_settings_command("plan", "--target", selected, "--field", field, "--value", rule)
        action = "Удалить" if choice.startswith("remove_") else "Добавить"
        if not ui.yesno("План правила DNS", f"Служба: {plan['service']}\n{action}: {readable(plan['new'])}\n"
                        "Проверка конфига и локального DNS; откат без подтверждения через 5 минут. "
                        "Это правило действует только на выбранной ноде.", yes="Применить", no="Отмена"):
            continue
        result = dns_settings_command("apply", "--target", selected, "--field", field,
                                      "--value", rule, "--expect-sha256", plan["sha256"])
        ui.textbox("Правило DNS применено", "Операция " + result["id"][:8] +
                   ". Вернитесь в настройки OxiDNS и подтвердите после проверки; иначе сработает откат.")
        return


def dns_lists_menu(ui: UI, selected: str) -> None:
    labels = {"category-ads": "Реклама", "category-ads-all": "Расширенная реклама",
              "win-spy": "Телеметрия Windows"}
    while True:
        report = dns_settings_command("list-status", "--target", selected)
        lines = ["Списки установленной службы:"]
        for entry in report["files"]:
            description = labels.get(entry["name"], entry["name"])
            if "error" in entry:
                lines.append(f"• {description}: {entry['error']}")
            else:
                updated = datetime.fromtimestamp(entry["modified_at"], timezone.utc).strftime("%d.%m %H:%M UTC")
                state = "включён" if entry.get("enabled", True) else "выключен"
                lines.append(f"• {description}: {state}; {entry['domains']} доменов; файл {updated}")
        lines.append("Таймер: " + report.get("timer", {}).get("ActiveState", "неизвестно"))
        lines.append("Новая проверенная GeoSite: " +
                     ("есть" if report["update_available"] else "нет или статус неизвестен"))
        try:
            choice = ui.menu("Списки OxiDNS", "\n".join(lines),
                             [("rules", "✏️ Ручные правила для доменов"),
                              ("check", "🔎 Проверить домен и правила"),
                              ("categories", "⚙️ Включить или выключить категорию"),
                              ("refresh", "🔄 Обновить списки сейчас")], cancel="Назад")
        except Cancelled:
            return
        if choice == "rules":
            dns_domain_rules_menu(ui, selected)
            return
        if choice == "check":
            try:
                domain = ui.input("Проверить домен DNS", "Введите имя, например example.org", "")
            except Cancelled:
                continue
            result = dns_settings_command("domain-check", "--target", selected, "--domain", domain)
            detail = ["Домен: " + result["domain"], "Правило: " + result["decision"]]
            for category in result["categories"]:
                detail.append("Список " + labels.get(category["name"], category["name"]) +
                              ": " + ", ".join(category["rules"]))
            for mode, title in (("block", "Ручная блокировка"), ("allow", "Исключение")):
                if result["manual"][mode]:
                    detail.append(title + ": " + ", ".join(result["manual"][mode]))
            response = result["response"]
            if "error" in response:
                detail.append("Локальный DoH: ошибка — " + response["error"])
            else:
                codes = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
                detail.append("Локальный DoH сейчас: " + codes.get(response["rcode"], str(response["rcode"])) +
                              f"; ответов {response['answers']}; {response['elapsed_ms']} мс")
            if result["unevaluated_regexps"]:
                detail.append("В списках есть регулярные выражения, которые эта проверка не сопоставляет.")
            if result.get("disabled_categories"):
                detail.append("Выключенные категории: " + ", ".join(result["disabled_categories"]))
            detail.append(result["source"])
            ui.textbox("Проверка домена DNS", "\n".join(detail))
            continue
        if choice == "categories":
            try:
                category = ui.menu("Категории DNS", "Выберите одну категорию. Файлы списков не удаляются.",
                                   [(entry["name"], labels.get(entry["name"], entry["name"]) +
                                     (" [ВКЛ]" if entry.get("enabled", True) else " [ВЫКЛ]"))
                                    for entry in report["files"]], cancel="Назад")
            except Cancelled:
                continue
            entry = next(item for item in report["files"] if item["name"] == category)
            field = "disable_category" if entry.get("enabled", True) else "enable_category"
            plan = dns_settings_command("plan", "--target", selected, "--field", field, "--value", category)
            if not ui.yesno("План категории DNS", labels.get(category, category) +
                            f": {plan['old']} → {plan['new']}\n" +
                            "Изменится только выбранная локальная DNS-служба. Файл списка сохранится. "
                            "Конфиг и ответ проверяются; без подтверждения через 5 минут сработает откат.",
                            yes="Применить", no="Отмена"):
                continue
            result = dns_settings_command("apply", "--target", selected, "--field", field,
                                          "--value", category, "--expect-sha256", plan["sha256"])
            ui.textbox("Категория DNS применена", "Операция " + result["id"][:8] +
                       ". Проверьте DNS и подтвердите изменение в настройках OxiDNS; иначе сработает откат.")
            return
        if choice != "refresh":
            continue
        if not report["update_available"]:
            ui.textbox("Списки OxiDNS", "Новых проверенных данных нет. Списки не менялись.")
            continue
        if not ui.yesno("Обновление списков", "Будет запущена существующая служба обновления. "
                        "Она проверит хеш, запас памяти, конфиг и DNS-ответ; при ошибке вернёт прежние файлы. "
                        "На время проверки DNS может кратко перезапуститься.", yes="Обновить", no="Отмена"):
            continue
        result = dns_settings_command("refresh-lists", "--target", selected)
        ui.textbox("Списки OxiDNS", "Обновлено и локальный DNS ответил." if result["updated"]
                   else "Списки уже соответствуют проверенному источнику; изменений нет.")


def dns_settings_menu(ui: UI) -> None:
    targets = [("local", "🏠 Основной OxiDNS", pathlib.Path("/etc/dkbox-oxidns/config.yaml")),
               ("ru", "🏠 OxiDNS проектной RU", pathlib.Path("/etc/dkbox-oxidns-ru/config.yaml"))]
    available = [(key, label) for key, label, path in targets if path.is_file()]
    if not available:
        ui.textbox("Настройки OxiDNS", "На этой ноде нет установленного OxiDNS. Настройки не менялись.")
        return
    try:
        selected = ui.menu("Настройки OxiDNS", "Выберите локальную службу. DNS системы, Xray и клиентов не меняется.",
                           available, cancel="Назад")
    except Cancelled:
        return
    while True:
        try:
            report = dns_settings_command("status", "--target", selected)
            values = report["values"]
            pending = report.get("pending")
            text = (f"Служба: {report['service']}\n"
                    "Источники: " + " → ".join(report.get("sources", [])) + "\n"
                    f"Размер кэша: {values['size']}\n"
                    f"TTL ответов: {values['max_positive_ttl']} с\n"
                    f"TTL отрицательных: {values['max_negative_ttl']} с\n")
            if pending:
                rule_actions = {"allow_domain": "Не блокировать", "block_domain": "Блокировать",
                                "remove_allow_domain": "Удалить исключение",
                                "remove_block_domain": "Удалить блокировку"}
                if pending["field"] in rule_actions:
                    scope, _, domain = str(pending["new"]).partition(":")
                    detail = (rule_actions[pending["field"]] + ": " + domain +
                              (" (точное имя)" if scope == "full" else " (с поддоменами)"))
                elif pending["field"] in ("enable_category", "disable_category"):
                    detail = f"Категория {pending.get('value', '?')}: {pending['old']} → {pending['new']}"
                else:
                    detail = f"{pending['field']} {pending['old']} → {pending['new']}"
                text += ("\nОЖИДАЕТ ПОДТВЕРЖДЕНИЯ: " + detail +
                         ". Автооткат сработает не позднее 5 минут после применения.\n")
                items = [("confirm", "✅ Подтвердить после повторной проверки"),
                         ("rollback", "↩️ Вернуть прежнее значение")]
            elif report.get("blocked_by_other"):
                ui.textbox("Настройки OxiDNS", text + "\nИзменение другой DNS-службы ожидает подтверждения. Вернитесь к ней.")
                return
            else:
                items = [("source_info", "📋 Адреса и порядок источников"),
                         ("size", "📦 Размер кэша"),
                         ("max_positive_ttl", "⏱️ TTL обычных ответов"),
                         ("max_negative_ttl", "⏱️ TTL отрицательных ответов"),
                         ("primary_source", "🌐 Выбрать основной источник"),
                         ("source_order", "🔀 Изменить порядок резервных источников"),
                         ("add_source", "➕ Добавить DoH-источник"),
                         ("remove_source", "➖ Удалить добавленный DoH-источник"),
                         ("lists", "📋 Списки и обновление")]
            choice = ui.menu("Настройки OxiDNS", text, items, cancel="Назад")
            if choice == "source_info":
                details = report.get("source_details", [])
                lines = []
                for index, entry in enumerate(details, 1):
                    lines.append(f"{index}. {entry['tag'].replace('forward_', '').replace('_', ' ')}"
                                 f"\n   DoH: {entry['url']}"
                                 f"\n   IP подключения: {entry['dial_addr'] or 'IP указан в URL'}"
                                 f"\n   Ожидание: {entry['timeout']}")
                lines.append("При SERVFAIL/REFUSED действует отдельный резервный пул из конфига; "
                             "этот экран его пока не меняет.")
                ui.textbox("Источники OxiDNS", "\n".join(lines))
                continue
            if choice == "lists":
                dns_lists_menu(ui, selected)
                continue
            if choice in ("confirm", "rollback"):
                if not ui.yesno("DNS • " + choice,
                                "Подтвердить новый конфиг?" if choice == "confirm" else "Вернуть старый DNS-конфиг?",
                                yes="Да", no="Нет"):
                    continue
                result = dns_settings_command(choice, "--id", pending["id"])
                ui.textbox("Настройки OxiDNS", "Подтверждено." if result.get("confirmed") else "Прежний конфиг восстановлен.")
                continue
            labels = {"size": "Размер кэша (128–8192)",
                      "max_positive_ttl": "TTL обычных ответов (30–3600 с)",
                      "max_negative_ttl": "TTL отрицательных ответов (0–300 с)",
                      "primary_source": "Основной источник"}
            if choice == "remove_source":
                sources = report.get("sources", [])
                custom = [source for source in sources if source.startswith("forward_custom_")]
                if not custom:
                    ui.textbox("Источники OxiDNS", "Добавленных вручную источников нет.")
                    continue
                value = ui.menu("Удалить DoH-источник", "Источник должен быть последним в цепочке.\n"
                                "Если он выше, сначала переместите его в конец.",
                                [(source, source.replace("forward_", "")) for source in custom], cancel="Назад")
            elif choice == "add_source":
                url = ui.input("Новый DoH-источник", "HTTPS URL DNS-сервера, например https://dns.example.org/dns-query", "").strip()
                dial = ui.input("IP подключения", "Для DoH-имени обязателен IP без обращения к системному DNS. Для URL с IP оставьте пустым.", "").strip()
                value = url + "|" + dial
            elif choice == "source_order":
                sources = report.get("sources", [])
                selected_source = ui.menu("Источники OxiDNS", "Выберите источник, который нужно переместить.\n"
                                          "Текущий порядок: " + " → ".join(sources),
                                          [(source, f"{index}. {source.replace('forward_', '')}")
                                           for index, source in enumerate(sources, 1)], cancel="Назад")
                position = int(ui.menu("Место источника", "Новое место для " + selected_source.replace("forward_", ""),
                                       [(str(index), f"{index}. место") for index in range(1, len(sources) + 1)],
                                       cancel="Назад"))
                reordered = [source for source in sources if source != selected_source]
                reordered.insert(position - 1, selected_source)
                value = ",".join(reordered)
            elif choice == "primary_source":
                sources = report.get("sources", [])
                value = ui.menu("Основной DNS-источник", "Сейчас: " + (sources[0] if sources else "неизвестно") +
                                "\nОстальные источники сохраняются в резерве.",
                                [(source, source.replace("forward_", "")) for source in sources], cancel="Назад")
            else:
                raw = ui.input("DNS • " + labels[choice], "Текущее значение: " + str(values[choice]), str(values[choice]))
                try:
                    value = int(raw)
                except ValueError:
                    ui.textbox("Ошибка", "Введите целое число.")
                    continue
            plan = dns_settings_command("plan", "--target", selected, "--field", choice, "--value", str(value))
            if not plan["changed"]:
                ui.textbox("Настройки OxiDNS", "Значение не изменилось.")
                continue
            summary = (f"Служба: {plan['service']}\n{plan['label']}: {plan['old']} → {plan['new']}\n" +
                       ("Было: " + " → ".join(plan["source_order_before"]) + "\n"
                        "Станет: " + " → ".join(plan["source_order_after"]) + "\n"
                        if choice in ("primary_source", "source_order", "add_source", "remove_source") else "") +
                       "Будут проверены конфиг и ответ DoH. Независимый автооткат — 5 минут.\n"
                       "DNS системы, Xray и клиентов не меняется.")
            if not ui.yesno("План изменения DNS", summary, yes="Применить", no="Отмена"):
                continue
            result = dns_settings_command("apply", "--target", selected, "--field", choice,
                                       "--value", str(value), "--expect-sha256", plan["sha256"])
            ui.textbox("DNS • применено", "Новый конфиг ответил локально.\n" +
                       "Подтвердите его в этом меню после внешней проверки.\n" +
                       "Без подтверждения через 5 минут вернётся прежний конфиг.\n" +
                       "Номер операции: " + result["id"][:8])
        except Cancelled:
            return
        except (RuntimeError, KeyError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            ui.textbox("Ошибка настройки DNS", str(error)[:500])


def dns_access_menu(ui: UI) -> None:
    targets = [("local", "🏠 Основной OxiDNS", pathlib.Path("/etc/dkbox-oxidns/config.yaml")),
               ("ru", "🏠 OxiDNS проектной RU", pathlib.Path("/etc/dkbox-oxidns-ru/config.yaml"))]
    available = [(key, label) for key, label, path in targets if path.is_file()]
    if not available:
        ui.textbox("Доступ к DoH", "На этой ноде не найден установленный OxiDNS.")
        return
    try:
        selected = ui.menu("Доступ к DoH", "Выберите локальную службу.", available, cancel="Назад")
    except Cancelled:
        return
    while True:
        try:
            report = dns_settings_command("access-status", "--target", selected)
            lines = ["Имена: " + ", ".join(report["names"]),
                     "Разрешённые исходные адреса: " + (", ".join(report["allowed_sources"]) or "не указаны"),
                     "Остальные: " + ("запрещены в этом location" if report["deny_all"] else "нет явного deny all"),
                     "Сертификат: " + ("файл найден" if report["certificate_exists"] else "файл не найден"),
                     "Проверка Nginx: " + ("конфиг проходит nginx -t" if report["nginx_config_valid"]
                                          else "nginx -t не прошёл"),
                     "Guard на веб-маршруте: " + ("подключён" if report["guard_hook"] else "не найден"),
                     "Файл: " + report["config"]]
            if report["included_policy"]:
                lines.append("Дополнительные include: " + ", ".join(report["included_policy"]))
            lines.append(report["external_probe"])
            pending = report.get("pending")
            if pending:
                lines.append("ОЖИДАЕТ ПОДТВЕРЖДЕНИЯ: " + str(pending.get("value")) +
                             ". Без подтверждения прежний доступ вернётся через 5 минут.")
                choices = [("confirm", "✅ Подтвердить после внешней проверки"),
                           ("rollback", "↩️ Вернуть прежний доступ")]
            elif report.get("blocked_by_other"):
                ui.textbox("Доступ к DoH", "\n".join(lines) +
                           "\nДругое изменение DNS ожидает подтверждения.")
                return
            else:
                choices = [("add", "➕ Разрешить один IP"),
                           ("remove", "➖ Убрать один IP")]
            action = ui.menu("Доступ к DoH", "\n".join(lines), choices, cancel="Назад")
            if action in ("confirm", "rollback"):
                if ui.yesno("Доступ к DoH", "Подтвердить новый доступ после проверки?" if action == "confirm"
                            else "Вернуть предыдущий список адресов?", yes="Да", no="Нет"):
                    dns_settings_command(action, "--id", pending["id"])
                continue
            if action == "remove":
                removable = [address for address in report["allowed_sources"] if address != "127.0.0.1"]
                if not removable:
                    ui.textbox("Доступ к DoH", "Нет адресов, которые можно убрать.")
                    continue
                address = ui.menu("Убрать доступ DoH", "Выберите один адрес.",
                                  [(entry, entry) for entry in removable], cancel="Назад")
            else:
                address = ui.input("Разрешить IP для DoH", "Один доверенный IP без маски сети.", "")
            plan = dns_settings_command("access-plan", "--target", selected,
                                        "--action", action, "--address", address)
            if not ui.yesno("План доступа DoH", "Домен: " + ", ".join(report["names"]) +
                            "\nАдрес: " + plan["address"] + "\nБыло: " + ", ".join(plan["before"]) +
                            "\nСтанет: " + ", ".join(plan["after"]) +
                            "\nИзменится только эта нода. Будут проверены Nginx и локальный DNS. "
                            "После применения проверьте доступ извне; без подтверждения через 5 минут сработает откат.",
                            yes="Применить", no="Отмена"):
                continue
            result = dns_settings_command("access-apply", "--target", selected,
                                          "--action", action, "--address", address,
                                          "--expect-sha256", plan["sha256"])
            ui.textbox("Доступ DoH применён", "Операция " + result["id"][:8] +
                       ". Проверьте разрешённый и запрещённый адреса, затем подтвердите; иначе сработает откат.")
        except Cancelled:
            return
        except (RuntimeError, KeyError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            ui.textbox("Доступ к DoH", "Ошибка: " + str(error)[:400])


def dns_system_menu(ui: UI) -> None:
    labels = {"doh": "Основной DoH", "doh-list": "Список DoH",
              "dot": "Резерв DoT", "plain": "Последний открытый DNS"}
    while True:
        try:
            report = dns_system_command("status")
            lines = ["Системные запросы идут через локальный DNS этой ноды."]
            for field, label in labels.items():
                if field == "doh-list":
                    continue
                entry = report["sources"][field]
                lines.append(f"{label}: {entry['url']}" +
                             (f" • IP {entry['dial_ip']}" if entry["dial_ip"] else ""))
            for index, entry in enumerate(report["doh_sources"][1:], 2):
                lines.insert(index, f"Резерв DoH {index}: {entry['url']}" +
                             (f" • IP {entry['dial_ip']}" if entry["dial_ip"] else ""))
            lines.append("Служба: " + ("работает" if report["service_active"] else "не работает"))
            lines.append("Рабочий файл применён: " + ("да" if report["active_matches"] else "нет"))
            lines.append("Последняя исправная копия совпадает: " +
                         ("да" if report["last_good_matches"] else "нет"))
            lines.append("Последний открытый DNS используется лишь при отказе зашифрованных ступеней.")
            pending = report.get("pending")
            if pending:
                lines.append("ОЖИДАЕТ ПОДТВЕРЖДЕНИЯ: " + labels[pending["field"]] +
                             ". Без подтверждения возврат через 5 минут.")
                actions = [("confirm", "✅ Подтвердить после проверки"),
                           ("rollback", "↩️ Вернуть предыдущую настройку")]
            else:
                actions = [(field, "⚙️ Изменить: " + label) for field, label in labels.items()
                           if field != "doh-list"]
                actions.insert(1, ("doh-list", "⚙️ Порядок и резервные DoH"))
            actions.insert(0, ("check", "🔎 Проверить каждый источник сейчас"))
            choice = ui.menu("DNS системы", "\n".join(lines), actions, cancel="Назад")
            if choice == "check":
                checked = dns_system_command("check-sources")
                ui.textbox("Проверка системного DNS", "\n".join(
                    f"{('DoH ' + field[4:] if field.startswith('doh-') else labels[field])}: "
                    f"{entry['result']} • {entry['elapsed_ms']} мс"
                    for field, entry in checked["sources"].items()) + "\n" + checked["scope"])
                continue
            if choice == "doh-list":
                dns_system_doh_menu(ui)
                continue
            if choice in ("confirm", "rollback"):
                if ui.yesno("DNS системы", "Подтвердить изменение и обновить исправную копию?" if choice == "confirm"
                            else "Вернуть прежний системный DNS?", yes="Да", no="Нет"):
                    dns_system_command(choice, "--id", pending["id"])
                continue
            old = report["sources"][choice]
            url = ui.input(labels[choice], "Адрес: https://.../dns-query, tls://...:853 или udp://IP:53.\n"
                           "DNS Xray и клиентов не меняется.", old["url"]).strip()
            dial = ui.input("IP подключения", "Для имени обязателен IP без обращения к системному DNS.",
                            old["dial_ip"]).strip()
            preview = dns_system_command("plan", "--field", choice, "--url", url, "--dial-ip", dial)
            if not preview["changed"]:
                ui.textbox("DNS системы", "Настройка не изменилась.")
                continue
            if not ui.yesno("План системного DNS", labels[choice] + "\nБыло: " + old["url"] +
                            "\nСтанет: " + preview["after"]["url"] +
                            "\nIP подключения: " + (preview["after"]["dial_ip"] or "в адресе") +
                            "\nПроверка источника, конфига и системного разрешения. "
                            "Автооткат через 5 минут без подтверждения.", yes="Применить", no="Отмена"):
                continue
            result = dns_system_command("apply", "--field", choice, "--url", url,
                                        "--dial-ip", dial, "--expect-sha256", preview["sha256"])
            ui.textbox("DNS системы", "Изменение применено. Проверьте доступ и подтвердите в этом меню.\n"
                       "Без подтверждения вернётся прежний конфиг. Операция " + result["id"][:8])
        except Cancelled:
            return
        except (RuntimeError, KeyError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            ui.textbox("DNS системы", "Ошибка: " + str(error)[:500])


def dns_system_doh_menu(ui: UI) -> None:
    while True:
        try:
            report = dns_system_command("status")
            if report.get("pending"):
                return
            entries = report["doh_sources"]
            lines = ["DoH запрашивается в указанном порядке. При сетевом отказе — следующий DoH, затем DoT и обычный DNS."]
            lines.extend(f"{index + 1}. {item['url']}" +
                         (f" • IP {item['dial_ip']}" if item["dial_ip"] else "")
                         for index, item in enumerate(entries))
            actions = [("source:" + str(index), f"⚙️ Источник {index + 1}: {item['url']}")
                       for index, item in enumerate(entries)]
            if len(entries) < 4:
                actions.append(("add", "➕ Добавить резервный DoH"))
            choice = ui.menu("DNS системы • DoH", "\n".join(lines), actions, cancel="Назад")
            index = len(entries) if choice == "add" else int(choice.split(":", 1)[1])
            operation = "add"
            if choice != "add":
                operation = ui.menu("DoH " + str(index + 1), entries[index]["url"],
                                    [("replace", "✏️ Заменить адрес"),
                                     ("up", "⬆️ Поднять в списке"),
                                     ("down", "⬇️ Опустить в списке"),
                                     ("remove", "🗑️ Удалить источник")], cancel="Назад")
            url = ""
            dial_ip = ""
            if operation in ("add", "replace"):
                old = entries[index] if operation == "replace" else {}
                url = ui.input("DoH системы", "Полный адрес HTTPS с путём /dns-query.",
                               old.get("url", "")).strip()
                dial_ip = ui.input("IP подключения", "Для DNS-имени обязателен IP без системного DNS.",
                                   old.get("dial_ip", "")).strip()
            arguments = ("--operation", operation, "--index", str(index),
                         "--url", url, "--dial-ip", dial_ip)
            preview = dns_system_command("doh-plan", *arguments)
            if not preview["changed"]:
                ui.textbox("DoH системы", "Порядок и адреса не изменились.")
                continue
            after = "\n".join(f"{number + 1}. {item['url']}" for number, item in enumerate(preview["after"]))
            if not ui.yesno("План DoH системы", "Новый порядок:\n" + after +
                            "\nКонфиг OxiDNS и системный запрос будут проверены. "
                            "Без подтверждения через 5 минут вернётся предыдущий порядок.",
                            yes="Применить", no="Отмена"):
                continue
            result = dns_system_command("doh-apply", *arguments,
                                        "--expect-sha256", preview["sha256"])
            ui.textbox("DoH системы", "Применено. Проверьте DNS и подтвердите в разделе DNS системы. "
                       "Операция " + result["id"][:8])
            return
        except Cancelled:
            return
        except (RuntimeError, KeyError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            ui.textbox("DoH системы", "Ошибка: " + str(error)[:500])


def dns_xray_menu(ui: UI) -> None:
    while True:
        try:
            report = dns_xray_command("status")
            entries = report["dns"]["servers"]
            lines = ["Порядок DNS в сохранённом шаблоне x-ui:"]
            lines.extend(f"{index + 1}. {entry['address']} • {entry.get('timeoutMs') or '?'} мс"
                         for index, entry in enumerate(entries))
            lines.append("Рабочий файл совпадает: " + ("да" if report["runtime_matches"] else "нет"))
            lines.append("x-ui: " + ("работает" if report["service_active"] else "не работает"))
            lines.append("Смена требует перезапуска x-ui и может кратко прервать подключения.")
            pending = report.get("pending")
            if pending:
                lines.append("ОЖИДАЕТ ПОДТВЕРЖДЕНИЯ: через 5 минут автоматический возврат.")
                actions = [("confirm", "✅ Подтвердить после проверки подключений"),
                           ("rollback", "↩️ Вернуть предыдущий DNS Xray")]
            else:
                actions = [("server:" + str(index), f"⚙️ Сервер {index + 1}: {entry['address']}")
                           for index, entry in enumerate(entries)]
                actions.append(("add", "➕ Добавить резервный DoH"))
            choice = ui.menu("DNS Xray", "\n".join(lines), actions, cancel="Назад")
            if choice in ("confirm", "rollback"):
                if ui.yesno("DNS Xray", "Подтвердить изменение?" if choice == "confirm"
                            else "Вернуть прежний DNS Xray?", yes="Да", no="Нет"):
                    dns_xray_command(choice, "--id", pending["id"])
                continue
            index = len(entries) if choice == "add" else int(choice.split(":", 1)[1])
            operation = "add"
            if choice != "add":
                operation = ui.menu("DNS Xray • сервер " + str(index + 1), entries[index]["address"],
                                    [("replace", "✏️ Заменить адрес DoH"),
                                     ("up", "⬆️ Поднять в списке"),
                                     ("down", "⬇️ Опустить в списке"),
                                     ("remove", "🗑️ Удалить DNS-сервер")], cancel="Назад")
            url = ""
            dial_ip = ""
            if operation in ("add", "replace"):
                url = ui.input("DoH Xray", "Полный HTTPS-адрес, например https://dns.example/dns-query.",
                               entries[index]["address"] if operation == "replace" else "").strip()
                dial_ip = ui.input("IP подключения DoH", "Для нового DNS-имени нужен IP, чтобы избежать зависимости от системного DNS.",
                                   "").strip()
            arguments = ("--operation", operation, "--index", str(index),
                         "--url", url, "--dial-ip", dial_ip)
            preview = dns_xray_command("plan", *arguments)
            if not preview["changed"]:
                ui.textbox("DNS Xray", "Порядок и адреса не изменились.")
                continue
            after = "\n".join(f"{number + 1}. {item['address']}"
                              for number, item in enumerate(preview["after"]["servers"]))
            if not ui.yesno("План DNS Xray", "Новый порядок:\n" + after +
                            "\nБудет проверен DoH и конфиг Xray, затем перезапущен x-ui. "
                            "Без подтверждения через 5 минут вернётся прежний шаблон.",
                            yes="Применить", no="Отмена"):
                continue
            result = dns_xray_command("apply", *arguments, "--expect-sha256", preview["sha256"])
            ui.textbox("DNS Xray", "Применено. Проверьте подключение и подтвердите в этом меню. "
                       "Иначе будет автоматический возврат. Операция " + result["id"][:8])
        except Cancelled:
            return
        except (RuntimeError, KeyError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            ui.textbox("DNS Xray", "Ошибка: " + str(error)[:500])


def dns_client_trial_menu(ui: UI) -> None:
    while True:
        at_status = True
        try:
            report = dns_client_trial_command("status")
            at_status = False
            entries = report["sources"]
            lines = ["DNS-профили Incy: одна пробная карточка и многопрофильная выдача.",
                     "Если обычная подписка переведена на многопрофильную выдачу, её DNS тоже изменится.",
                     "Другие подписки и клиенты с VLESS-ссылками не меняются.",
                     "Порядок при следующем обновлении карточки:"]
            lines.extend(f"{number + 1}. {item['address']} • {item['timeout_ms']} мс" +
                         (f" • IP {item['dial_ip']}" if item["dial_ip"] else "")
                         for number, item in enumerate(entries))
            lines.append("Адаптер подписки: " + ("работает" if report["adapter_active"] else "не работает"))
            pending = report.get("pending")
            if pending:
                lines.append("ОЖИДАЕТ ПОДТВЕРЖДЕНИЯ: возврат через 5 минут.")
                actions = [("confirm", "✅ Подтвердить после обновления карточки"),
                           ("rollback", "↩️ Вернуть прежнюю выдачу")]
            else:
                actions = [("server:" + str(number), f"⚙️ Источник {number + 1}: {item['address']}")
                           for number, item in enumerate(entries)]
                actions += [("add", "➕ Добавить DoH в конец"),
                            ("check", "🔎 Проверить все источники сейчас")]
            choice = ui.menu("DNS клиентов • проектные карточки", "\n".join(lines), actions, cancel="Назад")
            if choice == "check":
                checked = dns_client_trial_command("check-sources")
                ui.textbox("Проверка DNS карточки", "\n".join(
                    f"{item['address']}: {item['result']} • {item['elapsed_ms']} мс"
                    for item in checked["sources"]))
                continue
            if choice in ("confirm", "rollback"):
                if ui.yesno("DNS клиентов", "Подтвердить новую выдачу?" if choice == "confirm"
                            else "Вернуть прежнюю выдачу?", yes="Да", no="Нет"):
                    dns_client_trial_command(choice, "--id", pending["id"])
                continue
            index = len(entries) if choice == "add" else int(choice.split(":", 1)[1])
            operation = "add"
            if choice != "add":
                operation = ui.menu("DNS карточки • источник " + str(index + 1),
                                    entries[index]["address"],
                                    [("replace", "✏️ Изменить адрес и тайм-аут"),
                                     ("up", "⬆️ Поднять в списке"),
                                     ("down", "⬇️ Опустить в списке"),
                                     ("remove", "🗑️ Удалить источник")], cancel="Назад")
            address = ""
            dial_ip = ""
            timeout_ms = 3000
            if operation in ("add", "replace"):
                old = entries[index] if operation == "replace" else {}
                address = ui.input("DoH карточки", "Полный HTTPS-адрес с /dns-query.",
                                   old.get("address", "")).strip()
                dial_ip = ui.input("IP подключения", "Для DNS-имени обязателен IP без системного DNS.",
                                   old.get("dial_ip", "")).strip()
                timeout_ms = int(ui.input("Тайм-аут", "Миллисекунды: от 500 до 10000.",
                                          str(old.get("timeout_ms", 3000))).strip())
            arguments = ("--operation", operation, "--index", str(index),
                         "--address", address, "--dial-ip", dial_ip,
                         "--timeout-ms", str(timeout_ms))
            preview = dns_client_trial_command("plan", *arguments)
            if not preview["changed"]:
                ui.textbox("DNS клиентов", "Порядок и значения не изменились.")
                continue
            after = "\n".join(f"{number + 1}. {item['address']} • {item['timeout_ms']} мс"
                              for number, item in enumerate(preview["after"]))
            if not ui.yesno("План DNS карточки", "После изменения обе проектные DNS-карточки будут отдавать:\n" +
                            after + "\nБудет проверена реальная локальная выдача. "
                            "Без подтверждения через 5 минут вернётся прежний порядок.",
                            yes="Применить", no="Отмена"):
                continue
            result = dns_client_trial_command("apply", *arguments,
                                              "--expect-sha256", preview["sha256"])
            ui.textbox("DNS клиентов", "Выдача проектных DNS-карточек обновлена. Проверьте их в Incy "
                       "и подтвердите здесь. Операция " + result["id"][:8])
        except Cancelled:
            return
        except (RuntimeError, KeyError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as error:
            ui.textbox("DNS клиентов", "Ошибка: " + str(error)[:500])
            if at_status:
                return


def dns_menu(ui: UI) -> None:
    """Show DNS facts and manage local OxiDNS settings."""
    while True:
        try:
            choice = ui.menu(
                "🌐 DNS • DKBOX",
                "Просмотр состояния — снимок на момент открытия. Пункт «Проверить сейчас» выполняет новые запросы при каждом нажатии.",
                [
                    ("probe", "🩺 Проверить DNS сейчас"),
                    ("own", "🏠 Состояние своего DNS"),
                    ("system", "🖥️ Источники DNS системы"),
                    ("xray", "🔀 Источники DNS Xray"),
                    ("clients", "📱 DNS клиентов • проектные карточки FI"),
                    ("cache", "⚙️ Настроить свой DNS"),
                    ("access", "🔐 Доступ к своему DoH"),
                ],
                cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "cache":
            dns_settings_menu(ui)
            continue
        if choice == "access":
            dns_access_menu(ui)
            continue
        if choice == "system":
            dns_system_menu(ui)
            continue
        if choice == "xray":
            dns_xray_menu(ui)
            continue
        if choice == "clients":
            dns_client_trial_menu(ui)
            continue
        sections = ("own", "system") if choice == "probe" else (choice,)
        reports = []
        for section in sections:
            command = [sys.executable, str(DNS_STATUS), section]
            if choice == "probe":
                command.append("--probe")
            try:
                result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=12)
                reports.append(result.stdout if result.returncode == 0 else
                               "Не удалось проверить DNS.\n" + (result.stderr or result.stdout))
            except subprocess.TimeoutExpired:
                reports.append("Проверка DNS не ответила за 12 секунд: " + section)
        if choice == "probe":
            reports.append("Это результат на момент нажатия. Для новой проверки вернитесь и нажмите пункт ещё раз. Сбой после проверки без постоянного мониторинга здесь не отображается.")
        ui.textbox("DNS • " + ("проверка сейчас" if choice == "probe" else choice), "\n\n".join(reports))


def access_text() -> str:
    if not STATE.exists() or not SECRETS.exists():
        return "Установка ещё не создала данные доступа."
    state, secrets = load(STATE), load(SECRETS)
    domains = state["domains"]
    panel = secrets["panel"]
    clients = secrets.get("lampac", {}).get("clients", [])
    owner = clients[0] if clients else {}
    sub_path = str(secrets.get("subscription", {}).get("path", "")).rstrip("/")
    service_domain = public_service_domain(state)
    lines = [
        "ДАННЫЕ ДОСТУПА К " + (
            "ГЛАВНОЙ НОДЕ" if state.get("role") == "primary" else "ЭТОЙ НОДЕ"
        ),
        "Храните их в закрытом месте. Не отправляйте в общий чат.", "",
        "3X-UI:",
        f"  Адрес:   https://{domains['panel']}{panel['web_base_path']}/",
        f"  Логин:   {panel['username']}",
        f"  Пароль:  {panel['password']}",
    ]
    if domains.get("subscription") and sub_path and owner.get("sub_id"):
        lines.extend([
            "", "Подписка владельца:",
            f"  https://{domains['subscription']}{sub_path}/{owner['sub_id']}",
        ])
    if service_domain and owner.get("lampac_code"):
        lines.extend([
            "", "Lampac:",
            f"  Адрес:   https://{service_domain}/",
            f"  Код:     {owner['lampac_code']}",
        ])
    if domains.get("torrserver"):
        lines.extend([
            "", "Отдельный TorrServer:",
            f"  Адрес:   https://{domains['torrserver']}/",
            f"  Логин:   {secrets['torrserver']['username']}",
            f"  Пароль:  {secrets['torrserver']['password']}",
        ])
    return "\n".join(lines)


def user_command(*arguments: str) -> object:
    result = subprocess.run(
        [sys.executable, str(USER_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления пользователями").strip())
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер пользователей вернул некорректный результат") from error


def managed_user_list() -> list[dict]:
    """Hide foreign/synchronised Xray identities from DKBOX user controls."""
    users = user_command("list")
    if not isinstance(users, list):
        raise RuntimeError("Менеджер пользователей вернул некорректный список")
    return [item for item in users if bool(item.get("managed"))]


def connection_command(*arguments: str) -> object:
    result = subprocess.run(
        [sys.executable, str(CONNECTION_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления подключениями").strip())
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер подключений вернул некорректный результат") from error


def mtproto_command(*arguments: str) -> object:
    result = subprocess.run(
        [sys.executable, str(MTPROTO_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления MTProto").strip())
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер MTProto вернул некорректный результат") from error


def routing_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(ROUTING_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления правилами ноды").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер правил вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер правил вернул неправильный формат")
    return value


def backup_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(BACKUP_MANAGER), "--json", *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления резервными копиями").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер резервных копий вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер резервных копий вернул неправильный формат")
    return value


def recovery_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(RECOVERY_MANAGER), "--json", *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка переноса главной ноды").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Мастер переноса вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Мастер переноса вернул неправильный формат")
    return value


def node_registry_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(NODE_REGISTRY_MANAGER), "--json", *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка реестра нод").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Реестр нод вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Реестр нод вернул неправильный формат")
    return value


def cascade_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(CASCADE_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка мастера каскадов").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Мастер каскадов вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Мастер каскадов вернул неправильный формат")
    return value


def node_job_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(NODE_JOB_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка очереди команд нод").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Очередь команд нод вернула некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Очередь команд нод вернула неправильный формат")
    return value


def node_xui_sync_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(NODE_XUI_SYNC), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка публикации каскада").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Синхронизация 3X-UI вернула некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Синхронизация 3X-UI вернула неправильный формат")
    return value


def storage_cleanup_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(STORAGE_CLEANUP_MANAGER), "--json", *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка автоочистки").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Автоочистка вернула некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Автоочистка вернула неправильный формат")
    return value


def torrserver_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(TORRSERVER_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления TorrServer").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер TorrServer вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер TorrServer вернул неправильный формат")
    return value


def lampac_torrserver_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(LAMPAC_TORRSERVER_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления встроенным TorrServer").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер встроенного TorrServer вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер встроенного TorrServer вернул неправильный формат")
    return value


def lampac_module_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(LAMPAC_MODULE_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления модулями Lampac").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер модулей Lampac вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер модулей Lampac вернул неправильный формат")
    return value


def lampac_auth_command(*arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, str(LAMPAC_AUTH_MANAGER), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка управления авторизацией Lampac").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Менеджер авторизации Lampac вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("Менеджер авторизации Lampac вернул неправильный формат")
    return value


def guard_command(*arguments: str) -> dict:
    """Run the installed Guard core and require one JSON object in response."""
    if not GUARD_COMMAND.is_file():
        raise RuntimeError("DKBOX Guard на этой ноде не установлен")
    result = subprocess.run(
        [str(GUARD_COMMAND), *arguments],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Ошибка DKBOX Guard").strip())
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("DKBOX Guard вернул некорректный результат") from error
    if not isinstance(value, dict):
        raise RuntimeError("DKBOX Guard вернул неправильный формат")
    return value


GUARD_PROFILE_LABELS = {
    "audit": "Аудит • безопасное наблюдение",
    "cautious": "Осторожный • больше обучения",
    "balanced": "Сбалансированный",
    "strict": "Строгая защита",
    "custom": "Свои режимы модулей",
    "emergency-off": "Аварийно всё выключить",
}
GUARD_MODE_LABELS = {
    "inherit": "По выбранному профилю",
    "off": "Выключен",
    "learn": "Обучение без тревог",
    "observe": "Наблюдать и отмечать",
    "soft": "Мягкая временная защита",
    "strict": "Строгая блокировка",
}
GUARD_MODE_MARKERS = {
    "inherit": "⚙", "off": "⚪", "learn": "🔵",
    "observe": "🟡", "soft": "🟠", "strict": "🔴",
}
GUARD_REASON_LABELS = {
    "known-scanner-path": "поиск служебных файлов",
    "exchange-probe": "поиск Microsoft Exchange/Autodiscover",
    "path-scan-threshold": "перебор разных адресов сайта",
    "ssh-login-failure": "неудачная попытка входа SSH",
    "auth-failure-threshold": "подбор доступа SSH",
    "known-bot-agent": "бот или автоматизированный клиент",
    "watch-list": "IP имеет плохую репутацию во внешнем списке",
    "deny-list": "совпадение с блок-листом",
    "rate-threshold": "слишком много запросов",
}
GUARD_SOURCE_LABELS = {
    "ipsum-level-3": "IP из открытых баз атак (3+ источника)",
    "ru-government-networks": "Сети РКН и государственных сканеров",
    "legacy-reputation": "внешний список; в старом журнале источник не сохранён",
}
GUARD_ACTION_LABELS = {
    "allow": "пропущен",
    "observe": "зафиксирован, блокировки нет",
    "learn": "изучается без блокировки",
    "would_block": "был бы заблокирован",
    "would_limit": "был бы ограничен",
    "block": "заблокирован",
    "limit": "ограничен",
}


def guard_summary_text(modules: dict, status: dict) -> str:
    profile = str(modules.get("profile", "audit"))
    global_mode = str(modules.get("mode", "observe"))
    statistics = status.get("statistics") or {}
    actions = statistics.get("actions") or {}
    lists = status.get("lists") or {}
    audit_state = status.get("audit") or {}
    enabled_sources = len(lists.get("sources") or [])
    list_age = lists.get("age_hours")
    age_text = "ещё не загружены" if list_age is None else f"{list_age} ч."
    simulation = global_mode != "enforce"
    return "\n".join([
        f"🛡️ Профиль: {GUARD_PROFILE_LABELS.get(profile, profile)}",
        f"🟡 Режим: {'только наблюдение' if simulation else 'применение защиты'}",
        f"Проверка: {audit_state.get('status', 'нет данных')}",
        f"Списки: {enabled_sources} активно • возраст {age_text}",
        f"События за 24 ч.: {statistics.get('events', 0)}",
        f"Уникальные адреса: {statistics.get('unique_sources', 0)}",
        f"Отмечено: {actions.get('observe', 0) + actions.get('would_block', 0) + actions.get('would_limit', 0)}",
        "",
        (
            "🟡 Guard ничего не блокирует автоматически: только наблюдение."
            if simulation else "🟢 Режим применения автоматической защиты включён."
        ),
    ])


def guard_dashboard_text(
    modules: dict, status: dict, enforcement: dict, automatic: dict, incidents: dict,
) -> str:
    lists = status.get("lists") or {}
    list_age = lists.get("age_hours")
    active = int(incidents.get("active") or 0)
    danger = int(incidents.get("danger") or 0)
    temporary = len(automatic.get("active") or [])
    manual = int(enforcement.get("manual_blocks") or 0)
    firewall_active = bool(enforcement.get("active"))
    automatic_enabled = bool(automatic.get("enabled"))
    if active:
        attention = f"🔴 Требуют внимания: {active}"
    elif danger:
        attention = "🟡 Опасные обращения были, но уже завершены"
    else:
        attention = "🟢 Новых активных угроз нет"
    if firewall_active and automatic_enabled:
        protection = "🟢 firewall + автоблокировки"
    elif firewall_active:
        protection = "🟡 firewall; автоматика выключена"
    else:
        protection = "🟡 только наблюдение"
    list_text = "ещё не загружены" if list_age is None else f"{list_age} ч. назад"
    return "\n".join([
        attention,
        "",
        "СЕЙЧАС",
        f"Защита: {protection}",
        f"Блокировки: {temporary} врем. • {manual} ручн.",
        "",
        "ЗА 24 ЧАСА",
        f"Инциденты: {incidents.get('total', 0)} • опасных {danger}",
        f"Уникальные IP: {incidents.get('unique_sources', 0)}",
        "",
        f"Списки обновлены: {list_text}",
        "Репутация не считается атакой без обращения к ноде.",
    ])


GUARD_SCENARIO_LABELS = {
    "web-probe": "Сканирование файлов и панелей",
    "exchange-probe": "Поиск Exchange/Autodiscover",
    "ssh-bruteforce": "Подбор доступа SSH",
    "ssh-login-failure": "Неудачные входы SSH",
    "automated-client": "Боты и автоматические клиенты",
}

GUARD_BAN_DURATIONS = {
    "hour": (3600, "1 час"),
    "day": (86400, "1 день"),
    "week": (604800, "7 дней"),
    "month": (2592000, "30 дней"),
    "forever": (0, "навсегда"),
}


def guard_duration_label(seconds: int) -> str:
    for scale, label in ((86400, 'дн.'), (3600, 'ч.'), (60, 'мин.')):
        if seconds > 0 and seconds % scale == 0:
            return f'{seconds // scale} {label}'
    return f'{seconds} сек.'


def guard_duration_input(ui: UI, title: str, current: int = 3600, maximum: int = 2592000) -> int:
    while True:
        unit = ui.menu(title, 'Сейчас: ' + guard_duration_label(current) + '\nВыберите единицы времени. Максимум: ' + guard_duration_label(maximum),
                       [('60', 'Минуты'), ('3600', 'Часы'), ('86400', 'Дни')], cancel='Назад')
        scale = int(unit)
        while True:
            try:
                raw = ui.input(title, 'Сейчас: ' + guard_duration_label(current) + '\nВведите количество (' + {'60':'минут','3600':'часов','86400':'дней'}[unit] + '):',
                               str(max(1,current//scale))).strip()
            except Cancelled:
                break
            if raw.isascii() and raw.isdigit() and 60 <= int(raw)*scale <= maximum:
                return int(raw)*scale
            ui.message('Проверьте срок','Введите целое положительное число. Максимум: ' + guard_duration_label(maximum))


def guard_block_target_menu(
    ui: UI, target: str, *, context: str = "", allow_unblock: bool = True,
) -> None:
    """Choose a clear operator-controlled ban duration for an IP or CIDR."""
    items = [
        (key, ("🔴 " if key == "forever" else "⏱ ") + label)
        for key, (_seconds, label) in GUARD_BAN_DURATIONS.items()
    ]
    items.append(("custom", "🕘 Другой срок вручную"))
    if allow_unblock:
        items.append(("unban", "🔓 Снять блокировку"))
    try:
        choice = ui.menu(
            "⛔ Правило блокировки",
            f"Цель: {target}\n" + (context + "\n" if context else "")
            + "Выберите срок. Правило применяется сразу в nftables.",
            items, cancel="Отмена",
        )
    except Cancelled:
        return
    if choice == "unban":
        guard_release_ui(ui, target)
        return
    if choice == "custom":
        try:
            seconds = guard_duration_input(ui, 'Другой срок', maximum=31536000)
        except Cancelled:
            return
        label = guard_duration_label(seconds)
    else:
        seconds, label = GUARD_BAN_DURATIONS[choice]
    if not ui.yesno(
        "Подтвердить блокировку",
        f"Цель: {target}\nСрок: {label}\n\n"
        + (context + "\n\n" if context else "")
        + "Доверенные адреса и текущий SSH-сеанс защищены от случайной блокировки.",
        yes="Заблокировать", no="Отмена",
    ):
        return
    try:
        result = guard_command(
            "ban", "--target", target, "--seconds", str(seconds),
            "--reason", "operator-menu",
        )
    except RuntimeError as error:
        ui.textbox("Правило не применено", f"❌ {error}\n\nFirewall оставлен в прежнем состоянии.")
        return
    expires = result.get("expires_at")
    ui.message(
        "Блокировка применена",
        f"🟢 {result.get('target', target)} заблокирован"
        + (" навсегда." if not expires else " до " + guard_event_time(expires) + "."),
    )


def guard_statistics_text(report: dict) -> str:
    periods = report.get("periods") or {}
    incidents = report.get("incidents") or {}
    protection = report.get("protection") or {}
    groups = incidents.get("groups") or {}
    scenarios = groups.get("scenarios") or {}
    services = groups.get("services") or {}
    event_counts = report.get("events") or {}
    lines = [
        f"Учёт ведётся с: {guard_event_time(report.get('tracking_since'))}",
        "",
        "ОБРАБОТАНО ЗАПРОСОВ",
        f"Сегодня: {(periods.get('today') or {}).get('analyzed', 0)}",
        f"За 7 дней: {(periods.get('days_7') or {}).get('analyzed', 0)}",
        f"За 30 дней: {(periods.get('days_30') or {}).get('analyzed', 0)}",
        "",
        "ИНЦИДЕНТЫ ЗА 24 ЧАСА",
        f"Активных: {incidents.get('active', 0)}",
        f"Завершённых: {incidents.get('resolved', 0)}",
        f"Опасных: {incidents.get('danger', 0)}",
        f"Уникальных IP: {incidents.get('unique_sources', 0)}",
        "",
        "ПО ТИПАМ",
    ]
    for scenario, count in sorted(scenarios.items(), key=lambda item: (-item[1], item[0])):
        lines.append(f"• {GUARD_SCENARIO_LABELS.get(scenario, scenario)}: {count}")
    if services:
        lines.extend(["", "ПО СЛУЖБАМ"])
        for service, count in sorted(services.items(), key=lambda item: (-item[1], item[0])):
            lines.append(f"• {service}: {count}")
    lines.extend([
        "",
        "ФАКТИЧЕСКАЯ ЗАЩИТА",
        f"Временных Guard: {protection.get('temporary_blocks', 0)}",
        f"Ручных Guard: {protection.get('manual_blocks', 0)}",
        f"Сейчас в Fail2Ban: {protection.get('fail2ban_active', 0)}",
        f"Всего блокировок Fail2Ban: {protection.get('fail2ban_total', 0)}",
        "",
        "РЕПУТАЦИОННАЯ СПРАВКА",
        f"Совпадений с внешними списками: {event_counts.get('reputation', 0)}",
        f"Без подтверждённой атаки: {event_counts.get('reputation_only', 0)}",
        "Эти совпадения не входят в число инцидентов сами по себе.",
    ])
    return "\n".join(lines)


def guard_incident_collection_menu(
    ui: UI, title: str, incidents: list[dict], module_titles: dict[str, str],
) -> None:
    while True:
        if not incidents:
            ui.textbox(title, "🟢 В этой группе инцидентов нет.")
            return
        items = [(
            str(item.get("incident_id")),
            f"{'🔴' if item.get('severity') == 'danger' else '🟠'} "
            f"{item.get('remote_ip')} • {item.get('events', 0)} • {item.get('title')}",
        ) for item in incidents]
        try:
            selected = ui.menu(title, f"Инцидентов в группе: {len(incidents)}", items, cancel="К группам")
        except Cancelled:
            return
        incident = next(
            (item for item in incidents if str(item.get("incident_id")) == selected), None,
        )
        if incident:
            guard_incident_menu(ui, incident, module_titles)


def guard_groups_menu(ui: UI) -> None:
    while True:
        report = guard_command("incidents", "--hours", "24", "--limit", "1000")
        incidents = report.get("incidents") or []
        modules_report = guard_command("modules")
        module_titles = {
            str(item["id"]): str(item.get("title") or item["id"])
            for item in modules_report.get("modules") or []
        }
        scenario_counts = ((report.get("groups") or {}).get("scenarios") or {})
        service_counts = ((report.get("groups") or {}).get("services") or {})
        items = [
            ("status:active", f"🚨 Активные • {report.get('active', 0)}"),
            ("status:resolved", f"📁 Завершённые • {report.get('resolved', 0)}"),
        ]
        items.extend(
            (f"scenario:{scenario}", f"• {GUARD_SCENARIO_LABELS.get(scenario, scenario)} • {count}")
            for scenario, count in sorted(scenario_counts.items(), key=lambda item: (-item[1], item[0]))
        )
        items.extend(
            (f"service:{service}", f"Сервис: {service} • {count}")
            for service, count in sorted(service_counts.items(), key=lambda item: (-item[1], item[0]))
        )
        try:
            choice = ui.menu(
                "🗂 Группы инцидентов",
                "Инциденты разложены по состоянию и типу действия.",
                items, cancel="Назад",
            )
        except Cancelled:
            return
        kind, value = choice.split(":", 1)
        selected = [item for item in incidents if str(item.get(kind)) == value]
        title = (
            "Активные инциденты" if choice == "status:active" else
            "Завершённые инциденты" if choice == "status:resolved" else
            GUARD_SCENARIO_LABELS.get(value, value)
        )
        guard_incident_collection_menu(ui, title, selected, module_titles)


def guard_bulk_actions_menu(ui: UI) -> None:
    while True:
        automatic = guard_command("automatic-bans", "--action", "status")
        enforcement = guard_command("enforcement", "--action", "status")
        try:
            choice = ui.menu(
                "⚡ Общие действия",
                "Действия применяются сразу ко всей выбранной категории.\n"
                f"Временных: {len(automatic.get('active') or [])} • "
                f"ручных: {enforcement.get('manual_blocks', 0)}",
                [
                    ("reconcile", "🔄 Проверить и применить подходящие блокировки"),
                    ("clear-temp", "🔓 Снять все временные блокировки Guard"),
                    ("clear-manual", "🔓 Снять все ручные блокировки Guard"),
                    ("stop-auto", "⏹ Аварийно выключить автоблокировки"),
                    ("update", "📚 Обновить репутационные списки"),
                    ("cleanup", "🧹 Очистить старые журналы и копии"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "reconcile":
            result = guard_command("automatic-bans", "--action", "reconcile")
            ui.message(
                "Общие действия",
                f"🟢 Проверка завершена.\nДобавлено: {len(result.get('added') or [])}\n"
                f"Активно: {len(result.get('active') or [])}",
            )
        elif choice == "clear-temp":
            if ui.yesno(
                "Снять временные блокировки", "Все временные блокировки Guard будут сняты.",
                yes="Снять все", no="Отмена",
            ):
                result = guard_command("bulk", "--action", "clear-temporary")
                ui.message("Общие действия", f"🟢 Снято временных блокировок: {result.get('cleared', 0)}")
        elif choice == "clear-manual":
            if ui.yesno(
                "Снять ручные блокировки", "Весь ручной блок-лист Guard будет очищен.",
                yes="Очистить", no="Отмена",
            ):
                result = guard_command("bulk", "--action", "clear-manual")
                ui.message("Общие действия", f"🟢 Снято ручных блокировок: {result.get('cleared', 0)}")
        elif choice == "stop-auto":
            if automatic.get("enabled") and ui.yesno(
                "Аварийное отключение", "Автоблокировки выключатся, временные правила будут сняты.",
                yes="Выключить", no="Отмена",
            ):
                guard_command("automatic-bans", "--action", "disable")
                ui.message("Общие действия", "🟢 Автоблокировки выключены.")
        elif choice == "update":
            result = guard_command("update-lists")
            ui.message("Общие действия", f"🟢 Обновлено источников: {len(result.get('sources') or [])}")
        else:
            result = guard_command("retention", "--force")
            ui.message("Общие действия", "🟢 Очистка завершена.\n" + guard_retention_text(result))


def guard_profile_menu(ui: UI) -> None:
    modules = guard_command("modules")
    current = str(modules.get("profile", "audit"))
    items = [
        (name, ("🟢 " if name == current else "⚪ ") + label)
        for name, label in GUARD_PROFILE_LABELS.items()
    ]
    choice = ui.menu(
        "🛡️ Профиль Guard",
        "Профиль задаёт начальные режимы модулей.\n"
        "Профиль задаёт правила анализа. Автоблокировки включаются отдельно.",
        items, cancel="Назад",
    )
    if choice == current:
        return
    guard_command("set-profile", "--name", choice)
    ui.message("Профиль Guard", f"🟢 Выбран профиль: {GUARD_PROFILE_LABELS[choice]}")


def guard_modules_menu(ui: UI) -> None:
    while True:
        report = guard_command("modules")
        modules = report.get("modules") or []
        items = []
        for module in modules:
            mode = str(module.get("effective_mode", "observe"))
            marker = GUARD_MODE_MARKERS.get(mode, "⚙")
            label = GUARD_MODE_LABELS.get(mode, mode)
            if module.get('managed_rules'):
                rules = module['managed_rules']
                label = (f"правил защиты: {rules['block']}" if module.get('blocking_permitted')
                         else 'блокировка правилами запрещена')
                label += f" • наблюдение: {rules['observe']}"
            items.append((str(module["id"]), f"{marker} {module.get('title', module['id'])} • {label}"))
        try:
            module_id = ui.menu(
                "🧩 Модули Guard",
                "Каждый модуль настраивается отдельно.\n"
                "Выберите модуль, затем его режим.",
                items, cancel="Назад",
            )
        except Cancelled:
            return
        selected = next(item for item in modules if str(item["id"]) == module_id)
        current = str(selected.get("configured_mode", "inherit"))
        mode_items = [
            (mode, ("🟢 " if mode == current else GUARD_MODE_MARKERS[mode] + " ") + label)
            for mode, label in GUARD_MODE_LABELS.items()
        ]
        try:
            mode = ui.menu(
                str(selected.get("title", module_id)),
                "Режим применяется только к этому модулю.\n"
                "Фактическая автоблокировка дополнительно включается в отдельном разделе.",
                mode_items, cancel="Назад",
            )
        except Cancelled:
            continue
        guard_command("set-module", "--id", module_id, "--mode", mode)
        ui.message(
            "Модуль Guard",
            f"🟢 {selected.get('title', module_id)}\n"
            f"Новый режим: {GUARD_MODE_LABELS[mode]}",
        )


def guard_sources_menu(ui: UI) -> None:
    while True:
        sources = guard_command("sources").get("sources") or []
        items = []
        for source in sources:
            enabled = bool(source.get("enabled"))
            marker = "🟢" if enabled and source.get("active") else "🟡" if enabled else "⚪"
            state = f"{source.get('entries', 0)} сетей" if source.get("active") else "не активен"
            source_id = str(source["id"])
            title = GUARD_SOURCE_LABELS.get(source_id, source_id)
            items.append((source_id, f"{marker} {title} • {state}"))
        if not items:
            ui.textbox("📚 Источники Guard", "⚪ В policy пока нет источников списков.")
            return
        try:
            source_id = ui.menu(
                "📚 Источники Guard",
                "Источники включаются независимо.\n"
                "После изменения общий набор проверяется целиком.",
                items, cancel="Назад",
            )
        except Cancelled:
            return
        selected = next(item for item in sources if str(item["id"]) == source_id)
        enabled = bool(selected.get("enabled"))
        details = "\n".join([
            f"Источник: {GUARD_SOURCE_LABELS.get(source_id, source_id)}",
            f"Состояние: {'включён' if enabled else 'выключен'}",
            f"Записей: {selected.get('entries', 0)}",
            f"Лицензия: {selected.get('license', 'не указана')}",
            "Применение: правила со списками для SSH и сайта.",
            "Сроки и режим: раздел «Настроить правила».",
            "",
            *(
                [
                    "Этот источник содержит известные сети активных сканеров.",
                    "Он не может обнаружить пассивный ТСПУ внутри сети провайдера.",
                    "",
                ]
                if source_id == "ru-government-networks" else []
            ),
            "Перед изменением создаётся резервная копия.",
            "При ошибке прежний рабочий набор останется активным.",
        ])
        if not ui.yesno(
            "Источник Guard", details,
            yes="Выключить" if enabled else "Включить", no="Отмена",
        ):
            continue
        ui.status("Источники Guard", "Загрузка и проверка общего набора списков…")
        try:
            guard_command(
                "set-source", "--id", source_id,
                "--enabled", "no" if enabled else "yes",
            )
        except RuntimeError as error:
            ui.textbox(
                "Источник не изменён",
                f"❌ {error}\n\n🛡️ Настройка и прежние рабочие списки восстановлены.",
            )
            continue
        ui.message(
            "Источники Guard",
            f"🟢 {source_id}: {'выключен' if enabled else 'включён'}\n"
            "Общий набор проверен и активирован.",
        )


def guard_event_time(value: object) -> str:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%d.%m %H:%M UTC")
    except ValueError:
        return str(value or "время неизвестно")


def guard_events_text(report: dict, module_titles: dict[str, str]) -> str:
    rows = report.get("events") or []
    if not rows:
        return "🟢 За выбранный период подозрительных событий этой категории нет."
    lines = [
        f"Подозрительных событий: {report.get('total', len(rows))}",
        f"Показаны последние: {len(rows)}", "",
    ]
    for event in rows:
        module = str(event.get("module") or "unknown")
        reason = str(event.get("reason") or "unknown")
        action = str(event.get("action") or "unknown")
        observation = event.get("observation") or {}
        activity = bool(observation.get("activity"))
        severity = str(observation.get("severity") or "info")
        marker = "🔴" if severity == "danger" else "🟠" if activity else "🟡"
        lines.extend([
            f"{marker} {guard_event_time(event.get('timestamp'))}",
            f"IP: {event.get('remote_ip', 'неизвестен')}",
            f"Тип: {'подозрительное действие на сервере' if activity else 'был на сервере; атака не подтверждена'}",
            f"Категория: {module_titles.get(module, module)}",
            f"Что сделал: {observation.get('title') or GUARD_REASON_LABELS.get(reason, reason)}",
            f"Сервис: {event.get('service', 'unknown')}",
            f"Статус Guard: {GUARD_ACTION_LABELS.get(action, action)}",
        ])
        if event.get("username"):
            lines.append(f"Логин SSH: {event['username']}")
        if event.get("auth_method"):
            lines.append(f"Способ входа: {event['auth_method']}")
        counters = event.get("counters") or {}
        if reason == "auth-failure-threshold" and counters.get("auth_failures"):
            lines.append(f"Ошибок входа в окне: {counters['auth_failures']}")
        if event.get("http_method"):
            status = f" → HTTP {event.get('http_status')}" if event.get("http_status") else ""
            lines.append(f"HTTP: {event['http_method']}{status}")
        if event.get("path"):
            lines.append(f"Путь: {event['path']}")
        reputation = event.get("reputation_matches") or []
        if reputation:
            sources = ", ".join(
                GUARD_SOURCE_LABELS.get(str(item.get("id")), str(item.get("id")))
                for item in reputation if isinstance(item, dict)
            )
            lines.append(f"Дополнительно: {sources or 'IP найден во внешнем списке'}")
        elif event.get("list_source"):
            lines.append(f"Дополнительно: IP найден в списке {event['list_source']}")
        lines.append("")
    if report.get("truncated"):
        lines.append("🟡 Показана только последняя часть журнала.")
    return "\n".join(lines).rstrip()


def guard_top_sources_text(report: dict, module_titles: dict[str, str]) -> str:
    rows = report.get("top_sources") or []
    if not rows:
        return "🟢 За выбранный период подозрительных адресов нет."
    lines = ["Самые активные подозрительные адреса за 24 часа", ""]
    for number, item in enumerate(rows[:30], 1):
        modules = ", ".join(
            module_titles.get(str(module), str(module)) for module in item.get("modules") or []
        )
        lines.extend([
            f"{number}. {item.get('remote_ip', 'неизвестен')}",
            f"   Событий: {item.get('events', 0)}",
            f"   Категории: {modules or 'не определены'}",
            f"   Последнее: {guard_event_time(item.get('last_seen'))}",
        ])
    return "\n".join(lines)


def guard_address_summary_text(
    address: str, report: dict, state: dict, module_titles: dict[str, str],
    enforcement: dict | None = None, temporary: dict | None = None,
) -> str:
    top = (report.get("top_sources") or [{}])[0]
    observations = ", ".join(str(item) for item in top.get("observations") or [])
    services = ", ".join(str(item) for item in top.get("services") or [])
    reputation = ", ".join(
        GUARD_SOURCE_LABELS.get(str(item), str(item))
        for item in top.get("reputation_sources") or []
    )
    flags = []
    if state.get("trusted"):
        flags.append("🟢 доверенный")
    if state.get("manual_block"):
        flags.append("🔴 в ручном блок-листе")
    if temporary:
        flags.append(("🔴 только SSH заблокирован до " if temporary.get("scope") == "ssh" else "🔴 временно заблокирован до ") + guard_event_time(temporary.get("expires_at")))
    for block in state.get("external_blocks") or []:
        flags.append("🔴 Fail2Ban: блокировка по правилу " + str(block.get("module") or "неизвестно"))
    if not flags:
        flags.append("🟡 только наблюдение")
    firewall_active = bool((enforcement or {}).get("active"))
    return "\n".join([
        f"IP: {address}",
        f"Обращений за 24 часа: {report.get('total', 0)}",
        f"Что делал: {observations or 'нет подробностей'}",
        f"Сервисы: {services or 'не определены'}",
        f"Последний путь: {top.get('last_path') or 'не записан'}",
        f"Внешние списки: {reputation or 'совпадений нет'}",
        f"Состояние: {', '.join(flags)}",
        "",
        "Firewall Guard: " + ("🟢 работает" if firewall_active else "🟡 не включён"),
        (
            "Ручной блок-лист применяется сразу."
            if firewall_active else
            "Запись сохранится, но блокировка начнётся после включения исполнителя."
        ),
    ])


def guard_address_menu(ui: UI, address: str, module_titles: dict[str, str]) -> None:
    while True:
        report = guard_command(
            "events", "--hours", "24", "--limit", "5", "--address", address,
        )
        state = (guard_command("address", "--ip", address).get("address") or {})
        enforcement = guard_command("enforcement", "--action", "status")
        automatic = guard_command("automatic-bans", "--action", "status")
        parsed_address = ipaddress.ip_address(address)
        temporary = next((
            item for item in automatic.get("active") or []
            if parsed_address in ipaddress.ip_network(str(item.get("cidr") or ""), strict=False)
        ), {})
        trusted = bool(state.get("trusted"))
        blocked = bool(state.get("manual_block") or temporary)
        try:
            choice = ui.menu(
                "IP • " + address,
                guard_address_summary_text(
                    address, report, state, module_titles, enforcement, temporary,
                ),
                [
                    ("details", "📋 Последние события этого IP"),
                    (
                        "trust",
                        "↩ Убрать из доверенных" if trusted
                        else "✅ Считать доверенным и скрыть тревоги",
                    ),
                    (
                        "block",
                        "⚖ Изменить срок или снять блокировку" if blocked
                        else "⛔ Заблокировать на выбранный срок",
                    ),
                ], cancel="К списку IP",
            )
        except Cancelled:
            return
        if choice == "details":
            ui.textbox("События • " + address, guard_events_text(report, module_titles))
            continue
        if choice == "trust":
            guard_exception_preview_menu(ui, "remove" if trusted else "add", address=address)
            return
        guard_block_target_menu(
            ui, address,
            context=f"За 24 часа событий: {report.get('total', 0)}.",
            allow_unblock=blocked,
        )
        return


def guard_addresses_menu(
    ui: UI, report: dict, module_titles: dict[str, str], *, classification: str = "all",
) -> None:
    while True:
        rows = report.get("top_sources") or []
        if not rows:
            ui.textbox("Подозрительные IP", "🟢 За последние 24 часа подозрительных адресов нет.")
            return
        items = []
        for item in rows:
            observations = item.get("observations") or []
            category = str(observations[0]) if observations else "сетевое обращение"
            marker = "🚨" if item.get("activity_events") else "🟡"
            items.append((
                str(item["remote_ip"]),
                f"{marker} {item['remote_ip']} • {item.get('events', 0)} • {category}",
            ))
        try:
            address = ui.menu(
                "Подозрительные IP",
                "Одна строка — один адрес. Выберите его для деталей и действий.",
                items, cancel="Назад",
            )
        except Cancelled:
            return
        guard_address_menu(ui, address, module_titles)
        report = guard_command(
            "events", "--hours", "24", "--limit", "20", "--class", classification,
        )


def guard_incident_text(
    incident: dict, state: dict | None = None, enforcement: dict | None = None,
    temporary: dict | None = None,
) -> str:
    state = state or {}
    enforcement = enforcement or {}
    temporary = temporary or {}
    severity = "🔴 опасный" if incident.get("severity") == "danger" else "🟠 требует внимания"
    confidence = "высокая" if incident.get("confidence") == "high" else "средняя"
    services = ", ".join(str(item) for item in incident.get("services") or [])
    paths = [str(item) for item in incident.get("paths") or []]
    usernames = ", ".join(str(item) for item in incident.get("usernames") or [])
    methods = ", ".join(str(item) for item in incident.get("auth_methods") or [])
    reputation = ", ".join(
        GUARD_SOURCE_LABELS.get(str(item), str(item))
        for item in incident.get("reputation_sources") or []
    )
    recommendation = (
        "временная блокировка"
        if incident.get("recommended_action") == "temporary-ban"
        else "наблюдение"
    )
    firewall_active = bool(enforcement.get("active"))
    if state.get("trusted"):
        decision = "доверять; тревоги для IP скрыты"
        firewall = "адрес разрешён политикой Guard"
    elif state.get("manual_block"):
        decision = "постоянная ручная блокировка"
        firewall = "блокировка применена" if firewall_active else "решение сохранено, firewall выключен"
    elif temporary:
        decision = ("временная ручная блокировка" if temporary.get("origin") in {"operator", "manual"}
                    else "временная автоматическая блокировка")
        firewall = ("заблокирован до " + guard_event_time(temporary.get("expires_at"))
                    if firewall_active else "решение сохранено, firewall Guard выключен")
        if temporary.get("scope") == "ssh":
            firewall += " • только SSH; VPN и веб не закрыты этим правилом"
    else:
        decision = "Guard: наблюдение; собственной блокировки нет"
        firewall = "Guard: блокировка не назначена"
    lines = [
        f"Что произошло: {incident.get('title') or 'подозрительное действие'}",
        f"IP: {incident.get('remote_ip') or 'не определён'}",
        f"Важность: {severity}",
        f"Уверенность: {confidence}",
        f"Событий: {incident.get('events', 0)}",
        f"Первое: {guard_event_time(incident.get('first_seen'))}",
        f"Последнее: {guard_event_time(incident.get('last_seen'))}",
        f"Сервис: {services or 'не определён'}",
    ]
    if paths:
        lines.extend(["", "Запрошенные пути:", *[f"• {path}" for path in paths[:10]]])
    if usernames:
        lines.extend(["", f"Имена входа SSH: {usernames}"])
    if methods:
        lines.append(f"Способы входа: {methods}")
    if reputation:
        lines.extend(["", f"Дополнительно найден во внешних списках: {reputation}"])
    lines.extend([
        "",
        f"Рекомендация Guard: {recommendation}",
        f"Фактическое решение: {decision}",
        f"Firewall: {firewall}",
    ])
    external = state.get("external_blocks") or []
    if external:
        for block in external:
            jail = str(block.get("module") or "неизвестно")
            scope = "SSH" if jail == "sshd" else f"службы правила {jail}"
            lines.append(f"⛔ Fail2Ban: адрес заблокирован • {scope}")
        lines.append("Это отдельная блокировка; разрешение в Guard её не снимает.")
    elif state.get("external_status") == "checked":
        lines.append("Fail2Ban: активной блокировки этого IP нет.")
    else:
        lines.append("Fail2Ban: состояние не подтверждено.")
    if incident.get("scenario") == "ssh-login-failure" and recommendation == "наблюдение" and not temporary:
        lines.append("Guard не распознал порог подбора в прежнем коротком окне.")
        lines.append("Настраиваемые правила SSH проверяют только новые события после включения.")
    return "\n".join(lines)


def guard_incident_menu(ui: UI, incident: dict, module_titles: dict[str, str]) -> None:
    address = str(incident.get("remote_ip") or "")
    while True:
        state = (guard_command("address", "--ip", address).get("address") or {})
        enforcement = guard_command("enforcement", "--action", "status")
        automatic = guard_command("automatic-bans", "--action", "status")
        temporary = next((
            item for item in automatic.get("active") or []
            if str(item.get("remote_ip") or "") == address
        ), {})
        try:
            choice = ui.menu(
                "Инцидент • " + address,
                guard_incident_text(incident, state, enforcement, temporary),
                [
                    ("events", "📋 Показать доказательства и события"),
                    ("block", "⛔ Заблокировать или изменить срок"),
                    ("address", "⚖ Решение для этого IP"),
                ],
                cancel="К инцидентам",
            )
        except Cancelled:
            return
        if choice == "events":
            report = guard_command(
                "events", "--hours", "24", "--limit", "20", "--address", address,
            )
            ui.textbox("Доказательства • " + address, guard_events_text(report, module_titles))
        elif choice == "block":
            guard_block_target_menu(
                ui, address,
                context=(
                    f"Инцидент: {incident.get('title')}. "
                    f"Событий: {incident.get('events', 0)}."
                ),
                allow_unblock=bool(state.get("manual_block") or temporary),
            )
        else:
            guard_address_menu(ui, address, module_titles)


def guard_incidents_menu(ui: UI) -> None:
    view = "active"
    while True:
        modules_report = guard_command("modules")
        module_titles = {
            str(item["id"]): str(item.get("title") or item["id"])
            for item in modules_report.get("modules") or []
        }
        report = guard_command("incidents", "--hours", "24", "--limit", "100")
        all_incidents = report.get("incidents") or []
        incidents = [item for item in all_incidents if item.get("status") == view]
        if not all_incidents:
            ui.textbox(
                "Инциденты Guard",
                "🟢 За последние 24 часа подтверждённой подозрительной активности нет.",
            )
            return
        items = []
        for incident in incidents:
            marker = "🔴" if incident.get("severity") == "danger" else "🟠"
            items.append((
                str(incident.get("incident_id")),
                f"{marker} {incident.get('remote_ip')} • {incident.get('events', 0)} • "
                f"{incident.get('title')}",
            ))
        if view == "active" and report.get("resolved", 0):
            items.append(("view:resolved", f"📁 Завершённые за 24 часа • {report.get('resolved', 0)}"))
        elif view == "resolved":
            items.append(("view:active", f"🚨 Вернуться к активным • {report.get('active', 0)}"))
        summary = "\n".join([
            "Период: последние 24 часа",
            f"Активных сейчас: {report.get('active', 0)}",
            f"Завершённых: {report.get('resolved', 0)}",
            f"Уникальных IP: {report.get('unique_sources', 0)}",
            "",
            (
                "Показаны только активные инциденты."
                if view == "active" else "Показаны завершённые инциденты за 24 часа."
            ),
            "Инцидент закрывается после часа без новых событий.",
            "Совпадение с внешним списком само по себе сюда не попадает.",
        ])
        try:
            selected = ui.menu(
                "🚨 Активные инциденты" if view == "active" else "📁 Завершённые инциденты",
                summary, items, cancel="Назад",
            )
        except Cancelled:
            if view == "resolved":
                view = "active"
                continue
            return
        if selected.startswith("view:"):
            view = selected.split(":", 1)[1]
            continue
        incident = next(
            (item for item in incidents if str(item.get("incident_id")) == selected), None,
        )
        if incident:
            guard_incident_menu(ui, incident, module_titles)


def guard_decisions_text(report: dict) -> str:
    active = report.get("active") or []
    history = report.get("history") or []
    external = report.get("external_enforcement") or {}
    external_active = external.get("active") or []
    jails = external.get("jails") or []
    firewall_active = report.get("enforcement") == "active"
    lines = [
        "Решение — что администратор приказал сделать.",
        "Исполнение — применено ли это в firewall.",
        "",
        f"Активных решений: {len(active)}",
        f"Активных блокировок Fail2Ban: {len(external_active)}",
        f"Записей истории: {len(history)}",
        "Исполнитель firewall: " + ("🟢 работает" if firewall_active else "🟡 не включён"),
    ]
    if active:
        lines.extend(["", "АКТИВНЫЕ РЕШЕНИЯ"])
        labels = {
            "trusted": "доверять", "permanent-ban": "блокировать постоянно",
            "temporary-ban": "временно заблокирован",
        }
        for item in active[:50]:
            applied = {
                "applied": "применено в firewall",
                "policy": "защищён политикой",
            }.get(str(item.get("enforcement")), "ещё не применено")
            lines.append(
                f"• {item.get('target')} — {labels.get(item.get('decision'), item.get('decision'))}; "
                f"{applied}"
            )
            if item.get("scope") == "ssh":
                lines.append("  Закрыт только SSH; TCP-порты: " + ", ".join(map(str, item.get("ports") or [])))
            if item.get("expires_at"):
                lines.append(f"  до {guard_event_time(item.get('expires_at'))}")
    if jails:
        lines.extend(["", "FAIL2BAN — ФАКТИЧЕСКАЯ ЗАЩИТА"])
        for jail in jails:
            lines.append(
                f"• {jail.get('jail')} — сейчас {jail.get('currently_banned', 0)}, "
                f"всего {jail.get('total_banned', 0)}"
            )
        for item in external_active[:50]:
            lines.append(
                f"  🔴 {item.get('target')} — заблокирован; {item.get('module')}"
            )
    if history:
        lines.extend(["", "ПОСЛЕДНИЕ ИЗМЕНЕНИЯ"])
        labels = {
            "trust": "добавлен в доверенные", "remove-trust": "удалён из доверенных",
            "permanent-ban": "добавлен в блок-лист", "unban": "удалён из блок-листа",
        }
        for item in history[:30]:
            lines.extend([
                f"• {guard_event_time(item.get('timestamp'))}",
                f"  {item.get('target')} — {labels.get(item.get('decision'), item.get('decision'))}",
                "  Firewall: " + (
                    "применено" if item.get("enforcement") == "applied" else "не применено"
                ),
            ])
    return "\n".join(lines)


def guard_enforcement_menu(ui: UI) -> None:
    while True:
        status = guard_command("enforcement", "--action", "status")
        active = bool(status.get("active"))
        installed = bool(status.get("installed"))
        summary = "\n".join([
            "Исполнитель переносит решения Guard в nftables.",
            "UFW и Fail2Ban он не изменяет.",
            "",
            "Состояние: " + ("🟢 работает" if active else "🟡 выключен"),
            f"Ручных блокировок: {status.get('manual_blocks', 0)}",
            f"Защищённых адресов управления: {status.get('trusted', 0)}",
            "",
            "Репутационные списки сами по себе IP не блокируют.",
            "Автоматические временные блокировки будут отдельным модулем.",
        ])
        items = []
        if not installed:
            items.append(("install", "🧱 Включить ручные блокировки"))
        else:
            items.extend([
                ("sync", "🔄 Проверить и применить сохранённые решения"),
                ("remove", "⏹ Отключить исполнитель firewall"),
            ])
        try:
            choice = ui.menu("🧱 Исполнитель Guard", summary, items, cancel="Назад")
        except Cancelled:
            return
        if choice == "install":
            if not ui.yesno(
                "Включить исполнитель",
                "Будет создана отдельная таблица nftables dkbox_guard.\n"
                "UFW и Fail2Ban сохранятся без изменений.\n\n"
                "Сейчас применяются только ручные решения администратора.",
                yes="Включить", no="Отмена",
            ):
                continue
            ui.status("DKBOX Guard", "Проверка и безопасное включение firewall…")
            result = guard_command("enforcement", "--action", "install")
            ui.message(
                "Исполнитель Guard",
                "🟢 Исполнитель включён.\n"
                f"Ручных блокировок: {result.get('manual_blocks', 0)}",
            )
        elif choice == "sync":
            ui.status("DKBOX Guard", "Проверка правил и синхронизация firewall…")
            result = guard_command("enforcement", "--action", "sync")
            ui.message(
                "Исполнитель Guard",
                "🟢 Правила проверены и применены.\n"
                f"Ручных блокировок: {result.get('manual_blocks', 0)}",
            )
        elif ui.yesno(
            "Отключить исполнитель",
            "Таблица Guard будет удалена из firewall.\n"
            "Сохранённые решения и журналы останутся.",
            yes="Отключить", no="Отмена",
        ):
            guard_command("enforcement", "--action", "remove")
            ui.message("Исполнитель Guard", "🟢 Исполнитель firewall отключён.")


def guard_retention_text(report: dict) -> str:
    policy = report.get("policy") or {}
    events = report.get("events") or {}
    versions = report.get("list_versions") or {}
    backups = report.get("backups") or {}
    reclaimed = int(events.get("reclaimed_bytes") or 0) / (1024 * 1024)
    return "\n".join([
        "Guard не хранит журналы бесконечно.",
        "",
        f"События: {events.get('after_rows', 0)} из максимум {policy.get('max_events', 20000)}",
        f"Срок событий: {policy.get('events_days', 7)} дней",
        f"История решений: максимум {policy.get('max_decisions', 5000)} записей",
        f"Срок решений: {policy.get('decisions_days', 365)} дней",
        f"Версий внешних списков: {versions.get('kept', 0)} из {policy.get('list_versions', 3)}",
        f"Резервных копий Guard: {backups.get('kept', 0)} из {policy.get('backups', 10)}",
        f"Освобождено последней очисткой: {reclaimed:.1f} МБ",
        f"Последняя очистка: {guard_event_time(report.get('completed_at'))}",
        "",
        "Обычные успешные запросы в журнал Guard больше не записываются.",
        "Автоочистка проверяется сборщиком каждые 6 часов.",
    ])


def guard_retention_menu(ui: UI) -> None:
    while True:
        report = guard_command("retention")
        try:
            choice = ui.menu(
                "🧹 Хранение Guard", guard_retention_text(report),
                [("clean", "🧹 Выполнить очистку сейчас")], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "clean":
            ui.status("DKBOX Guard", "Очистка старых журналов, списков и копий…")
            result = guard_command("retention", "--force")
            ui.message("Хранение Guard", "🟢 Очистка завершена.\n\n" + guard_retention_text(result))


def guard_automation_text(report: dict) -> str:
    enabled = bool(report.get("enabled"))
    active = report.get("active") or []
    candidates = report.get("candidates") or []
    duration = max(1, int(report.get("duration_seconds") or 3600) // 60)
    lines = [
        "Состояние: " + ("🟢 включена" if enabled else "⚪ выключена"),
        f"Срок блокировки: {duration} мин.",
        f"Заблокировано Guard сейчас: {len(active)}",
        f"Подходят под условия сейчас: {len(candidates)}",
        "",
        "Guard блокирует только подтверждённые повторы:",
        "• 3 запроса служебных файлов или панелей;",
        "• 2 попытки поиска Exchange/Autodiscover;",
        "• подтверждённый подбор SSH.",
        "",
        "Совпадение с внешним списком не является причиной блокировки.",
    ]
    if active:
        lines.extend(["", "АКТИВНЫЕ ВРЕМЕННЫЕ БЛОКИРОВКИ"])
        for item in active[:20]:
            lines.extend([
                f"🔴 {item.get('remote_ip')} • {item.get('title') or item.get('reason')}",
                f"   до {guard_event_time(item.get('expires_at'))}",
            ])
    return "\n".join(lines)


GUARD_RULE_NAMES = {
    "web-scanner-fast": "Быстрое сканирование веба",
    "web-threat": "Быстрое сканирование + список",
    "web-list-access": "Веб-доступ IP из списков угроз",
    "ssh-login-failure": "Быстрые ошибки входа SSH",
    "ssh-threat-slow": "Быстрые ошибки SSH + список",
    "ssh-threat-day": "Медленные ошибки SSH + список",
    "ssh-failures-day": "Медленные ошибки входа SSH",
    "ssh-usernames-day": "Перебор разных имён SSH за сутки",
    "ssh-usernames-threat": "Перебор имён за сутки + список угроз",
    "ssh-usernames-fast": "Быстрый перебор имён SSH",
    "ssh-usernames-fast-threat": "Быстрый перебор имён SSH + список угроз",
    "web-slow-day": "Медленное сканирование веба",
    "web-threat-day": "Медленное сканирование + список",
    "ssh-usernames": "Перебор имён SSH",
    "web-probe": "Поиск служебных файлов",
    "exchange-probe": "Поиск панелей Exchange",
    "exploit-attempt": "Попытки эксплуатации уязвимостей",
}


GUARD_RULE_DESCRIPTIONS = {
    'web-scanner-fast': 'Считает вредоносные запросы: секретные файлы, Exchange и попытки эксплуатации. По умолчанию 3 за 15 минут. Guard дополняет фильтр Nginx; порог и срок общие с Fail2ban. Совпадение со списком угроз не требуется. Сроки веб-банов общие. Отключение этого механизма останавливает также применение остальных веб-банов; это явно показано перед изменением.',
    'ssh-login-failure': 'Считает неудачные попытки входа по SSH с одного IP. Успешные входы не считаются ошибкой.',
    'ssh-usernames': 'Учитывает разные имена пользователей в неудачных попытках входа SSH с одного IP.',
    'ssh-threat-slow': 'Считает неудачные входы SSH с одного IP за выбранный период. Хотя бы одна учтённая попытка должна иметь отметку списка угроз.',
    'ssh-threat-day': 'Выявляет растянутые по времени неудачные входы SSH с IP, отмеченным в списке угроз. Период можно менять.',
    'ssh-failures-day': 'Считает неудачные входы SSH с одного IP за длинный период, даже если адреса нет в списках угроз.',
    'ssh-usernames-day': 'Выявляет перебор разных имён SSH с одного IP за выбранный период. Повтор одного имени не увеличивает число разных имён.',
    'ssh-usernames-fast': 'Считает разные имена в неудачных входах SSH с одного IP за короткий период: по умолчанию 3 имени за 15 минут. Повтор одного имени и успешный вход порог не увеличивают.',
    'ssh-usernames-fast-threat': 'Считает разные имена в неудачных входах SSH с одного IP: по умолчанию 2 имени за 15 минут. Хотя бы одна учтённая попытка должна иметь отметку списка угроз; успешные входы не считаются.',
    'ssh-usernames-threat': 'Выявляет перебор разных имён SSH; дополнительно требуется отметка списка угроз у учтённой попытки.',
    'web-probe': 'Ищет запросы к служебным файлам: /.env, /.git/, /.svn/, /wp-config.php. Это попытки найти конфигурацию или исходный код сайта.',
    'exchange-probe': 'Считает запросы к /ews/exchange.asmx и /autodiscover/autodiscover.xml — служебным адресам Microsoft Exchange.',
    'exploit-attempt': 'Ищет конкретные признаки эксплуатации: PHPUnit eval-stdin.php или обход каталогов с обращением к /bin/sh.',
    'web-threat': 'Считает вредоносные запросы из трёх групп: служебные файлы, Exchange и эксплуатация. Дополнительно требуется отметка списка угроз.',
    'web-slow-day': 'Накапливает вредоносные запросы из тех же трёх групп за длинный период. Совпадение со списком угроз не обязательно.',
    'web-threat-day': 'Накапливает вредоносные запросы к файлам, Exchange и путям эксплуатации за выбранный период; требуется отметка списка угроз.',
    'web-list-access': 'Учитывает любые обращения к сайту или панели с IP, который сейчас найден в подключённом списке угроз, включая загрузку скриптов.',
}


def guard_rule_description(rule, *, detailed=False):
    kind=rule.get('template') or rule['id']
    text=GUARD_RULE_DESCRIPTIONS.get(kind,'Описание этого типа правила отсутствует. Условия нельзя определить по названию.')
    if not detailed: return 'Что отслеживает: '+text
    lines=['ЧТО ОТСЛЕЖИВАЕТ',text,'','КАК СРАБАТЫВАЕТ',
           'Для одного IP набирается заданный порог за выбранный период. Текущие порог, период и режим показаны в карточке.']
    if kind.startswith('ssh-'):
        lines += ['Ограничивается только SSH. Сайт и VPN этим правилом не закрываются.',
                  'Для правила Guard выключение прекращает новые решения и снимает его SSH-баны. Баны других правил остаются.',
                  'Если правило обслуживает общий механизм Fail2ban, его параметры меняются в общих настройках SSH.']
    else:
        lines += ['Ограничивается веб-доступ через Nginx. VPN-порты этим правилом не закрываются.',
                  ('Срок и усиление задаются отдельно для этого правила.' if rule.get('duration_source') == 'managed-web-rule' else 'Срок и усиление веб-бана задаются общими настройками Fail2ban.'),
                  ('Выключение снимает только записи этого правила при следующем сборе. Баны других правил и Fail2ban сохраняются.' if rule.get('duration_source') == 'managed-web-rule' else 'Выключение прекращает новые решения этого правила. Уже выданные веб-баны остаются до срока или ручного снятия.')]
        if kind=='web-list-access':
            lines += ['Это ограничение по репутации IP: сам запрос может быть обычным, отметка списка не доказывает атаку.',
                      'По умолчанию выключено: может заблокировать обычного пользователя Lampac на общем IP провайдера или VPN.',
                      'Подписки и VPN не учитываются этим правилом; первый ответ сайта может быть отдан до обработки сборщиком.',
                      'При пороге 1 запрос это правило срабатывает раньше веб-правил «со списком».',
                      'Веб-правила со списком остаются запасным вариантом при отключении или повышении порога этого правила.']
        else:
            lines += ['Обычная ошибка 404, загрузка скрипта или название браузера сами по себе не считаются атакой.',
                      'Совпадение пути — признак запроса, а не доказательство успешного взлома.']
    lines += ['Другие включённые правила могут независимо заблокировать тот же IP.',
              'Наблюдение записывает решение без бана. Выключенное правило не выдаёт новых решений.']
    return '\n'.join(lines)


def guard_rule_text(rule: dict, report: dict) -> str:
    rule = {**rule, 'id':rule.get('template',rule['id'])}
    labels = {"off": "выключено", "observe": "наблюдение", "block": "блокировка"}
    if rule.get('template',rule['id']) in {'web-list-access', 'web-threat', 'web-probe', 'exchange-probe', 'exploit-attempt', 'web-slow-day', 'web-threat-day'}:
        owned = rule.get('duration_source') == 'managed-web-rule'
        executor = report.get('web_executor') or {}
        duration = ('Общий первый бан: ' + guard_duration_label(executor['bantime'])
                    if isinstance(executor.get('bantime'), int) else 'Фактический срок веб-бана не прочитан.')
        return '\n'.join([
            guard_rule_description(rule), '',
            'Режим: ' + labels[rule['mode']],
            f"Порог: {rule['events']} обращений за {guard_duration_label(rule['window_seconds'])}" if rule['id'] == 'web-list-access' else f"Порог: {rule['events']} вредоносных запросов за {guard_duration_label(rule['window_seconds'])}",
            ('Обязательно совпадение со списком угроз.' if rule.get('template',rule['id']) in {'web-list-access', 'web-threat', 'web-threat-day'}
             else 'Совпадение со списком не требуется: учитываются конкретные вредоносные пути.'),
            ('Учитывается любой запрос к сайту или панели, включая скрипты. Подписки и VPN исключены.'
             if rule['id'] == 'web-list-access' else 'Обычные 404 и признак бота сами по себе не учитываются.'),
            ('Срабатывает после обработки запроса сборщиком: первый ответ может быть отдан до бана.'
             if rule['id'] == 'web-list-access' else 'Проверяется наличие признаков вредоносного запроса.'),
            'Блокируется только веб через Nginx. VPN-порты не закрываются.',
            'Срок и повторы — отдельно для этого правила.' if owned else 'Срок и усиление за повторы — из настроек веб-защиты Fail2Ban.',
            ('Первый бан: ' + guard_duration_label(rule['seconds'])) if owned else duration,
            guard_ban_ladder(rule if owned else {'scope':'web', 'ban_steps':executor.get('ban_steps')}),
            'Баны других правил и Fail2ban не сокращаются. Очистка сроков — каждые 30 сек.' if owned else 'Это общая лестница веб-защиты, не отдельный срок этого правила.',
            'Выключение снимает только записи этого правила при следующем сборе.' if owned else 'Выключение останавливает новые решения. Действующие баны снимаются в разделе блокировок.',
            'Учитываются только события после сохранения настройки.'])
    scope = "Только SSH, TCP-порты: " + ", ".join(map(str, report.get("ssh_ports") or []))
    if rule["scope"] != "ssh":
        scope = "Веб-служба: пока только наблюдение; блокировка через Nginx ещё не подключена."
    return "\n".join([
        guard_rule_description(rule), "Архив: новые баны не назначаются; изменение настройки восстановит правило." if rule.get("retired") else "", "",
        f"Режим: {labels[rule['mode']]}", scope,
        f"Порог: {rule['events']} {'разных имён' if rule['id'] in {'ssh-usernames', 'ssh-usernames-day', 'ssh-usernames-threat', 'ssh-usernames-fast', 'ssh-usernames-fast-threat'} else 'событий'}",
        "За время: " + guard_duration_label(rule['window_seconds']),
        "Первый бан: " + guard_duration_label(rule['seconds']),
        "Повторы: " + (" → ".join(guard_duration_label(s) for s in rule['repeat_seconds']) or "без усиления"),
        "", "Список угроз обязателен." if rule['id'] in {'ssh-threat-slow', 'ssh-threat-day', 'ssh-usernames-threat', 'ssh-usernames-fast-threat'} else "",
        "Сохранение действует только для новых событий.",
        "Смена на наблюдение/выключение снимает баны этого правила.",
        "Режим Guard: " + {"enforce":"блокировка разрешена","observe":"только наблюдение"}.get(report.get("global_mode"),"не получен"),
    ])


def guard_rule_name(rule):
    return (rule.get('name') if rule.get('name') != rule['id'] else None) or GUARD_RULE_NAMES.get(rule['id'], rule['id'])


def guard_create_rule(ui):
    templates = [('ssh-usernames-fast','Быстрый перебор имён SSH'),
                 ('ssh-usernames-fast-threat','Быстрый перебор имён SSH + список угроз'),
                 ('ssh-failures-day','Ошибки входа SSH'),
                 ('ssh-usernames-day','Перебор разных имён SSH'),
                 ('ssh-threat-day','Ошибки SSH + список угроз'),
                 ('ssh-usernames-threat','Перебор имён SSH + список угроз'),
                 ('web-slow-day','Вредоносные веб-запросы'),
                 ('web-threat-day','Вредоносные веб-запросы + список угроз'),
                 ('web-probe','Поиск служебных файлов'),
                 ('exploit-attempt','Попытки эксплуатации уязвимостей')]
    try:
        template=ui.menu('➕ Новое правило', 'Что учитывать? Обычные HTTP-запросы не считаются атакой.',templates,cancel='Назад')
        ui.textbox('Что будет учитывать правило',guard_rule_description({'id':template},detailed=True))
        name=ui.input('Название правила','Понятное название, до 64 символов:',dict(templates)[template]).strip()
        count=int(ui.input('Порог','Сколько событий до срабатывания?', '3'))
        window=guard_duration_input(ui,'За какой период считать',900,86400)
        text=name+'\nУсловие: '+dict(templates)[template]+f'\nПорог: {count} за '+guard_duration_label(window)
        text+='\nСохранится выключенным. Затем проверьте и включите его в «Мои правила».'
        text+=('\nСрок SSH-бана можно настроить отдельно.' if template.startswith('ssh-') else '\nСрок веб-бана пока общий для Fail2ban; порог и включение независимы.')
        if not ui.yesno('Создать правило?',text): return
        guard_command('rules','--action','create','--template',template,'--name',name,'--events',str(count),'--window',str(window))
        ui.message('Правило создано','Откройте «Мои правила»: проверьте условия и включите правило, когда будете готовы.')
    except Cancelled: return
    except (ValueError,RuntimeError) as error: ui.message('Не удалось создать правило',str(error))


GUARD_STANDARD_ORDER = ['ssh-login-failure','ssh-threat-slow','ssh-failures-day','ssh-threat-day',
    'ssh-usernames-fast','ssh-usernames-fast-threat','web-scanner-fast','web-threat','web-slow-day','web-threat-day','web-list-access']
GUARD_LIST_REQUIRED = {'ssh-threat-slow','ssh-threat-day','ssh-usernames-threat','ssh-usernames-fast-threat',
                       'web-threat','web-threat-day','web-list-access'}


def guard_visible_rules(rules):
    return [r for r in rules if not r.get('retired') and not
            (r.get('executor') == 'fail2ban' and r['id'] == 'ssh-usernames')]


def guard_ban_ladder(rule):
    if 'ban_steps' in rule:
        steps = rule['ban_steps']
    elif rule.get('scope') == 'ssh' and rule.get('executor') != 'fail2ban':
        steps = [rule.get('seconds'), *rule.get('repeat_seconds', [])]
    else:
        steps = None
    if not steps or any(not isinstance(v, (int, float)) or v <= 0 for v in steps):
        return '📈 Повторы: сроки не прочитаны'
    if len(steps) == 1:
        return '📈 Каждый бан: ' + guard_duration_label(steps[0]) + ' • без усиления'
    return '📈 Баны: ' + ' → '.join(guard_duration_label(v) for v in steps) + ' (далее последний срок)'


def guard_rule_row(rule):
    kind=rule.get('template') or rule['id']
    status={'block':'[ВКЛ]','observe':'[НАБЛЮДЕНИЕ]','off':'[ВЫКЛ]'}.get(rule['mode'],'[НЕИЗВЕСТНО]')
    if rule.get('retired'): status='[АРХИВ — новых банов нет]'
    count=rule.get('events') or 0
    forms=('имя','имени','имён') if kind in {'ssh-usernames-fast','ssh-usernames-fast-threat','ssh-usernames-day','ssh-usernames-threat'} else ('ошибка','ошибки','ошибок') if rule['scope']=='ssh' else ('запрос','запроса','запросов')
    units=forms[2 if 11<=count%100<=14 else 0 if count%10==1 else 1 if 2<=count%10<=4 else 2]
    period=guard_duration_label(rule['window_seconds']) if rule.get('window_seconds') else '?'
    duration=guard_duration_label(rule['seconds']) if rule.get('seconds') else '?'
    return (('🔐 ' if rule['scope']=='ssh' else '🌐 ')+guard_rule_name(rule)+' '+status+
            '\n'+str(rule.get('events') or '?')+' '+units+' / '+period+' → '+duration+
            '\nСписок: '+('обязателен' if kind in GUARD_LIST_REQUIRED else 'не требуется')+'\n'+guard_ban_ladder(rule))


def guard_rules_menu(ui: UI) -> None:
    while True:
        try:
            report=guard_command('rules');rules=report.get('rules') or []
            visible=guard_visible_rules(rules)
            text='Настройки для одного IP. Успешные входы не считаются.\n'
            text+='Без списка — совпадение НЕ требуется. Со списком — обязательно.\n'
            text+='SSH-баны ограничивают SSH; веб-баны — сайты.\n'
            text+='Условия ниже показаны из текущих настроек, не из шаблона.'
            choice=ui.menu('🛡️ Правила защиты',text,[
                ('ssh','🔐 SSH • быстрые и медленные попытки'),('web','🌐 Веб • сканеры и вредные запросы'),
                ('lists','📋 Веб-доступ по спискам угроз'),('custom','📝 Мои правила'),
                ('create','➕ Создать своё правило'),('active','⛔ Действующие блокировки'),
                ('archive','📦 Архив прежних правил'),
                ('mechanisms','⚙️ Исполнители • расширенные настройки')],cancel='Назад')
            if choice=='create': guard_create_rule(ui)
            elif choice in {'custom','ssh','web','lists','archive'}: guard_rule_list(ui,choice)
            elif choice=='active': guard_all_blocks_menu(ui)
            else:
                try:
                    action=ui.menu('Исполнители защиты','Веб-сроки общие. Выключение веб-исполнителя затрагивает все веб-баны.',
                        [('ssh','SSH • Fail2ban'),('web','Веб • Fail2ban')],cancel='Назад')
                except Cancelled: continue
                if action=='ssh': guard_ssh_menu(ui)
                else: guard_web_settings(ui)
        except Cancelled: return
        except RuntimeError as error: ui.message('Не удалось получить правила',str(error))


def guard_rule_list(ui: UI, group: str) -> None:
    page = 0
    while True:
        report=guard_command('rules'); all_rules=report.get('rules') or []
        # Compatibility with older nodes that return raw settings.
        if report.get('ssh_owner')=='fail2ban':
            all_rules=[dict(r,executor='fail2ban') if r['id'] in {'ssh-login-failure','ssh-usernames'} else r for r in all_rules]
        rules=guard_visible_rules(all_rules)
        if group=='archive': rules=[r for r in all_rules if r.get('retired')]
        elif group=='custom': rules=[r for r in rules if r.get('template')]
        elif group=='lists': rules=[r for r in rules if r['id']=='web-list-access']
        else: rules=[r for r in rules if r['scope']==group and not r.get('template') and r['id']!='web-list-access']
        rules.sort(key=lambda r: GUARD_STANDARD_ORDER.index(r['id']) if r['id'] in GUARD_STANDARD_ORDER else 100)
        page=min(page,max(0,(len(rules)-1)//4));shown=rules[page*4:page*4+4]
        try:
            choice=ui.menu('🛡️ Правила • '+{'ssh':'SSH','web':'веб','custom':'мои','lists':'доступ по спискам','archive':'архив'}[group],
                f'Условий: {len(rules)} • страница {page+1}\n'+('Новые баны не назначаются. Старые истекают в свой срок. Изменение настройки восстановит правило.' if group=='archive' else 'Порог и период считаются для одного IP.'),
                [(r['id'],guard_rule_row(r)) for r in shown]
                +([('prev','← Предыдущая страница')] if page else [])
                +([('next','Следующая страница →')] if (page+1)*4<len(rules) else []),cancel='Назад')
            if choice=='prev': page-=1;continue
            if choice=='next': page+=1;continue
        except Cancelled: return
        selected=next(r for r in rules if r['id']==choice)
        if selected.get('executor')=='fail2ban':
            if selected['scope']=='ssh': guard_ssh_menu(ui)
            else: guard_web_settings(ui)
        else: guard_rule_editor(ui,choice)


def guard_rule_editor(ui: UI, choice: str) -> None:
    while True:
        report = guard_command('rules')
        rule = next((r for r in report.get('rules', []) if r['id'] == choice), None)
        if rule is None: return
        editing = False
        try:
            fields = [
                ("toggle", "♻️ Восстановить это правило" if rule.get("retired") else "⛔ Выключить только это правило" if rule['mode'] != 'off' else "✅ Включить блокировку по этому правилу"),
                ("help", "📖 Описание и примеры"),
                ("preview-one", "🧪 Проверить это правило на событиях"),
                ("mode", "🎛️ Режим: " + {"off":"выключено","observe":"наблюдение","block":"блокировка"}.get(rule["mode"],"неизвестно")),
                ("events", "🔢 Число событий: " + str(rule["events"])), ("window", "⏱️ Период: " + guard_duration_label(rule["window_seconds"])),
                ("seconds", "📅 Первый бан: " + guard_duration_label(rule["seconds"])), ("repeats", "📈 Повторы: " + (" → ".join(guard_duration_label(v) for v in rule["repeat_seconds"]) or "без усиления")),
            ]
            if rule.get('duration_source') != 'managed-web-rule' and rule.get('template', choice) in {'web-list-access', 'web-threat', 'web-probe', 'exchange-probe', 'exploit-attempt', 'web-slow-day', 'web-threat-day'}:
                fields = [item for item in fields if item[0] not in {'seconds', 'repeats'}]
            if rule.get('template') and rule['mode'] == 'off':
                fields.append(('delete','🗑️ Удалить своё правило'))
            field = ui.menu(guard_rule_name(rule), guard_rule_text(rule, report), fields, cancel="Назад")
            editing = True
            if field == 'help':
                ui.textbox(guard_rule_name(rule),guard_rule_description(rule,detailed=True))
                continue
            if field == 'delete':
                if ui.yesno('Удалить правило?',guard_rule_name(rule)+'\nИстория решений останется. Другие правила не меняются.'):
                    guard_command('rules','--action','delete','--id',choice)
                    return
                continue
            if field == 'preview-one':
                ui.textbox('Проверка без блокировок', guard_strict_preview_text(guard_command('strict-preview','--id',choice)))
                continue
            if field == 'toggle':
                value = 'block' if rule.get('retired') else 'off' if rule['mode'] != 'off' else 'block'
                field = 'mode'
            elif field == "mode":
                options = [("off", "⏸️ Выключить это правило"), ("observe", "👁️ Только наблюдать") ]
                if rule["scope"] == "ssh" or rule.get('template',rule['id']) in {'web-list-access', 'web-threat', 'web-probe', 'exchange-probe', 'exploit-attempt', 'web-slow-day', 'web-threat-day'}:
                    options.append(("block", "🔐 Блокировать только SSH" if rule['scope'] == 'ssh' else "🌐 Блокировать только веб"))
                value = ui.menu("Режим правила", "Сейчас: " + {"off":"выключено","observe":"наблюдение","block":"блокировка"}.get(rule["mode"],"неизвестно") + "\nОбласть блокировки: " + ("только SSH" if rule['scope'] == 'ssh' else "только веб через Nginx"), options, cancel="Назад")
            elif field == "repeats":
                preset = ui.menu("Повторные нарушения", "Сейчас: " + (" → ".join(guard_duration_label(v) for v in rule["repeat_seconds"]) or "без усиления") + "\nПовтор — новая атака после окончания бана.", [
                    ("none", "Без усиления"), ("day", "Сутки → 7 дней → 30 дней"),
                    ("week", "7 дней → 30 дней"), ("custom", "Задать сроки по шагам"),
                ], cancel="Назад")
                value = {"none": "", "day": "86400 604800 2592000", "week": "604800 2592000"}.get(preset)
                if value is None:
                    steps = []
                    while len(steps) < 5:
                        duration = guard_duration_input(ui, f'Повторное нарушение {len(steps) + 1}',
                                                        steps[-1] if steps else rule['seconds'])
                        if duration < (steps[-1] if steps else rule['seconds']):
                            ui.message('Срок слишком короткий', 'Срок повтора должен быть не меньше предыдущего бана.')
                            continue
                        steps.append(duration)
                        if len(steps) == 5 or not ui.yesno('Добавить следующий срок?',
                                ' → '.join(guard_duration_label(v) for v in steps), yes='Добавить', no='Готово'):
                            break
                    value = ' '.join(map(str, steps))
            elif field in {'window', 'seconds'}:
                key = 'window_seconds' if field == 'window' else 'seconds'
                value = str(guard_duration_input(ui, 'Промежуток времени' if field == 'window' else 'Первый бан',
                                                rule[key], 86400 if field == 'window' else 2592000))
            else:
                key = {"window": "window_seconds"}.get(field, field)
                scale = 60 if field in {"seconds", "window"} else 1
                raw = ui.input("Настройка правила", "Сейчас применяется: " + str(rule[key] // scale) + "\nУкажите новое число " + ("минут:" if scale == 60 else "событий:"), str(rule[key] // scale)).strip()
                value = str(int(raw) * scale)
            display = (' → '.join(guard_duration_label(int(v)) for v in value.split()) or 'Без усиления') if field == 'repeats' else guard_duration_label(int(value)) if field in {'window', 'seconds'} else {'off': 'Выключено', 'observe': 'Наблюдение', 'block': 'Блокировка'}.get(value, value)
            if field == 'mode' and value == 'block' and rule.get('template', rule['id']) == 'web-list-access':
                if not ui.yesno('⚠️ Запретить обычный веб-доступ по спискам?',
                    'Будут блокироваться и обычные запросы Lampac, если IP есть в списке.\n'
                    'Общий IP провайдера или VPN может принадлежать нормальным пользователям.\n'
                    'Для усиления защиты от вредных запросов включать этот запрет не требуется.\n'
                    'Включить строгий запрет осознанно?'):
                    continue
            if not ui.yesno('Сохранить настройку?', guard_rule_name(rule) + '\n' + display + '\nМеняется только это правило. Другие правила и механизмы не выключаются.\n' + ('Его SSH-баны будут сняты; остальные баны сохранятся.' if rule['scope'] == 'ssh' and value in {'off','observe'} else 'При следующем сборе снимаются только записи этого правила; баны других правил сохраняются.' if rule.get('duration_source') == 'managed-web-rule' and value in {'off','observe'} else 'Уже назначенные веб-баны сохраняются до срока; снять их можно отдельно.' if rule['scope']=='web' else 'Применяется только к новым событиям.')):
                continue
            guard_command("rules", "--action", "set", "--id", choice, "--" + field, value)
            ui.message("Правило сохранено", "Настройка применяется к новым событиям.")
        except Cancelled:
            if not editing: return
            continue
        except (ValueError, RuntimeError) as error:
            ui.message("Настройка не сохранена", str(error))


def guard_automation_menu(ui: UI) -> None:
    while True:
        report = guard_command("automatic-bans", "--action", "status")
        enabled = bool(report.get("enabled"))
        items = [
            (
                "toggle",
                "⏹ Выключить временные автоблокировки"
                if enabled else "⚡ Включить временные автоблокировки",
            ),
            ("refresh", "🔄 Проверить события и обновить блокировки"),
        ]
        try:
            choice = ui.menu(
                "⚡ Автоматическая защита", guard_automation_text(report),
                items, cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "refresh":
            result = guard_command("automatic-bans", "--action", "reconcile")
            ui.message("Автоматическая защита", "🟢 Проверка завершена.\n\n" + guard_automation_text(result))
            continue
        if enabled:
            if not ui.yesno(
                "Выключить автоблокировки",
                "Все временные блокировки Guard будут сняты сразу.\n"
                "Ручные блокировки и Fail2Ban продолжат работать.",
                yes="Выключить", no="Отмена",
            ):
                continue
            result = guard_command("automatic-bans", "--action", "disable")
        else:
            candidates = len(report.get("candidates") or [])
            if not ui.yesno(
                "Включить автоблокировки",
                "Guard начнёт временно блокировать только повторные подтверждённые действия.\n"
                "Репутационные списки сами по себе не блокируют.\n\n"
                f"Подходят под условия сейчас: {candidates}",
                yes="Включить", no="Отмена",
            ):
                continue
            result = guard_command("automatic-bans", "--action", "enable")
        ui.message("Автоматическая защита", "🟢 Настройка применена.\n\n" + guard_automation_text(result))


def guard_settings_menu(ui: UI) -> None:
    while True:
        try:
            choice = ui.menu(
                "⚙ Настройки Guard",
                "Правила анализа, источники и обслуживание.",
                [
                    ("profile", "🎛 Общий профиль анализа"),
                    ("modules", "🧩 Настроить отдельные модули"),
                    ("sources", "📚 Источники репутации"),
                    ("update", "🔄 Обновить источники сейчас"),
                    ("retention", "🧹 Хранение и автоочистка"),
                    ("events", "🕘 Технический журнал и доказательства"),
                    ("enforcement", "🔧 Исполнитель firewall"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "profile":
            guard_profile_menu(ui)
        elif choice == "modules":
            guard_modules_menu(ui)
        elif choice == "sources":
            guard_sources_menu(ui)
        elif choice == "retention":
            guard_retention_menu(ui)
        elif choice == "events":
            guard_events_menu(ui)
        elif choice == "enforcement":
            guard_enforcement_menu(ui)
        else:
            ui.status("DKBOX Guard", "Загрузка и проверка списков…")
            try:
                result = guard_command("update-lists")
            except RuntimeError as error:
                ui.textbox(
                    "Списки не обновлены",
                    f"❌ {error}\n\n🛡️ Предыдущий рабочий набор продолжает использоваться.",
                )
                continue
            ui.message(
                "Списки Guard",
                f"🟢 Обновление завершено.\nИсточников: {len(result.get('sources') or [])}",
            )


def guard_events_menu(ui: UI) -> None:
    while True:
        modules_report = guard_command("modules")
        module_titles = {
            str(item["id"]): str(item.get("title") or item["id"])
            for item in modules_report.get("modules") or []
        }
        report = guard_command("events", "--hours", "24", "--limit", "20")
        counts = report.get("module_counts") or {}
        activity_count = (report.get("classification_counts") or {}).get("activity", 0)
        reputation_count = (report.get("classification_counts") or {}).get("reputation", 0)
        summary = "\n".join([
            "Период: последние 24 часа",
            f"Реальная подозрительная активность: {activity_count}",
            f"Репутационные совпадения: {reputation_count}",
            "",
            "Красное — подтверждённое подозрительное действие.",
            "Жёлтое — IP действительно обращался к этой ноде,",
            "но вредное действие не обнаружено. Адрес лишь",
            "найден во внешнем репутационном списке.",
        ])
        items = [
            ("activity", f"🔴 Действия на сервере по IP • {report.get('activity_addresses', 0)}"),
            ("reputation", f"🟡 Были на сервере, атака не подтверждена • {report.get('reputation_only_addresses', 0)}"),
            ("latest", "🕘 Общая лента событий"),
        ]
        module_menu = [
            ("web_scanners", "🔴 Сканирование сайта"),
            ("ssh_bruteforce", "🔴 Подбор доступа SSH"),
            ("known_bots", "🟠 Боты и автоматические клиенты"),
            ("request_rate", "🟠 Слишком частые запросы"),
            ("government_networks", "🟡 Репутация: государственные сети"),
            ("threat_feeds", "🟡 Репутация: открытые списки"),
            ("manual_rules", "⛔ Ручные правила"),
        ]
        items.extend(
            ("module:" + module_id, f"{title} • {counts.get(module_id, 0)}")
            for module_id, title in module_menu if counts.get(module_id, 0)
        )
        try:
            choice = ui.menu("🚨 События Guard", summary, items, cancel="Назад")
        except Cancelled:
            return
        if choice == "activity":
            activity_report = guard_command(
                "events", "--hours", "24", "--limit", "100", "--class", "activity",
            )
            guard_addresses_menu(
                ui, activity_report, module_titles, classification="activity",
            )
        elif choice == "reputation":
            reputation_report = guard_command(
                "events", "--hours", "24", "--limit", "100", "--class", "reputation",
            )
            guard_addresses_menu(
                ui, reputation_report, module_titles, classification="reputation",
            )
        elif choice == "latest":
            ui.textbox("Последние события Guard", guard_events_text(report, module_titles))
        else:
            module_id = choice.split(":", 1)[1]
            filtered = guard_command(
                "events", "--hours", "24", "--limit", "20", "--module", module_id,
            )
            ui.textbox(module_titles[module_id], guard_events_text(filtered, module_titles))


def guard_networks_menu(ui: UI) -> None:
    """Show factual activity grouped by subnet and allow an immediate rule."""
    while True:
        try:
            period = ui.menu(
                "🕸 Активность по подсетям",
                "Выберите срок отчёта. IPv4 группируется по /24, IPv6 — по /64.",
                [
                    ("1", "Последний час"),
                    ("24", "Последние 24 часа"),
                    ("168", "Последние 7 дней"),
                    ("720", "Последние 30 дней"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        report = guard_command("networks", "--hours", period)
        rows = report.get("networks") or []
        if not rows:
            ui.textbox("Активность по подсетям", "🟢 За выбранный период событий безопасности нет.")
            continue
        items = []
        for item in rows[:100]:
            marker = "🚨" if item.get("activity_events") else "🟡"
            items.append((
                str(item["network"]),
                f"{marker} {item['network']} • IP {item.get('unique_addresses', 0)} • "
                f"событий {item.get('events', 0)}",
            ))
        try:
            target = ui.menu(
                "Подсети • " + ("30 дней" if period == "720" else f"{period} ч."),
                f"Всего событий: {report.get('total_events', 0)}\n"
                f"Уникальных IP: {report.get('unique_addresses', 0)}\n"
                "Выберите подсеть для подробностей и действия.",
                items, cancel="К выбору периода",
            )
        except Cancelled:
            continue
        item = next(row for row in rows if str(row.get("network")) == target)
        details = "\n".join([
            f"Подсеть: {target}",
            f"Период: {period} ч.",
            f"Уникальных IP: {item.get('unique_addresses', 0)}",
            f"Всего событий: {item.get('events', 0)}",
            f"Подтверждённых действий: {item.get('activity_events', 0)}",
            f"Совпадений со списками: {item.get('reputation_events', 0)}",
            f"Первое: {guard_event_time(item.get('first_seen'))}",
            f"Последнее: {guard_event_time(item.get('last_seen'))}",
            "Сервисы: " + ", ".join(item.get("services") or ["не определены"]),
            "Что делали: " + ", ".join(item.get("observations") or ["нет подробностей"]),
            "Примеры IP: " + ", ".join(item.get("sample_addresses") or []),
        ])
        try:
            action = ui.menu(
                "Подсеть • " + target, details,
                [
                    ("block", "⛔ Заблокировать подсеть на выбранный срок"),
                    ("back", "↩ Выбрать другую подсеть"),
                ], cancel="К выбору периода",
            )
        except Cancelled:
            continue
        if action == "block":
            guard_block_target_menu(
                ui, target,
                context=(
                    f"IP: {item.get('unique_addresses', 0)}; "
                    f"событий: {item.get('events', 0)}; "
                    f"подтверждённых: {item.get('activity_events', 0)}."
                ),
            )


def guard_exception_preview_menu(ui: UI, action=None, address=None) -> None:
    applying = action is not None
    action = action or ui.menu('План доверенного адреса', 'Только просмотр. Настройки и баны не изменятся.',
                     [('add', 'Добавить доверенный IP'), ('remove', 'Убрать доверенный IP')], cancel='Назад')
    address = address or ui.input('Адрес', 'Введите один IPv4 или IPv6:').strip()
    report = guard_command('exceptions', '--plan', '--ip', address,
                           '--enabled', 'yes' if action == 'add' else 'no')
    lines = ['Адрес: ' + report['address'], 'Изменения ещё не применены.', '',
             'Останется доверенным через: ' + (', '.join(report['remaining_trust_sources']) or 'нет исключений в политике'),
             'Текущие баны: ' + ((', '.join(report['existing_fail2ban_bans']) or 'Fail2Ban не сообщает банов')
                                 if report['ban_state_complete'] else 'не удалось проверить'),
             'Существующие баны не снимаются этим планом.', '', report['limitation'], '',
             'Разница политики:', *report['policy_diff'],
             *(['', 'Разница исключений SSH и веба:', *report['config_diff']] if report.get('config_diff') else [])]
    if not applying or not report.get('can_apply_safely'):
        ui.textbox('Предварительный план исключения', '\n'.join(lines))
        return
    lines += ['', 'При сбое независимый откат восстановит прежние исключения.',
              'Действующие баны не снимаются. Применить этот план?']
    if ui.yesno('Изменить доверенный адрес', '\n'.join(lines)):
        guard_command('exceptions', '--ip', address, '--enabled', 'yes' if action == 'add' else 'no',
                      '--plan-id', report['plan_id'])
        ui.message('Исключение проверено', 'Настройки Guard, SSH и веба согласованы. Баны не снимались.')


def guard_manual_rule_menu(ui: UI) -> None:
    try:
        target = ui.input(
            "Ручное правило Guard",
            "Введите один IP или CIDR-подсеть.\n"
            "Примеры: 203.0.113.45 или 203.0.113.0/24.\n\n"
            "Guard не позволит заблокировать адрес управления, саму ноду или текущий SSH-сеанс.",
        ).strip()
    except Cancelled:
        return
    guard_block_target_menu(ui, target, context="Правило введено администратором.")


def guard_blocks_menu(ui: UI) -> None:
    """Keep active enforcement, history and destructive actions in one place."""
    while True:
        report = guard_command("decisions")
        enforcement = report.get("enforcement_status") or {}
        automatic = guard_command("automatic-bans", "--action", "status")
        external = report.get("external_enforcement") or {}
        temporary = len(automatic.get("active") or [])
        manual = int(enforcement.get("manual_blocks") or 0)
        fail2ban = len(external.get("active") or [])
        summary = "\n".join([
            "ФАКТИЧЕСКИЕ БЛОКИРОВКИ",
            f"Guard временные: {temporary}",
            f"Guard ручные: {manual}",
            f"Fail2Ban активные: {fail2ban}",
            "Firewall Guard: " + (
                "🟢 работает" if enforcement.get("active") else "🟡 не включён"
            ),
            "",
            "Здесь показаны решения, реально влияющие на доступ.",
            "Репутационные списки сюда IP не добавляют.",
        ])
        try:
            choice = ui.menu(
                "⛔ Блокировки и доступ", summary,
                [
                    ("manual", "➕ Создать правило для IP или подсети"),
                    ("details", "📋 Активные решения и история"),
                    ("firewall", "🧱 Исполнитель firewall Guard"),
                    ("actions", "⚡ Массовые действия с блокировками"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "manual":
            guard_manual_rule_menu(ui)
        elif choice == "details":
            ui.textbox("Блокировки и разрешения", guard_decisions_text(report))
        elif choice == "firewall":
            guard_enforcement_menu(ui)
        else:
            guard_bulk_actions_menu(ui)


def guard_strict_preview_text(report: dict) -> str:
    lines = [
        "ПРОБНЫЙ РАСЧЁТ — новые баны не применяются",
        f"Период: {report.get('hours', 24)} ч.",
        f"Проверено событий: {report.get('events_checked', 0)}",
        f"IP с совпадением условий: {report.get('unique_ips', 0)}",
        f"Исключено служебных/доверенных событий: {report.get('excluded_events', 0)}",
        "Один список без нарушения не даёт бан.",
        "SSH-правила ограничивают только SSH.",
        "Это расчёт по истории, а не список действующих банов.",
        "Текущую блокировку адреса проверяйте в разделе «Блокировки».",
    ]
    for rule in (report.get("rules") or {}).get("rules", []):
        if rule.get("enabled"):
            lines.extend(["", guard_rule_name(rule),
                          f"Порог: {rule['events']} за {guard_duration_label(rule['window_seconds'])}"])
    lines.extend(["", "Результат по сохранённым событиям:"])
    for item in (report.get("decisions") or [])[-50:]:
        seconds = int(item.get("duration_seconds", 0))
        duration = f"{seconds // 86400} дн." if seconds >= 86400 else f"{seconds // 3600} ч."
        lines.extend([
            "", f"IP: {item.get('remote_ip')}", str(item.get("reason") or ""),
            f"Событий: {item.get('events')} за {guard_duration_label(item.get('window_seconds', 0))}",
            (f"Расчёт: бан только {'SSH' if item.get('scope') == 'ssh' else 'веба'} на {duration}" if item.get("action") == "would-block"
             else f"Наблюдение; расчётный срок: {duration}") + f" • случай №{item.get('repeat_number')}",
            "В событии отмечен список угроз: " + ("да" if item.get("threat_match") else "нет"),
            "Время события: " + guard_event_time(item.get('timestamp')),
        ])
    if not report.get("decisions"):
        lines.append("Подходящих нарушений в сохранённых событиях нет.")
    if len(report.get("decisions") or []) > 50:
        lines.append("Показаны последние 50 расчётных решений.")
    lines.extend(["", str(report.get("limitation") or ""),
                  "Просмотр отчёта не изменяет защиту."])
    return "\n".join(lines)


def guard_protection_menu(ui: UI) -> None:
    """Present operator intent separately from incident evidence and lists."""
    while True:
        modules = guard_command("modules")
        enforcement = guard_command("enforcement", "--action", "status")
        automatic = guard_command("automatic-bans", "--action", "status")
        profile = str(modules.get("profile") or "audit")
        summary = "\n".join([
            f"Профиль: {GUARD_PROFILE_LABELS.get(profile, profile)}",
            "Firewall: " + ("🟢 работает" if enforcement.get("active") else "🟡 наблюдение"),
            "Автоблокировки: " + ("🟢 включены" if automatic.get("enabled") else "⚪ выключены"),
            f"Активно временных: {len(automatic.get('active') or [])}",
            "",
            "Профиль определяет анализ. Блокировка включается отдельно.",
        ])
        try:
            choice = ui.menu(
                "🛡️ Защита Guard", summary,
                [
                    ("automatic", "🛡️ Правила защиты • настройки и действия"),
                    ("strict-preview", "🧪 Проверить более строгие правила"),
                    ("profile", "🎛 Общий профиль защиты"),
                    ("modules", "🧩 Настроить отдельные модули"),
                    ("firewall", "🧱 Исполнитель firewall Guard"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "automatic":
            guard_rules_menu(ui)
        elif choice == "strict-preview":
            ui.status("Пробные правила", "Проверка сохранённых событий за сутки…")
            ui.textbox("Более строгие правила • предварительный расчёт",
                       guard_strict_preview_text(guard_command("strict-preview", "--hours", "24")))
        elif choice == "profile":
            guard_profile_menu(ui)
        elif choice == "modules":
            guard_modules_menu(ui)
        else:
            guard_enforcement_menu(ui)


def guard_sources_hub_menu(ui: UI) -> None:
    """Show list freshness and source controls without presenting feed entries as attacks."""
    while True:
        status = guard_command("status", "--hours", "24")
        sources = guard_command("sources").get("sources") or []
        lists = status.get("lists") or {}
        age = lists.get("age_hours")
        enabled = [item for item in sources if item.get("enabled")]
        active = [item for item in enabled if item.get("active")]
        rkn = next((
            item for item in sources if str(item.get("id")) == "ru-government-networks"
        ), {})
        summary = "\n".join([
            f"Источников активно: {len(active)} из {len(sources)}",
            "Последнее обновление: " + ("нет данных" if age is None else f"{age} ч. назад"),
            "Сети РКН/сканеров: " + (
                f"🟢 {rkn.get('entries', 0)} сетей"
                if rkn.get("active") else "⚪ источник выключен"
            ),
            "",
            "Оба источника используются правилами SSH и веба.",
            "SSH: усиление при неудачных входах.",
            "Сайт: бан по правилу «Веб-доступ IP из списков».",
            "Блокировка зависит от включения этих правил.",
            "VPN и подписки это веб-правило не блокирует.",
            "Пассивный ТСПУ невозможно определить по IP-списку.",
            "Совпадение без обращения к ноде не является инцидентом.",
        ])
        try:
            choice = ui.menu(
                "📚 Источники и списки", summary,
                [
                    ("sources", "🗂 Включить или выключить источники"),
                    ("update", "🔄 Обновить и проверить сейчас"),
                    ("storage", "🧹 Версии списков и автоочистка"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "sources":
            guard_sources_menu(ui)
        elif choice == "storage":
            guard_retention_menu(ui)
        else:
            ui.status("Источники Guard", "Загрузка и проверка списков…")
            try:
                result = guard_command("update-lists")
            except RuntimeError as error:
                ui.textbox(
                    "Списки не обновлены",
                    f"❌ {error}\n\n🛡️ Предыдущий рабочий набор продолжает использоваться.",
                )
                continue
            ui.message(
                "Источники Guard",
                f"🟢 Проверено источников: {len(result.get('sources') or [])}\n"
                "Новые списки применены атомарно.",
            )


def guard_reports_menu(ui: UI) -> None:
    while True:
        try:
            choice = ui.menu(
                "📊 Статистика и журнал",
                "Сводные числа отделены от технических доказательств.",
                [
                    ("statistics", "📊 Общая статистика"),
                    ("networks", "🕸 IP и подсети за выбранный срок"),
                    ("events", "🕘 События и доказательства"),
                    ("decisions", "📜 История решений"),
                    ("storage", "🧹 Хранение и автоочистка"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "statistics":
            ui.textbox("Общая статистика Guard", guard_statistics_text(guard_command("statistics")))
        elif choice == "networks":
            guard_networks_menu(ui)
        elif choice == "events":
            guard_events_menu(ui)
        elif choice == "decisions":
            ui.textbox("История решений Guard", guard_decisions_text(guard_command("decisions")))
        else:
            guard_retention_menu(ui)


def guard_run_ssh_test(ui: UI) -> None:
    ui.status('Проверка SSH-бана', 'Проверяю действующее правило firewall…')
    result = guard_command('ssh-runtime', '--save')
    ui.message('Проверка SSH-бана', '\n'.join([
        'Правило в ядре подтверждено' if result.get('state') == 'kernel-rule' else
        'Состояние не подтверждено',
        str(result.get('reason') or ''),
        'Проверка локальная; вход извне не испытан.',
    ]))


def guard_run_web_test(ui: UI) -> None:
    default_host = ''
    if STATE.is_file():
        try:
            default_host = public_service_domain(load(STATE))
        except (OSError, ValueError):
            pass
    host = ui.input('Проверка веб-бана',
        'Домен сайта на этой ноде. Guard проверит действующий бан и контрольный адрес локально; правила не меняются:',
        default_host).strip()
    if not host:
        ui.message('Проверка веб-бана', 'Укажите домен сайта этой ноды.')
        return
    ui.status('Проверка веб-бана', 'Проверяю локальный ответ Nginx…')
    result = guard_command('web-probe', '--host', host, '--save')
    lines = ['Результат: ' + ('веб-бан подтверждён' if result.get('verified') else
                            'веб-бан не подтверждён'),
             str(result.get('reason') or ''),
             'Проверка локальная; внешний доступ и VPN не испытаны.']
    if result.get('banned_ip'):
        lines.append(f"Адрес в бане: {result['banned_ip']} → HTTP {result.get('banned_http_status', '?')}")
    if result.get('control_ip'):
        lines.append(f"Контрольный адрес: {result['control_ip']} → HTTP {result.get('control_http_status', '?')}")
    ui.message('Проверка веб-бана', '\n'.join(lines))


def guard_diagnostics_menu(ui: UI) -> None:
    while True:
        modules = guard_command("modules")
        status = guard_command("status", "--hours", "24")
        enforcement = guard_command("enforcement", "--action", "status")
        automatic = guard_command("automatic-bans", "--action", "status")
        summary = "\n".join([
            guard_summary_text(modules, status),
            "",
            "Firewall: " + ("🟢 таблица активна" if enforcement.get("active") else "🟡 таблица не активна"),
            "Автоматика: " + ("🟢 включена" if automatic.get("enabled") else "⚪ выключена"),
        ])
        items = [("standard", "🛡️ Что нужно для стандартной защиты"),
                 ("audit", "🩺 Выполнить полную проверку Guard"),
                 ("ssh-runtime", "Проверить SSH-баны в действующем firewall"),
                 ("web-probe", "Проверить действие веб-бана без изменения правил")]
        if enforcement.get("installed"):
            items.append(("sync", "🔄 Сверить решения с ядром nftables"))
        items.append(("events", "🕘 Открыть технический журнал"))
        try:
            choice = ui.menu("🩺 Диагностика Guard", summary, items, cancel="Назад")
        except Cancelled:
            return
        if choice == "standard":
            readiness = guard_command("standard-readiness")
            lines = ["Стандартный режим: " + ("предварительные условия выполнены" if readiness.get("preflight_passed")
                    else "пока включать нельзя"), ""]
            for item in readiness.get("checks") or []:
                lines.append(("✓ " if item.get("ok") else "! ") + str(item.get("description")))
                if not item.get("ok"):
                    lines.extend("  Не хватает: " + str(detail)
                                 for detail in (item.get("details") or [])[:4])
            lines.extend(["", str(readiness.get("limitation") or "")])
            ui.textbox("Guard • готовность", "\n".join(lines))
        elif choice == "audit":
            ui.status("Диагностика Guard", "Проверка политики, таймеров, списков и состояния…")
            guard_command("audit", "--save")
            ui.message("Диагностика Guard", "🟢 Проверка завершена. Состояние обновлено.")
        elif choice == "ssh-runtime":
            guard_run_ssh_test(ui)
        elif choice == "web-probe":
            guard_run_web_test(ui)
        elif choice == "sync":
            ui.status("Диагностика Guard", "Сверка решений с таблицей nftables…")
            result = guard_command("enforcement", "--action", "sync")
            ui.message(
                "Диагностика Guard",
                "🟢 Правила синхронизированы.\n"
                f"Ручных блокировок: {result.get('manual_blocks', 0)}",
            )
        else:
            guard_events_menu(ui)


def guard_home_text(report: dict) -> str:
    ssh = report.get("ssh") or {}
    blocks = report.get("blocks") or {}
    incidents = report.get("incidents") or {}
    labels = {"on": "🟢 включена", "off": "⚪ выключена", "unavailable": "не установлена", "unknown": "🟡 нет ответа"}
    count = str(blocks.get("total", 0)) if blocks.get("complete") else "неизвестно — часть данных недоступна"
    age = (report.get("lists") or {}).get("age_hours")
    return "\n".join([
        "Защита SSH: " + labels.get(ssh.get("state"), "неизвестно"),
        "Веб-атаки: наблюдение",
        f"Заблокировано адресов/сетей: {count}",
        f"За сутки: {incidents.get('total', 0)} происшествий • {incidents.get('unique_sources', 0)} IP",
        "Списки: " + (f"обновлены {age} ч. назад" if age is not None else "ещё не загружены"),
        "", "Все блокировки учтены вместе, включая Fail2Ban.",
    ])


def guard_block_card_text(entry: dict) -> str:
    lines = ["Адрес: " + entry["target"],
             "Бан числится в системе; сетевое действие не испытано.", ""]
    for source in entry.get("sources") or []:
        external = source.get("origin") == "fail2ban"
        actual_scope = source.get("scope") or ("ssh" if external and source.get("module") == "sshd" else "unknown" if external else "all-inbound")
        scope = {"ssh": "только SSH", "all-inbound": "все службы, включая VPN, сайт и Lampac",
                 "web-only": "только сайты через Nginx; VPN доступен",
                 "unknown": "область не удалось подтвердить"}.get(actual_scope, actual_scope)
        lines.extend(["Область правила: " + scope,
                      "Причина: " + ("подбор SSH / правило sshd" if external and source.get("module") == "sshd"
                                      else "обнаружены запросы веб-сканера / правило dkbox-nginx-scanner"
                                      if external and source.get("module") == "dkbox-nginx-scanner"
                                      else "правило Fail2Ban: " + str(source.get("module") or "не указано")
                                      if external else str(source.get("reason") or "причина не получена")),
                      "До: " + (guard_event_time(source["expires_at"]) if source.get("expires_at") else
                                "навсегда" if source.get("decision") == "permanent-ban" else "срок не получен"),
                      "Применяет: " + ("Fail2Ban" if external else "Guard"), ""])
    return "\n".join(lines)


def guard_release_ui(ui: UI, target: str) -> None:
    try:
        plan = guard_command("blocks", "--plan-release", target)
    except RuntimeError as error:
        ui.message("План недоступен", str(error) + "\nОбновите список блокировок и попробуйте снова.")
        return
    owned = [row for row in plan.get('sources', []) if row.get('origin')=='managed-web-rule' and row.get('rule_id')]
    if owned:
        try:
            rule_id=ui.menu('Какое основание снять?',
                'Другие основания и Fail2ban останутся. Снятие одного основания не всегда открывает доступ.',
                [(row['rule_id'],guard_rule_name({'id':row['rule_id'],'name':row.get('rule_name')})) for row in owned],cancel='Назад')
            address=str(ipaddress.ip_network(plan['target']).network_address)
            proposal=guard_command('web-release','--address',address,'--rule-id',rule_id)
            if not ui.yesno('План снятия веб-бана','\n'.join(proposal['changes'])+'\n'+proposal['note']):return
            result=guard_command('web-release','--address',address,'--rule-id',rule_id,'--plan-id',proposal['plan_id'])
            ui.message('Основание снято', 'Другие веб-баны продолжают закрывать доступ.' if result.get('remaining_blocked') else 'Веб-баны этого исполнителя для адреса сняты. Новые нарушения могут привести к новому бану.')
        except Cancelled:return
        except RuntimeError as error:ui.message('Снятие не подтверждено',str(error)+'\nОбновите состояние; при сбое действует независимый откат.')
        return
    lines = ["Точный адрес: " + plan['target'], "", "Будут сняты:"]
    for source in plan.get('sources', []):
        owner = ("Fail2Ban: " + str(source.get('module') or 'правило')
                 if source.get('origin') == 'fail2ban' else 'Guard')
        lines.append('• ' + owner + ' · ' + GUARD_SCOPE_NAMES.get(source.get('scope'), 'область не подтверждена'))
    if plan.get('overlapping'):
        lines.append('Останутся более широкие правила: ' + ', '.join(plan['overlapping']))
    lines.extend(['', str(plan.get('after') or ''), 'Другие правила не изменяются.'])
    if not plan.get('can_apply_safely'):
        ui.message('Снятие пока недоступно', str(plan.get('limitation') or 'Независимый откат не подготовлен.'))
        return
    if not ui.yesno("План снятия бана", "\n".join(lines), yes="Снять", no="Отмена"):
        return
    try:
        result = guard_command("blocks", "--release", target, "--plan-id", plan['plan_id'])
    except RuntimeError as error:
        ui.message("Снятие не подтверждено", str(error) + "\nПроверьте текущий список блокировок.")
        return
    if result.get("released"):
        message = 'Точный бан снят и проверен. Новая атака может вызвать новый бан.'
        if result.get('remaining'):
            message += '\nОстались более широкие правила: ' + ', '.join(result['remaining'])
        ui.message("Результат снятия", message)
    else:
        ui.textbox("Блокировка снята не полностью", "\n".join([
            *result.get("errors", []),
            *["Остаётся правило: " + (item.get('target', '') if isinstance(item, dict) else str(item))
              for item in result.get("remaining", [])],
            "Проверьте оставшееся правило; бан целой подсети автоматически не снимается.",
        ]))


def guard_all_blocks_menu(ui: UI) -> None:
    while True:
        in_card = False
        report = guard_command("blocks")
        entries = report.get("entries") or []
        text = (f"Банов числится: {report['total']}" if report.get("complete")
                else "🟡 Неполные данные: " + str(report.get("error")))
        items = [(e["target"], e["target"] + " • " + ("только SSH" if e["scopes"] == ["ssh"] else "доступ ограничен")) for e in entries]
        try:
            choice = ui.menu("⛔ Заблокированные", text + "\nВыберите адрес для причины, срока и снятия.",
                             items + [("refresh", "Обновить"), ("manual", "Заблокировать вручную")], cancel="Назад")
            if choice == "refresh":
                continue
            if choice == "manual":
                guard_manual_rule_menu(ui)
                continue
            entry = next(e for e in entries if e["target"] == choice)
            in_card = True
            action = ui.menu("Блокировка", guard_block_card_text(entry),
                             [("release", "Разблокировать"), ("events", "Посмотреть обращения")], cancel="Назад")
            if action == "release":
                guard_release_ui(ui, entry["target"])
            else:
                network = ipaddress.ip_network(entry["target"])
                if network.prefixlen != network.max_prefixlen:
                    ui.message("Подсеть", "Для просмотра обращений выберите IP в разделе Происшествия.")
                else:
                    report = guard_command("events", "--address", str(network.network_address), "--limit", "10")
                    guard_show_events(ui, "Обращения", report)
        except Cancelled:
            if not in_card:
                return


def guard_show_events(ui: UI, title: str, report: dict) -> None:
    # Fetch once per screen, not once per request. Historical events do not prove a current ban.
    try:
        blocks = guard_command('blocks', '--history')
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        blocks = {'complete': False, 'entries': []}
    ui.textbox(title, guard_plain_events({**report, 'current_blocks': blocks,
        'blocks_checked_at': datetime.now(timezone.utc).isoformat()}))


def guard_plain_events(report: dict) -> str:
    blocks = report.get('current_blocks') or {}
    networks = []
    for entry in blocks.get('entries') or []:
        try: networks.append((ipaddress.ip_network(entry['target']), entry))
        except (ValueError, KeyError): continue
    lines = [f"Обращений в отчёте: {report.get('total', 0)}",
             'Время запроса — из журнала. Бан сейчас — отдельная проверка.',
             'Проверка банов: ' + guard_event_time(report.get('blocks_checked_at')), '']
    for event in report.get('events') or []:
        address = str(event.get('remote_ip') or 'не сохранён')
        service = {'public-web':'сайт / Lampac', 'panel':'панель', 'subscription':'подписки', 'ssh':'SSH'}.get(event.get('service'), str(event.get('service') or 'не сохранена'))
        lines += ['─' * 28, 'IP отправителя: ' + address,
                  'Запрос: ' + guard_event_time(event.get('timestamp')) + ' • ' + service,
                  str((event.get('observation') or {}).get('title') or 'Обращение к серверу')]
        if event.get('username'): lines.append('Имя входа: ' + event['username'])
        if event.get('path'): lines.append('Путь: ' + str(event.get('http_method') or 'HTTP') + ' ' + event['path'])
        if event.get('http_status'): lines.append('Ответ тогда: HTTP ' + str(event['http_status']))
        sources = [str(row.get('id')) for row in event.get('reputation_matches') or [] if row.get('id')]
        if sources:
            lines.append('Списки при запросе: ' + ', '.join('IPsum: 3+ источника' if x == 'ipsum-level-3' else x for x in sources))
        matching = []
        for row in blocks.get('history') or []:
            try:
                network = ipaddress.ip_network(str(row.get('target') or row.get('cidr') or row.get('remote_ip')), strict=False)
                if ipaddress.ip_address(address) in network:
                    matching.append(row)
            except ValueError:
                continue
        matching.sort(key=lambda row: row.get('timestamp', ''), reverse=True)
        if matching:
            lines.append('ПОСЛЕДНИЕ РЕШЕНИЯ ПО ЭТОМУ IP')
            lines.append(guard_timeline_text(matching[:2], inline=True).rstrip())
        elif blocks.get('history_available'):
            lines.append('Решение: в доступной истории не найдено; причина отсутствия бана неизвестна.')
        else:
            lines.append('Решение: историю получить не удалось.')
        try: current = [entry for network,entry in networks if ipaddress.ip_address(address) in network]
        except ValueError: current = []
        if current:
            for entry in current:
                for source in entry.get('sources') or []:
                    scope = {'ssh':'только SSH', 'web-only':'веб', 'web':'веб', 'all-inbound':'все службы'}.get(source.get('scope'), 'область не подтверждена')
                    until = guard_event_time(source['expires_at']) if source.get('expires_at') else 'навсегда' if source.get('decision') == 'permanent-ban' else 'срок не получен'
                    lines.append('⛔ Сейчас: бан — ' + scope + ' • до ' + until)
                    if source.get('origin') == 'managed-web-rule':
                        lines.append('Назначило правило: ' + guard_rule_name({'id': source.get('rule_id', 'unknown'), 'name': source.get('rule_name')}))
                        if source.get('expiry_pending'): lines.append('⚠️ Срок прошёл; снятие ещё не подтверждено.')
            lines.append('Бан найден в системе; это не доказывает, что он действовал во время запроса.')
        elif blocks.get('complete'):
            lines.append('Сейчас: действующего бана нет.')
        else:
            lines.append('⚠ Сейчас: статус бана не удалось проверить.')
        lines.append('')
    if blocks.get('history_note'): lines.append(blocks['history_note'])
    return '\n'.join(lines)


def guard_simple_incidents_menu(ui: UI) -> None:
    while True:
        report = guard_command("overview")
        incidents = (report.get("incidents") or {}).get("incidents") or []
        entries = (report.get("blocks") or {}).get("entries") or []
        grouped = {}
        for incident in incidents:
            grouped.setdefault(incident["remote_ip"], []).append(incident)
        try:
            address = ui.menu("Происшествия за сутки", "Одна строка — один адрес. Выберите его, чтобы увидеть действия и результат.",
                              [(ip, f"{ip} • {sum(i['events'] for i in values)} событий") for ip, values in grouped.items()]
                              + [("refresh", "Обновить")], cancel="Назад")
        except Cancelled:
            return
        if address == "refresh":
            continue
        matches = [e for e in entries if ipaddress.ip_address(address) in ipaddress.ip_network(e["target"])]
        complete = (report.get("blocks") or {}).get("complete")
        lines = [address, "", "Что произошло:"]
        for incident in grouped[address]:
            lines.append(f"• {incident['title']}: {incident['events']} событий")
        lines.extend(["", "Результат:"])
        if matches:
            lines.extend(guard_block_card_text(e) for e in matches)
        else:
            lines.append("Сейчас активного бана нет." if complete else "Статус блокировки не подтверждён.")
        items = [("events", "Подробности обращений")]
        if any(ipaddress.ip_network(e["target"]).prefixlen == ipaddress.ip_network(e["target"]).max_prefixlen for e in matches):
            items.append(("release", "Разблокировать этот IP"))
        items.append(("block", "Заблокировать вручную"))
        try:
            action = ui.menu("Происшествие", "\n".join(lines), items, cancel="Назад")
        except Cancelled:
            continue
        if action == "release":
            guard_release_ui(ui, address)
        elif action == "block":
            guard_block_target_menu(ui, address, context="Ручной бан закрывает ВСЕ службы для этого IP.", allow_unblock=False)
        else:
            guard_show_events(ui, "Подробности", guard_command("events", "--address", address, "--limit", "10"))


def guard_ssh_port_menu(ui: UI) -> None:
    while True:
        current = guard_command('ssh-port', 'status')
        ports = current.get('configured_ports') or []
        stage = current.get('stage')
        pending = current.get('pending')
        lines = ['SSH слушает: ' + ', '.join(map(str, current.get('listening_ports') or [])),
                 'Guard защищает: ' + ', '.join(map(str, ports)),
                 'Эта сессия подключена к порту: ' + str(current.get('connected_port') or 'неизвестно'), '']
        if pending:
            lines += ['Старый порт закрыт. Подтвердите переход из сессии на порту ' +
                      str(pending['new_port']) + ' в течение 5 минут.',
                      'Если подтверждения не будет, отдельный таймер вернёт оба порта.']
            options = [('confirm', 'Подтвердить смену порта')]
        elif stage:
            lines += ['Оба порта временно открыты.',
                      'Подключитесь по SSH к порту ' + str(stage['new_port']) +
                      ' и запустите dkbox. Затем подтвердите смену порта.',
                      'Нужен один новый вход. Без подтверждения через 5 минут — откат.']
            options = [('confirm', 'Подтвердить смену порта')]
        else:
            lines += ['Выберите свободный TCP-порт от 1024 до 65535.',
                      'Порты ниже 1024 мастер не принимает: они предназначены для системных служб.',
                      'SSH, Guard и Fail2Ban автоматически подхватят выбранный порт.',
                      'Сначала откроется новый порт при сохранении старого.',
                      'После проверки входа старый порт можно закрыть.']
            options = [('stage', 'Выбрать новый порт SSH')]
        try:
            choice = ui.menu('Guard • порт SSH', '\n'.join(lines), options, cancel='Назад')
            if choice == 'stage':
                while True:
                    entered = ui.input('Новый порт SSH', 'Свободный TCP-порт от 1024 до 65535:').strip()
                    if not entered.isascii() or not entered.isdigit() or not 1024 <= int(entered) <= 65535:
                        ui.message('Выберите другой порт', 'Введите число от 1024 до 65535. Настройки не изменены.')
                        continue
                    port = int(entered)
                    try:
                        proposed = guard_command('ssh-port', 'plan', '--port', str(port))
                    except (ValueError, RuntimeError) as error:
                        if 'Выберите другой порт' not in str(error):
                            raise
                        ui.message('Выберите другой порт', str(error))
                        continue
                    break
                ui.textbox('План смены порта', '\n'.join(proposed['changes']) + '\n\n' + proposed['rollback'])
                if not ui.yesno('Открыть новый порт?', 'Старый SSH-порт останется доступным.\n'
                                'После применения войдите по новому порту из другого терминала.'):
                    continue
                result = guard_command('ssh-port', 'stage', '--port', str(port),
                                       '--plan-id', proposed['plan_id'])
                ui.message('Новый порт открыт', result['next'])
            else:
                if not ui.yesno('Подтвердить смену порта?',
                                'Подтверждение доступно из SSH-сессии на новом порту.\n'
                                'Старый порт закроется. Guard и Fail2Ban будут защищать новый.'):
                    continue
                result = guard_command('ssh-port', 'confirm')
                ui.message('Порт SSH изменён', 'Подтверждён порт ' + str(result['ssh_port']) +
                           '. Старый SSH-порт закрыт. Старое правило UFW оставлено для проверки.')
        except Cancelled:
            return
        except (ValueError, RuntimeError) as error:
            ui.message('Порт не изменён', str(error))


def guard_ssh_menu(ui: UI) -> None:
    while True:
        editing = False
        current = guard_command("ssh-protection")
        state = current.get("state")
        if state in {"unknown", "unavailable"}:
            ui.message("Защита SSH", str(current.get("error") or "Fail2Ban не установлен. Откройте диагностику."))
            return
        enabled = state == "on"
        params = {"attempts": current.get("maxretry", 5), "window": current.get("findtime", 900),
                  "duration": current.get("bantime", 3600), "incremental": "yes" if current.get("incremental", True) else "no"}
        summary = "\n".join([
            "Защита SSH: " + ("🟢 включена" if enabled else "⚪ выключена"),
            f"{params['attempts']} ошибок за {guard_duration_label(params['window'])} → бан на {guard_duration_label(params['duration'])}",
            "Повторы: " + ("срок увеличивается, максимум 30 дней" if params['incremental'] == 'yes' else "без усиления"),
            "Закрывается только SSH. VPN и веб-службы этим правилом не блокируются.",
            "",
        ])
        try:
            choice = ui.menu("Настроить защиту", summary, [
                ("port", "Порт SSH • безопасный переход"),
                ("recommended", "Применить рекомендуемые настройки"),
                ("attempts", "Количество ошибок входа"), ("window", "За какое время считать ошибки"),
                ("duration", "Срок первого бана"), ("incremental", "Усиление за повторные атаки"),
                ("toggle", "Включение/выключение • пока недоступно"),
            ], cancel="Назад")
            editing = True
            if choice == "port":
                guard_ssh_port_menu(ui)
                continue
            if choice == "toggle":
                ui.message('Переключение пока недоступно',
                           'Для включения и выключения SSH-правила ещё нужен отдельный '
                           'откат вместе с его действующими банами. Параметры включённого '
                           'правила уже можно менять через проверяемый план.')
                continue
            elif choice == "recommended":
                params = {"attempts": 3, "window": 900, "duration": 86400, "incremental": "yes"}
                enabled = True
            elif choice == "incremental":
                params[choice] = ui.menu("Повторные атаки", "Увеличивать срок после повторного нарушения?",
                                         [("yes", "Да, максимум 30 дней"), ("no", "Нет, одинаковый срок")], cancel="Назад")
            else:
                params[choice] = (int(ui.input('Настройка SSH', 'Число ошибок:', str(params[choice])))
                                  if choice == 'attempts' else guard_duration_input(ui, 'Настройка SSH', params[choice],
                                  86400 if choice == 'window' else 2592000))
            options = ['--enabled', 'yes']
            for key, value in params.items():
                options.extend(['--' + key, str(value)])
            plan = guard_command('ssh-protection', '--action', 'plan', *options)
            if not plan.get('can_apply_safely'):
                ui.message('Изменение недоступно', str(plan.get('limitation') or 'Область SSH-правила не подтверждена.'))
                continue
            ui.textbox('SSH • точные изменения', '\n'.join(plan['changes']) or
                       'Файл настроек уже содержит эти значения.')
            if not ui.yesno('Применить SSH-правило',
                            'Область: только SSH. VPN и сайты не закрываются.\n'
                            'Прежние баны должны сохраниться. При обрыве их '
                            'восстановит отдельный таймер.'):
                continue
            guard_command('ssh-protection', '--action', 'set', *options,
                          '--plan-id', plan['plan_id'])
            ui.message('Сохранено', 'SSH-параметры применены. Прежние баны и правило в ядре проверены.')
        except Cancelled:
            if not editing:
                return
        except (ValueError, RuntimeError) as error:
            ui.message("Не удалось сохранить", str(error))


def guard_simple_sources_menu(ui: UI) -> None:
    while True:
        editing = False
        try:
            choice = ui.menu("Списки и исключения", "Списки сейчас помогают оценивать обращения; целиком в firewall не блокируются.", [
                ("sources", "Источники списков"), ("update", "Обновить списки сейчас"),
                ("exceptions", "Разрешённые адреса"),
            ], cancel="Назад")
            editing = True
            if choice == "sources":
                sources = guard_command("sources").get("sources") or []
                source_id = ui.menu("Источники списков", "Отдельно включайте нужные источники. Сети из них не блокируются автоматически целиком.",
                    [(s['id'], GUARD_SOURCE_LABELS.get(s['id'], s['id']) + (" • включён" if s.get('enabled') else " • выключен")) for s in sources], cancel="Назад")
                source = next(s for s in sources if s['id'] == source_id)
                enabled = bool(source.get("enabled"))
                if ui.yesno("Изменить источник", ("Выключить " if enabled else "Включить ") + GUARD_SOURCE_LABELS.get(source_id, source_id) + "?"):
                    guard_command("set-source", "--id", source_id, "--enabled", "no" if enabled else "yes")
                    ui.message("Источник изменён", "Рабочий набор списков обновлён.")
            elif choice == "update":
                guard_command("update-lists")
                ui.message("Списки обновлены", "Новые данные загружены и проверены.")
            else:
                report = guard_command("exceptions")
                text = "Изменения проходят проверку Guard, SSH и веба. Действующие баны снимаются отдельно.\n\n"
                text += "\n".join(["Разрешён: " + a for a in report.get("editable", [])])
                text += "\n" + "\n".join(["Связь с главной нодой (защищено от удаления): " + a for a in report.get("management", [])])
                action = ui.menu("Разрешённые адреса", text, [("preview", "Проверить план без изменений"),
                    ("add", "Добавить IP"), ("remove", "Удалить IP")], cancel="Назад")
                if action == 'preview':
                    guard_exception_preview_menu(ui)
                    continue
                guard_exception_preview_menu(ui, action)
        except Cancelled:
            if not editing:
                return
        except RuntimeError as error:
            ui.message("Операция не выполнена", str(error))


GUARD_SCOPE_NAMES = {"ssh": "только вход по SSH", "all-inbound": "все службы, включая VPN и сайт",
                     "web-only": "только сайты через Nginx; VPN не закрывается",
                     "unknown": "область не удалось подтвердить"}
GUARD_STATE_NAMES = {"blocked": "⛔ бан числится; действие не испытано", "released": "снят бан", "inactive": "бан не действует",
                     "unconfirmed": "сейчас без бана", "unknown": "состояние неизвестно"}


def guard_security_home(report: dict) -> str:
    blocks = report.get('blocks', {})
    count_prefix = 'не менее ' if report.get('truncated') else ''
    lines = [f"За последние {report.get('hours', 24)} ч.:",
             f"• Пытались войти по SSH: {count_prefix}{report.get('counts', {}).get('ssh', 0)} IP",
             f"• Подозрительные веб-запросы: {count_prefix}{report.get('counts', {}).get('web', 0)} IP",
             "• Новых банов: " + (str(report.get('new_bans', 0)) if report.get('history_complete') else 'история неполная'),
             "⛔ Бан числится в системах: " + (str(blocks.get('total', 0)) if blocks.get('complete') else 'не удалось проверить'), ""]
    names = {'configured': 'правила найдены', 'off': 'выключено',
             'unknown': 'не удалось проверить'}
    for key, title in (('ssh', 'SSH'), ('web', 'Веб')):
        detail = report.get(key) or {}
        lines.append(title + ': ' + names.get(detail.get('state'), 'не удалось проверить'))
        if detail.get('state') == 'unknown' and detail.get('reason'):
            lines.append('  Причина: ' + str(detail['reason']))
    for key, title in (('collector', 'События'), ('audit', 'Проверка системы')):
        detail = report.get(key) or {}
        state = {'fresh': 'данные свежие', 'stale': 'данные устарели',
                 'unknown': 'нет проверки'}.get(detail.get('state'), 'нет проверки')
        lines.append(title + ': ' + state)
    firewall = report.get('firewall') or {}
    lines.append('Firewall: ' + {'local-ok': 'локальные правила проверены',
        'attention': 'найдена проблема', 'unknown': 'не удалось проверить'
    }.get(firewall.get('state'), 'не удалось проверить'))
    external = report.get('external_reachability') or {}
    if external.get('state') in {'recent', 'historical'}:
        age = ' (результат устарел)' if external['state'] == 'historical' else ''
        lines.append('Проверка с другого сервера' + age + ':')
        lines.append('  ' + str(external.get('observer', 'неизвестно')) +
                     ' · ' + guard_event_time(external.get('checked_at')))
        for check in external.get('checks') or []:
            state = {'reachable': 'доступен', 'refused': 'отказ',
                     'timeout': 'нет ответа', 'error': 'ошибка'}.get(check.get('state'), 'неизвестно')
            line = f"  TCP {check.get('port', '?')}: {state}"
            if check.get('tls') == 'verified':
                line += '; TLS-сертификат подтверждён'
            elif check.get('tls') == 'failed':
                line += '; TLS-проверка не прошла'
            lines.append(line)
        lines.append('  Это не проверка VLESS или действия банов.')
    elif external.get('state') == 'unknown':
        lines.append('Проверка портов извне: результат неизвестен')
        if external.get('reason'):
            lines.append('  Причина: ' + str(external['reason']))
    else:
        lines.append('Доступность портов из интернета: не проверена')
    lines.extend(['', 'Проверки действия блокировок:'])
    for key, title, success in (('ssh_runtime', 'SSH-бан', 'kernel-rule'),
                                ('web_runtime', 'Веб-бан', True)):
        check = report.get(key) or {}
        if check.get('state') == 'not-run':
            lines.append(title + ': нет сохранённого результата проверки')
        elif check.get('state') in {'recent', 'historical'}:
            value = check.get('result') or {}
            passed = (value.get('state') == success if key == 'ssh_runtime'
                      else value.get('verified') is True)
            result_label = 'подтверждён' if passed else 'не подтверждён'
            lines.append(title + ': ' + result_label +
                         (' (тест устарел)' if check['state'] == 'historical' else '') +
                         ' · ' + guard_event_time(check.get('checked_at')))
        else:
            lines.append(title + ': результат неизвестен')
    if any((report.get(key) or {}).get('state') == 'not-run' for key in ('ssh_runtime', 'web_runtime')):
        lines.extend(['Это не означает, что защита выключена.',
                      'Запустите проверку SSH или веба в меню ниже.'])
    if report.get('truncated'):
        lines.append('Показана часть событий. Уменьшите период для подробного разбора.')
    lines.append('Данные на ' + guard_event_time(report.get('generated_at')))
    return '\n'.join(lines)


def guard_status_details_menu(ui: UI, report: dict) -> None:
    while True:
        try:
            details = guard_security_home(report)
            if report.get('activity', {}).get('scope') == 'persistent-aggregates':
                activity = report['activity']
                details += ('\n\nИтоги хранятся отдельно от подробных запросов 31 день. '
                            'Точность периода — одна минута.\n'
                            'Контроль сбора начат: ' + guard_event_time(activity.get('coverage_started_at')) +
                            '\nПромежутков без подтверждённого сбора: ' + str(activity.get('gaps', 0)) +
                            '\nРазмер базы итогов: ' + human_size(activity.get('storage_bytes', 0)) +
                            '\nСнятие Fail2Ban не всегда означает истечение срока; эти числа разделены.')
            elif report.get('activity'):
                details += ('\n\nСчётчики рассчитаны по сохранённому журналу. '
                            'Пропущенные или удалённые события в них не входят. '
                            'Отсутствие перерывов в сборе пока не проверяется.\n'
                            'SSH: проверяем правило на сервере, не пробуем вход извне. '
                            'Веб: отправляем местный тестовый запрос от имени заблокированного адреса.')
            choice = ui.menu('Guard • подробное состояние', details, [
                ('ssh', 'Проверить SSH-правило сейчас'),
                ('web', 'Проверить веб-блокировку сейчас'),
                ('refresh', 'Обновить показания')], cancel='Назад')
        except Cancelled:
            return
        if choice == 'ssh':
            guard_run_ssh_test(ui)
        elif choice == 'web':
            guard_run_web_test(ui)
        report = guard_command('security', '--hours', str(report['hours']), '--summary')


def guard_rule_summary(report):
    configured = report.get('configured_rules')
    if configured is None:
        counts=report.get('rule_modes') or {}
        return [f"Правил с блокировкой: {counts.get('block','?')}",
                f"Правил только с записью событий: {counts.get('observe','?')}",
                f"Выключенных правил: {counts.get('off','?')}"]
    visible=guard_visible_rules(configured)
    own=[r for r in visible if r.get('template')]
    base=[r for r in visible if not r.get('template') and r['id']!='web-list-access']
    ssh=sum(r.get('scope')=='ssh' or r['id'].startswith('ssh-') for r in base)
    web=len(base)-ssh
    lines=[f'Основных условий: SSH {ssh} • веб {web}',
           'Блокируют: '+str(sum(r.get('mode')=='block' for r in base))+
           ' • наблюдают: '+str(sum(r.get('mode')=='observe' for r in base))+
           ' • выключены: '+str(sum(r.get('mode')=='off' for r in base))]
    unknown=sum(r.get('mode') not in {'block','observe','off'} for r in visible)
    if unknown: lines.append('Состояние не подтверждено: '+str(unknown))
    access=next((r for r in visible if r['id']=='web-list-access'),None)
    if access: lines.append('Доступ к вебу по спискам: '+{'block':'ограничен','observe':'наблюдение','off':'не ограничен'}.get(access['mode'],'не подтверждён'))
    if own: lines.append('Своих правил: '+str(len(own)))
    retired=sum(bool(r.get('retired')) for r in configured)
    if retired: lines.append('Прежние правила: '+str(retired)+' в архиве; новых банов нет')
    lines.append('Пороги, списки и сроки: «Правила защиты».')
    return lines


def guard_security_compact(report: dict) -> str:
    if 'activity' in report:
        activity = report['activity']
        counts, events = report.get('counts', {}), activity.get('events', {})
        blocks = report.get('blocks') or {}
        rules = report.get('rule_modes') or {}
        scopes = {'ssh': 0, 'web': 0}
        for item in blocks.get('entries', []):
            scopes['ssh'] += 'ssh' in item.get('scopes', [])
            scopes['web'] += any(s in {'web', 'web-only'} for s in item.get('scopes', []))
        if report.get('block_scopes'):
            scopes = report['block_scopes']
        persistent = activity.get('scope') == 'persistent-aggregates'
        lines = [f"Период: {report.get('hours', 24)} ч." + (' • накопленные итоги' if persistent else ' • сохранённый журнал'),
                 'Режим правил: ' + {'enforce': 'блокировка разрешена', 'observe': 'наблюдение'}.get(report.get('global_mode'), 'неизвестен'),
                 *guard_rule_summary(report),
                 '', 'СОБЫТИЯ ЗА ПЕРИОД',
                 f"SSH: {counts.get('ssh', 0)} IP • {events.get('ssh', 0)} записей об ошибках входа",
                 f"Веб: {counts.get('web', 0)} IP • {events.get('web', 0)} вредоносных запросов",
                 '', 'БЛОКИРОВКИ СЕЙЧАС',
                 ('Адресов/сетей: ' + str(blocks.get('total', 0)) if blocks.get('complete') else 'Не удалось получить полный список'),
                 f"Только SSH: {scopes['ssh']} • веб: {scopes['web']}",
                 '', 'ИСТОРИЯ ЗА ПЕРИОД',
                 'Назначений банов за период: ' + (str(report.get('new_bans', 0)) if report.get('history_complete') else 'история неполная'),
                 ]
        if persistent:
            lines += ['Guard: срок бана истёк: ' + str(activity.get('expired_confirmed', 0)),
                      'Fail2ban: записей о снятии: ' + str(activity.get('release_log_records', activity.get('released_unknown', 0))),
                      '  Рядом с остановкой службы: ' + str(activity.get('release_during_stop', 0)),
                      '  С ошибкой исполнителя: ' + str(activity.get('release_executor_errors', 0)),
                      '  Причина не записана: ' + str(activity.get('released_unknown', 0)),
                      'Это история операций, не число снятых сейчас банов.']
            if not activity.get('collection_continuity_verified'):
                lines.append('Итоги только по сохранённым событиям.')
                if activity.get('coverage_started_at'):
                    lines.append('Начало учёта: ' + guard_event_time(activity['coverage_started_at']))
                for gap in activity.get('gap_intervals', []):
                    lines.append('Перерыв сбора: ' + guard_event_time(gap['from']) + ' — ' + guard_event_time(gap['to']))
            if activity.get('gaps'):
                lines.append('Перерывы/ошибки сбора: ' + str(activity['gaps']))
            if not activity.get('fresh', True) or report.get('statistics_error'):
                lines.append('Итоги не обновляются — откройте диагностику.')
        if report.get('cache_stale'):
            lines.append('Сводка задерживается. Показаны прежние данные.')
        elif report.get('refresh_pending'):
            lines.append('Настройки изменены; ждём обновления сборщика.')
        lines += ['', 'ПРОВЕРКИ']
        for key, title in [('ssh_runtime', 'SSH'), ('web_runtime', 'Веб')]:
            check = report.get(key) or {}
            result = check.get('result') or {}
            verdict = ('автопроверка задерживается' if check.get('state') == 'historical' else
                       'правило блокировки действует на сервере' if result.get('state') == 'kernel-rule' else
                       'сайт отказал заблокированному адресу' if result.get('verified') is True else
                       str(result.get('reason') or 'ожидание первой автопроверки'))
            lines.append(title + ': ' + verdict)
        lines.append('Проверяем автоматически каждые 5 минут')
        lines.append('Журнал событий: ' + ('обновляется' if (report.get('collector') or {}).get('state') == 'fresh' else 'давно не обновлялся — нужна проверка'))
        if activity.get('invalid_records'):
            lines.append('Повреждённых записей: ' + str(activity['invalid_records']))
        if not activity.get('journal_present'):
            lines.append('Журнал событий отсутствует — нули не означают отсутствие атак.')
        lines.append('Обновлено: ' + guard_event_time(report.get('generated_at')))
        return '\n'.join(lines)
    """Keep the first screen legible on a narrow SSH terminal."""
    states = {'configured': 'правила найдены', 'off': 'выключено',
              'unknown': 'не проверено'}
    ssh = states.get((report.get('ssh') or {}).get('state'), 'не проверено')
    web = states.get((report.get('web') or {}).get('state'), 'не проверено')
    blocks = report.get('blocks') or {}
    active = str(blocks.get('total', 0)) if blocks.get('complete') else '?'
    prefix = 'не менее ' if report.get('truncated') else ''
    counts = report.get('counts') or {}
    stale = [name for key, name in (('collector', 'события'), ('audit', 'проверка'))
             if (report.get(key) or {}).get('state') != 'fresh']
    attention = [name for key, name in (('ssh', 'SSH'), ('web', 'веб'))
                 if (report.get(key) or {}).get('state') in {'unknown', 'off'}]
    lines = [f"Период: {report.get('hours', 24)} ч.",
             f"SSH: {ssh}", f"Веб: {web}",
             f"Баны сейчас: {active}",
             'Новых банов за период: ' +
             (str(report.get('new_bans', 0)) if report.get('history_complete') else 'история неполная'),
             f"SSH-события: {prefix}{counts.get('ssh', 0)} IP",
             f"Веб-события: {prefix}{counts.get('web', 0)} IP"]
    if stale:
        lines.append('Данные требуют обновления: ' + ', '.join(stale))
    elif attention:
        lines.append('Нужна проверка: ' + ', '.join(attention))
    else:
        lines.append('Сбор событий и проверка системы свежие')
    external_state = (report.get('external_reachability') or {}).get('state')
    lines.append({'recent': 'Порты извне проверены; см. подробности',
                  'historical': 'Проверка портов извне устарела'}.get(
                      external_state, 'Доступность из интернета не проверена'))
    lines.append('Состояние на ' + guard_event_time(report.get('generated_at')))
    return '\n'.join(lines)


def guard_live_overview(ui: UI, hours: int, interval: int = 300) -> None:
    """Refresh one bounded overview screen until Enter is pressed."""
    if os.name != 'posix' or not ui.ansi or not sys.stdin.isatty():
        ui.message('Guard • автообновление',
                   'Автообновление доступно в интерактивном SSH-терминале с ANSI. '
                   'Здесь используйте пункт «Обновить состояние».')
        return
    try:
        while True:
            try:
                report = guard_command('security', '--hours', str(hours), '--summary')
                content = guard_security_compact(report)
            except RuntimeError as error:
                content = 'Не удалось обновить данные: ' + str(error)
            sys.stdout.write('\033[2J\033[H')
            ui._plain_heading('Guard • автообновление', content)
            print(f'\nОбновление каждые {interval} сек. Enter — назад.')
            sys.stdout.flush()
            ready, _, _ = select.select([sys.stdin], [], [], interval)
            if ready:
                sys.stdin.readline()
                return
    except KeyboardInterrupt:
        raise


def guard_home_summary(report):
    """Keep the detailed overview; add actual rules in plain language."""
    body = guard_security_compact(report)
    # Executor operation counts belong in details, not the main dashboard.
    body = '\n'.join(line for line in body.splitlines() if not line.startswith((
        'Fail2ban: записей о снятии:', '  Рядом с остановкой службы:',
        '  С ошибкой исполнителя:', '  Причина не записана:',
        'Это история операций, не число снятых сейчас банов.')))
    errors = (report.get('activity') or {}).get('release_executor_errors', 0)
    if errors:
        body = body.replace('ИСТОРИЯ ЗА ПЕРИОД', 'ИСТОРИЯ ЗА ПЕРИОД\n⚠ В журнале есть ошибки снятия банов: ' + str(errors) + '. См. подробное состояние.')
    rules = report.get('configured_rules') or []
    if not rules:
        return body + '\n\n📐 ДЕЙСТВУЮЩИЕ ПРАВИЛА\nУсловия ещё не получены — обновите сводку.'
    lines = ['📐 ДЕЙСТВУЮЩИЕ ПРАВИЛА']
    selected = [('ssh-login-failure', 'SSH: ошибки входа'),
                ('web-probe', 'Веб: поиск служебных файлов'),
                ('ssh-threat-slow', 'SSH: IP в списке угроз'),
                ('web-threat', 'Веб: IP в списке угроз'),
                ('web-list-access', 'Веб: любой запрос + список угроз'),
                ('ssh-failures-day', 'SSH: медленный подбор'),
                ('web-slow-day', 'Веб: медленное сканирование')]
    indexed = {r['id']: r for r in rules}
    for key, title in selected:
        r = indexed.get(key)
        if not r: continue
        mode = r.get('mode')
        action = ('бан на ' + guard_duration_label(r['seconds']) if mode == 'block' and (report.get('global_mode') == 'enforce' or r.get('executor') == 'fail2ban')
                  else 'выключено' if mode == 'off' else 'только наблюдение' if report.get('global_mode') == 'observe' or mode == 'observe' else 'режим не подтверждён')
        event = 'Ошибок входа' if key.startswith('ssh-') else 'Обращений' if key == 'web-list-access' else 'Вредных запросов'
        lines += [title, f"  {event}: {r['events']} за {guard_duration_label(r['window_seconds'])} → {action}"]
    repeats = {tuple(r.get('repeat_seconds') or []) for r in rules if r.get('mode') == 'block'}
    if len(repeats) == 1 and next(iter(repeats)):
        lines.append('Повторные нарушения: ' + ' → '.join(guard_duration_label(v) for v in next(iter(repeats))))
    lines += ['Область правил: только SSH / только веб. Это не проверка доступности VPN.',
              'Все правила и условия: пункт «Настроить правила».']
    marker = '\nПРОВЕРКИ'
    return body.replace(marker, '\n\n' + '\n'.join(lines) + marker, 1) if marker in body else body + '\n\n' + '\n'.join(lines)


def guard_dashboard_menu(ui, report, hours, items, interval=300):
    """Refresh in place without losing typed digits, period or navigation."""
    title = '🛡️ Guard • защита сервера'
    if os.name != 'posix' or not getattr(ui, 'plain', False) or not getattr(ui, 'ansi', False) or not sys.stdin.isatty():
        return ui.menu(title, guard_home_summary(report), items, cancel='Назад'), report
    import codecs
    import termios
    import tty
    fd = sys.stdin.fileno()
    previous = termios.tcgetattr(fd)
    decoder = codecs.getincrementaldecoder('utf-8')('replace')
    answer = ''
    due = time.monotonic() + interval
    redraw = True
    try:
        tty.setcbreak(fd)
        while True:
            if redraw:
                sys.stdout.write('\033[2J\033[H')
                ui._plain_heading(title, guard_home_summary(report))
                ui._menu_rows(items)
                ui._navigation()
                print(ui._paint('0;37', f'Обновление: {interval // 60} мин.' if interval >= 60 else f'Обновление: {interval} сек.'))
                sys.stdout.write(ui._paint('1;33', 'Выберите номер: ') + answer)
                sys.stdout.flush()
                redraw = False
            ready, _, _ = select.select([fd], [], [], max(0, due-time.monotonic()))
            if not ready:
                try:
                    report = guard_command('security','--hours',str(hours),'--summary')
                except RuntimeError:
                    report = {**report, 'cache_stale': True}
                due = time.monotonic()+interval
                redraw = True
                continue
            data = os.read(fd,128)
            if not data:
                raise Cancelled
            for char in decoder.decode(data):
                if char in ('\r','\n'):
                    command = navigation_command(answer)
                    if answer == '0' or command == 'back': raise Cancelled
                    if command == 'menu': raise MainMenu
                    if answer.isdigit() and 1 <= int(answer) <= len(items):
                        return items[int(answer)-1][0], report
                    answer = ''
                    redraw = True
                elif char in ('\x7f','\b'):
                    answer = answer[:-1]
                    redraw = True
                elif char.isprintable() and len(answer)<32:
                    answer += char
                    sys.stdout.write(char)
                    sys.stdout.flush()
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,previous)
        print()


def guard_timeline_text(rows: list[dict], *, inline: bool = False) -> str:
    titles = {'manual-owner-release': 'Оператор снял одно основание веб-бана', 'release-rolled-back': 'Снятие веб-бана отменено откатом', 'owner-expired': 'Истёк срок записи одного веб-правила', 'ban': 'Назначен бан', 'restore': 'Бан восстановлен после запуска',
              'unban': 'Fail2ban записал операцию снятия бана',
              'release-everywhere': 'Запрошено ручное снятие во всех системах',
              'temporary-ban': 'Временная блокировка', 'permanent-ban': 'Постоянная блокировка'}
    lines = []
    for row in rows:
        lines += [guard_event_time(row.get('timestamp')) + ' • ' + str(row.get('target') or row.get('remote_ip') or ''),
                  titles.get(row.get('decision'), str(row.get('decision') or 'Изменение настройки'))]
        if row.get('self_test') or str(row.get('rule_name') or '').startswith('Test release '):
            lines.append('🧪 Проверочная операция на зарезервированном адресе; это не атака.')
        if row.get('decision') in {'manual-owner-release','owner-expired'}:
            lines.append('Правило: ' + guard_rule_name({'id': row.get('rule_id', 'unknown')}))
            lines.append('Другие блокировки этого IP сохраняются.' if row.get('remaining_blocked') else 'Веб-блокировок в карте Nginx больше нет.')
            if row.get('enforcement') == 'on-next-start': lines.append('Сервер останавливался: применение при следующем запуске ещё не проверено.')
        if row.get('origin') == 'fail2ban':
            lines.append('Fail2Ban • ' + ('SSH' if row.get('module') == 'sshd' else
                         'веб-сканеры' if row.get('module') == 'dkbox-nginx-scanner' else str(row.get('module'))))
        if row.get('decision') == 'unban':
            lines.append({'executor-error': 'Результат: исполнитель сообщил об ошибке снятия.',
                          'service-stop': 'Контекст: запись рядом с остановкой Fail2ban; успех отдельно не подтверждён.'}.get(
                          row.get('release_context'), 'Причина и результат снятия в этой записи не подтверждены.'))
        reason = row.get('reason') or row.get('rule_id')
        reasons = {
            'operator-owner-release': 'Оператор снял только выбранное основание',
            'release-failed-restored': 'Операция не завершилась; прежние основания восстановлены',
            'expired-owner': 'Истёк заданный срок этого правила',
            'ssh-threat-slow': 'Повторные неудачные входы SSH с IP из списка угроз',
            'ssh-threat-day': 'Неудачные входы SSH в течение суток с IP из списка угроз',
            'ssh-failures-day': 'Повторные неудачные входы SSH за сутки',
            'ssh-usernames-day': 'Перебор разных имён SSH за сутки',
            'ssh-usernames-threat': 'Перебор имён SSH за сутки с IP из списка угроз',
            'ssh-usernames-fast': 'Быстрый перебор разных имён SSH',
            'ssh-usernames-fast-threat': 'Быстрый перебор разных имён SSH с IP из списка угроз',
            'web-scanner-fast': 'Быстрое сканирование веба: подтверждённые вредоносные запросы',
            'web-slow-day': 'Медленные вредоносные веб-запросы за сутки',
            'web-threat-day': 'Вредоносные веб-запросы за сутки с IP из списка угроз',
            'ssh-login-failure': 'Превышен порог неудачных входов SSH',
            'ssh-usernames': 'Перебор разных имён пользователей SSH',
            'web-threat': 'Вредоносные веб-запросы с IP из списка угроз',
            'web-probe': 'Поиск служебных файлов',
            'exchange-probe': 'Поиск служебных путей Exchange',
            'exploit-attempt': 'Запросы с признаками эксплуатации уязвимостей',
            'web-probe': 'Поиск служебных файлов и уязвимых панелей',
            'exchange-probe': 'Поиск служебных страниц Microsoft Exchange',
            'exploit-attempt': 'Запрос с признаками эксплуатации уязвимости',
            'web-list-access': 'Обращение к веб-сайту с IP из списка угроз',
            'manual-action': 'Ручное решение администратора',
            'operator-menu': 'Ручная блокировка через меню',
            'operator-release': 'Снято администратором',
        }
        if reason:
            lines.append('Почему: ' + (row.get('rule_name') or reasons.get(reason, str(reason))))
        if row.get('events') is not None:
            lines.append('Зафиксировано: ' + str(row['events']) + ' событий' +
                         (' за ' + guard_duration_label(row['window_seconds']) if row.get('window_seconds') else
                          ' (период в этой записи не сохранён)'))
        if row.get('reputation_sources'):
            lines.append('Списки угроз: ' + ', '.join(row['reputation_sources']))
        elif reason in {'ssh-threat-slow', 'ssh-threat-day', 'ssh-usernames-threat', 'ssh-usernames-fast-threat', 'web-threat', 'web-threat-day'}:
            lines.append('Совпадение со списком — условие этого правила; название источника в записи не сохранено.')
        scope = row.get('scope') or ('ssh' if str(reason).startswith('ssh-') or row.get('module') == 'sshd' else
                                      'web-only' if row.get('module') == 'dkbox-nginx-scanner' else 'unknown')
        lines.append('Что ограничено: ' + GUARD_SCOPE_NAMES.get(scope, 'область в записи не указана'))
        if row.get('ports'):
            lines.append('Порты: ' + ', '.join(map(str, row['ports'])))
        if row.get('origin') in {'managed-rule','managed-web-rule'}:
            lines.append('Кто назначил: Guard автоматически')
        if row.get('duration_seconds'):
            lines.append('Срок бана: ' + guard_duration_label(row['duration_seconds']))
        if row.get('repeat_number'):
            lines.append('Нарушение за период учёта: №' + str(row['repeat_number']))
        if row.get('expires_at'):
            lines.append('Срок до: ' + guard_event_time(row['expires_at']))
        if not inline:
            lines.append('Это запись истории. Текущий статус смотрите в разделе «Блокировки».')
        if row.get('result') is not None and isinstance(row['result'], dict):
            lines.append('Снятие подтверждено' if row['result'].get('released') else 'Снятие полностью не подтверждено')
        lines.append('')
    return '\n'.join(lines) or 'В доступном журнале записей нет.'


def guard_timeline_menu(ui: UI, report: dict) -> None:
    """Browse decisions without dumping the whole history into a phone terminal."""
    rows = report.get('history') or []
    if not rows:
        ui.message('События и решения', 'В доступной истории записей нет.\n' +
                   str(report.get('history_note') or ''))
        return
    page = 0
    short = {'ban': 'бан', 'restore': 'восстановлен', 'unban': 'операция снятия',
             'release-everywhere': 'снят', 'temporary-ban': 'временный бан',
             'permanent-ban': 'постоянный бан'}
    while True:
        shown = rows[page * 7:(page + 1) * 7]
        items = []
        for index, row in enumerate(shown, start=page * 7):
            target = str(row.get('target') or row.get('remote_ip') or 'адрес не указан')
            action = short.get(row.get('decision'), 'решение')
            service = 'SSH' if row.get('scope') == 'ssh' or row.get('module') == 'sshd' or str(row.get('reason', '')).startswith('ssh-') else 'веб' if row.get('scope') in {'web', 'web-only'} or row.get('module') == 'dkbox-nginx-scanner' else 'доступ'
            owner = 'Fail2Ban' if row.get('origin') == 'fail2ban' else 'Guard'
            items.append((str(index), target + ' • ' + service + ' • ' + action + ' • ' + owner))
        if page:
            items.append(('prev', '← Предыдущие записи'))
        if (page + 1) * 7 < len(rows):
            items.append(('next', 'Следующие записи →'))
        items.append(('refresh', 'Обновить историю'))
        summary = (f'Записей: {len(rows)} • страница {page + 1} из {(len(rows) + 6) // 7}.\n'
                   'Новые решения показаны первыми. Guard и Fail2Ban ведут отдельные записи об одном IP.')
        if not report.get('history_complete', True):
            summary += '\nИстория неполная: ' + str(report.get('history_note') or 'часть источников недоступна')
        try:
            choice = ui.menu('События и решения', summary, items, cancel='Назад')
        except Cancelled:
            return
        if choice == 'prev':
            page -= 1
        elif choice == 'next':
            page += 1
        elif choice == 'refresh':
            report = guard_command('security', '--hours', str(report.get('hours', 24)))
            rows = report.get('history') or []
            if not rows:
                ui.message('События и решения', 'В доступной истории записей нет.')
                return
            page = min(page, max(0, (len(rows) - 1) // 7))
        else:
            ui.textbox('Решение', guard_timeline_text([rows[int(choice)]]))


def guard_security_card(case: dict) -> str:
    lines = [case['address'], GUARD_STATE_NAMES.get(case['state'], case['state']), '', 'ЧТО ПРОИСХОДИЛО']
    grouped = {}
    for incident in case.get('incidents', []):
        title = incident.get('title', 'Обращение')
        grouped[title] = grouped.get(title, 0) + incident.get('events', 0)
    lines += [f"• {title}: {count}" for title, count in grouped.items()]
    if not grouped:
        lines.append('Запросов в выбранном периоде не найдено; есть сведения о блокировке.')
    if case.get('last_seen'):
        lines.append('Последнее обращение: ' + guard_event_time(case['last_seen']))
    if 'ssh' in case.get('groups', []):
        lines.append(f"SSH: {case.get('ssh_failures_seen', '?')} ошибок за выбранный период; "
                     f"максимум {case.get('ssh_peak_in_window', '?')} за {case.get('ssh_window_minutes', 15)} мин.")
        if case.get('ssh_threshold') and case.get('ssh_count_complete'):
            lines.append(f"Порог Fail2Ban: {case['ssh_threshold']} ошибок за {case['ssh_window_minutes']} мин.")
            if not case.get('blocks') and case.get('ssh_peak_in_window', 0) < case['ssh_threshold']:
                lines.append('Порог в доступных событиях не достигнут; сумма за сутки не служит порогом.')
        elif not case.get('ssh_count_complete'):
            lines.append('Часть старых событий недоступна: максимум за окно может быть неполным.')
    sources = case.get('current_lists') or []
    lines.append('В списках сейчас: ' + (', '.join(sources) if sources else 'не найден'))
    lines.append('Историческая отметка: ' + (', '.join(case['reputation_sources']) if case.get('reputation_sources')
                                             else 'нет'))
    lines.append('Реакция зависит от включённых правил. Решения и действующие баны показаны ниже.')
    lines += ['', 'ЧТО СДЕЛАЛА ЗАЩИТА', case['explanation']]
    for block in case.get('blocks', []):
        lines.append(guard_block_card_text(block))
    if case.get('history'):
        lines += ['Последнее решение:', guard_timeline_text(case['history'][-1:])]
    lines += ['', 'Полная история и запросы доступны ниже.']
    return '\n'.join(lines)


def guard_case_menu(ui: UI, address: str, report: dict) -> dict:
    while True:
        case = next((c for c in report['cases'] if c['address'] == address), None)
        if case is None:
            ui.message('Адрес', 'За выбранный период сведений об адресе нет.')
            return report
        try:
            action = ui.menu('Guard • карточка адреса', guard_security_card(case), [
                ('events', 'Запросы и доказательства'), ('history', 'История блокировок'),
                ('ban', 'Заблокировать / изменить срок'), ('release', 'Снять все блокировки адреса'),
                ('rules', 'Настроить реакцию защиты'), ('refresh', 'Обновить карточку')], cancel='К списку')
            if action == 'events':
                result = guard_command('events', '--hours', str(report['hours']), '--address', address, '--limit', '100')
                guard_show_events(ui, 'Запросы • ' + address, result)
            elif action == 'history':
                ui.textbox('История • ' + address, guard_timeline_text(case['history']) + '\n' + report['history_note'])
            elif action == 'ban':
                guard_block_target_menu(ui, address, context='Ручной бан закроет этому IP ВСЕ службы, включая VPN, Lampac и подписки.', allow_unblock=False)
            elif action == 'release':
                guard_release_ui(ui, address)
            elif action == 'rules':
                guard_security_settings(ui)
            if action in {'ban', 'release', 'rules', 'refresh'}:
                report = guard_command('security', '--hours', str(report['hours']))
        except Cancelled:
            return report


def guard_case_list(ui: UI, report: dict, group: str = 'all') -> None:
    page = 0
    while True:
        cases = report['cases']
        if group == 'attention':
            cases = [c for c in cases if c['state'] in {'unknown', 'inactive', 'unconfirmed'} and c['incidents']]
        elif group == 'blocked':
            cases = [c for c in cases if c['blocks']]
        elif group in {'ssh', 'web'}:
            cases = [c for c in cases if group in c['groups']]
        page = min(page, max(0, (len(cases)-1)//8))
        shown = cases[page*8:page*8+8]
        items = [(c['address'], c['address'] + ' • ' + GUARD_STATE_NAMES[c['state']]) for c in shown]
        if page:
            items.append(('prev', 'Предыдущая страница'))
        if (page+1)*8 < len(cases):
            items.append(('next', 'Следующая страница'))
        items += [('bulk', 'Действие над выбранными IP'), ('refresh', 'Обновить список')]
        if group == 'blocked':
            items.append(('netblocks', 'Все правила, включая баны подсетей'))
        try:
            choice = ui.menu('Guard • адреса', f"Найдено: {len(cases)} • Страница {page+1}\nВыберите IP: действия, история и текущий бан в одной карточке.", items, cancel='Назад')
            if choice == 'prev': page -= 1
            elif choice == 'next': page += 1
            elif choice == 'refresh': report = guard_command('security', '--hours', str(report['hours']))
            elif choice == 'bulk': guard_selected_actions(ui, shown)
            elif choice == 'netblocks': guard_all_blocks_menu(ui)
            else:
                report = guard_case_menu(ui, choice, report)
        except Cancelled:
            return


def guard_selected_actions(ui: UI, cases: list[dict]) -> None:
    if not cases:
        ui.message('Нет адресов', 'На этой странице нет адресов для выбора.')
        return
    lines = [f"{i+1}. {c['address']}" for i, c in enumerate(cases)]
    raw = ui.input('Выберите адреса', '\n'.join(lines) + '\nНомера через пробел, например 1 3.').strip()
    if not re.fullmatch(r'\d+(?: +\d+)*', raw):
        ui.message('Выбор не принят', 'Укажите номера через пробел.')
        return
    indexes = sorted({int(n)-1 for n in raw.split()})
    if any(i < 0 or i >= len(cases) for i in indexes):
        ui.message('Выбор не принят', 'Одного из номеров нет на странице.')
        return
    targets = [cases[i]['address'] for i in indexes]
    action = ui.menu('Общее действие', '\n'.join(targets),
                     [('release', 'Снять блокировки')] + [(k, 'Бан: ' + v[1]) for k, v in GUARD_BAN_DURATIONS.items()], cancel='Отмена')
    if action == 'release':
        for target in targets:
            guard_release_ui(ui, target)
        return
    if not ui.yesno('Применить к выбранным IP', '\n'.join(targets) + '\nБан затронет ВСЕ службы этих IP, включая VPN. Продолжить?'):
        return
    results = []
    for target in targets:
        try:
            value = guard_command('ban', '--target', target, '--seconds', str(GUARD_BAN_DURATIONS[action][0]), '--reason', 'operator-selected-addresses')
            ok = bool(value.get('updated'))
            results.append(target + (' • выполнено' if ok else ' • снятие не подтверждено'))
        except RuntimeError as error:
            results.append(target + ' • ошибка: ' + str(error))
    ui.textbox('Результат по каждому адресу', '\n'.join(results))


def guard_web_settings(ui: UI) -> None:
    while True:
        state = guard_command('web-protection')
        if state.get('state') in {'unknown', 'unavailable'}:
            ui.message('Веб-защита', state.get('error') or 'Исполнитель не установлен.')
            return
        enabled = state.get('state') == 'on'
        params = {'attempts': state.get('maxretry', 4), 'window': state.get('findtime', 600),
                  'duration': state.get('bantime', 21600), 'incremental': 'yes' if state.get('incremental') else 'no'}
        try:
            choice = ui.menu('Веб-сканеры • настройки',
                ('🟢 Веб-блокировки Fail2ban включены' if enabled else '⚪ Веб-блокировки Fail2ban выключены') +
                f"\n{params['attempts']} совпадений с фильтром за {guard_duration_label(params['window'])}\nПервый срок: {guard_duration_label(params['duration'])}\n" +
                'Область: ' + GUARD_SCOPE_NAMES.get(state.get('scope'), 'не подтверждена') +
                '\nЭто общий исполнитель веб-банов. Выключение остановит ВСЕ веб-баны Guard и снимет действующие. SSH остаётся включён.\nЗапреты опасных URL в Nginx сохраняются.',
                [('recommended', '🛡️ Применить: 3 вредных запроса за 15 мин → бан на сутки'),
                 ('attempts', '🔢 Порог вредных запросов'), ('window', '⏱️ За какой период считать'), ('duration', '📅 Срок первого бана'),
                 ('incremental', '📈 Усиление за повторы'), ('toggle', '⛔ Отключить веб-блокировки Fail2ban и снять его баны' if enabled else '✅ Включить веб-блокировки Fail2ban')], cancel='Назад')
        except Cancelled:
            return
        try:
            if choice == 'toggle': enabled = not enabled
            elif choice == 'recommended':
                enabled = True
                params = {'attempts': 3, 'window': 900, 'duration': 86400, 'incremental': 'yes'}
            elif choice == 'incremental':
                params[choice] = ui.menu('Повторы', 'Увеличивать срок, максимум до 30 дней?', [('yes', 'Да'), ('no', 'Нет')], cancel='Назад')
            else:
                scale = 1 if choice == 'attempts' else 60
                params[choice] = (int(ui.input('Параметр', 'Количество:', str(params[choice])))
                                  if scale == 1 else guard_duration_input(ui, 'Настройка веб-защиты', params[choice],
                                  86400 if choice == 'window' else 2592000))
            options = ['--enabled', 'yes' if enabled else 'no']
            for key, value in params.items(): options += ['--'+key, str(value)]
            plan = guard_command('web-protection', '--action', 'plan', *options)
            if not plan.get('can_apply_safely'):
                ui.message('Изменение недоступно', 'Область веб-правила не подтверждена.\n' +
                           'Проверьте действие правила в диагностике.')
                continue
            ui.textbox('Веб-защита • точные изменения', '\n'.join(plan['changes']) or
                       'Файл настроек уже содержит эти значения.')
            impact = ('Область: только сайты через Nginx. VPN не закрывается.\n' +
                      ('Действующие веб-баны должны сохраниться.\n' if enabled else
                       'Веб-банов сейчас: ' + str((plan.get('before') or {}).get('active_bans', '?')) +
                       '. При выключении они будут сняты.\n') +
                      'При обрыве прежние настройки восстановит отдельный таймер.')
            if not ui.yesno('Применить веб-правило', impact):
                continue
            guard_command('web-protection', '--action', 'set', *options,
                          '--plan-id', plan['plan_id'])
            ui.message('Сохранено', 'Настройка применена и проверена.')
        except Cancelled:
            continue
        except (ValueError, RuntimeError) as error:
            ui.message('Не удалось применить', str(error))


def guard_security_settings(ui: UI) -> None:
    while True:
        try:
            choice = ui.menu('Guard • правила и исключения',
                'Настраивайте защиту отдельно. Перед изменением показано, какой доступ затронет бан.',
                [('rules', 'Настроить правила • условия, пороги и сроки'),
                 ('ssh', 'SSH • пороги, сроки и повторы'), ('web', 'Веб-сканеры • пороги, сроки и повторы'),
                 ('lists', 'Списки репутации и разрешённые IP'), ('manual', 'Ручное правило для IP / подсети'),
                 ('storage', 'Хранение истории и автоочистка')], cancel='Назад')
            if choice == 'rules': guard_rules_menu(ui)
            elif choice == 'ssh': guard_ssh_menu(ui)
            elif choice == 'web': guard_web_settings(ui)
            elif choice == 'lists': guard_simple_sources_menu(ui)
            elif choice == 'manual': guard_manual_rule_menu(ui)
            else: guard_retention_menu(ui)
        except Cancelled:
            return


def guard_offender_text(item: dict) -> str:
    return '\n'.join([
        item['remote_ip'],
        'Службы: ' + ', '.join('SSH' if v == 'ssh' else 'веб' for v in item['services']),
        'Срабатываний правил: ' + str(item['decisions']),
        'Первое: ' + guard_event_time(item['first_seen']),
        'Последнее: ' + guard_event_time(item['last_seen']),
        'Правила: ' + '; '.join(GUARD_RULE_NAMES.get(v, v) for v in item['rules']),
        'Внешние списки в событиях: ' + (', '.join(item['reputation_sources']) or 'отметок нет'),
        'Это история оснований. Действующий бан здесь не проверен.',
        'Запись в локальном списке сама не блокирует адрес.'])


def guard_offenders_menu(ui: UI) -> None:
    page = 1
    while True:
        report = guard_command('offenders', '--page', str(page), '--limit', '7')
        page = report['page']
        items = report['items']
        choices = [(v['remote_ip'], v['remote_ip'] + ' • ' +
                    '/'.join('SSH' if x == 'ssh' else 'веб' for x in v['services']) +
                    ' • срабатываний: ' + str(v['decisions'])) for v in items]
        if page > 1: choices.append(('prev', 'Предыдущая страница'))
        if page < report['pages']: choices.append(('next', 'Следующая страница'))
        choices.append(('refresh', 'Обновить локальный список'))
        try:
            choice = ui.menu('Локальный список нарушителей',
                f"Адресов: {report['total']} • страница {page} из {report['pages']}\n"
                'Здесь адреса, по которым правила назначали блокировку.\n'
                'Хранение: 30 дней, до 5000 адресов.\n'
                'Данные: ' + guard_event_time(report.get('updated_at')),
                choices, cancel='Назад')
            if choice == 'prev': page -= 1; continue
            if choice == 'next': page += 1; continue
            if choice == 'refresh': guard_command('offenders', '--action', 'refresh'); continue
            item = next(v for v in items if v['remote_ip'] == choice)
            try:
                action = ui.menu('Локальная запись', guard_offender_text(item), [
                    ('evidence', 'Причины и пороги'), ('status', 'Проверить блокировку и открыть управление'),
                    ('forget', 'Убрать запись из локального списка')], cancel='К списку')
            except Cancelled:
                continue
            if action == 'evidence':
                lines = []
                for event in item['evidence']:
                    lines.extend([guard_event_time(event['timestamp']) + ' • ' + GUARD_RULE_NAMES.get(event['rule'], event['rule']),
                        'Событий: ' + str(event.get('events') if event.get('events') is not None else 'не сохранено') +
                        ' за ' + (guard_duration_label(event['window_seconds']) if event.get('window_seconds') else 'не сохранено'),
                        'Результат по истории: ' + ('команда передана Fail2Ban; применение отдельно не подтверждено'
                            if event['decision'] == 'ban-requested' else 'правило блокировки было применено'), ''])
                ui.textbox('Последние основания (до 10)', '\n'.join(lines))
            elif action == 'status':
                guard_case_menu(ui, choice, guard_command('security', '--hours', '720'))
            elif action == 'forget' and ui.yesno('Убрать запись?',
                    choice + '\nБан не снимается. Новое нарушение добавит адрес снова.'):
                guard_command('offenders', '--action', 'forget', '--ip', choice)
        except Cancelled:
            return


def guard_groups_menu(ui: UI, hours: int) -> None:
    while True:
        try:
            group = ui.menu('События по группам', 'Один IP может встречаться в нескольких группах.',
                [('ssh', 'Попытки входа SSH'), ('web', 'Запросы веб-сканеров'), ('all', 'Все адреса'),
                 ('networks', 'Подсети и общие действия'), ('reputation', 'Обращения IP из внешних списков')], cancel='Назад')
        except Cancelled:
            return
        try:
            if group == 'networks':
                guard_networks_menu(ui)
            elif group == 'reputation':
                guard_show_events(ui, 'Обращения IP из списков угроз', guard_command(
                    'events', '--hours', str(hours), '--classification', 'reputation', '--limit', '50'))
            else:
                guard_case_list(ui, guard_command('security', '--hours', str(hours)), group)
        except Cancelled:
            continue


def guard_menu(ui: UI) -> None:
    hours = 24
    while True:
        try:
            ui.status('Guard', 'Обновляю события и блокировки…')
            report = guard_command('security', '--hours', str(hours), '--summary')
            choice, report = guard_dashboard_menu(ui, report, hours, [
                ('overview', 'Подробное состояние'),
                ('groups', 'Угрозы • SSH и веб'),
                ('blocked', 'Блокировки'),
                ('history', 'События и решения'),
                ('offenders', '📝 Локальный список нарушителей'),
                ('sources', '🌐 Внешние списки • обновление'),
                ('settings', 'Политики и настройки'),
                ('rules', 'Настроить правила • условия и сроки'),
                ('diagnostics', 'Диагностика'),
                ('live', 'Автообновление сводки'),
                ('refresh', 'Обновить состояние'),
                ('period', 'Период статистики')]
                + ([('nodes', '🛡️ Guard • ноды')]
                   if STATE.is_file() and NODE_JOB_MANAGER.is_file()
                   and load(STATE).get('role') == 'primary' else []))
        except Cancelled:
            return
        except RuntimeError as error:
            ui.message('Нет свежих данных', str(error))
            return
        try:
            if choice == 'overview':
                guard_status_details_menu(ui, report)
            elif choice == 'blocked':
                guard_case_list(ui, guard_command('security', '--hours', str(hours)), choice)
            elif choice == 'groups':
                guard_groups_menu(ui, hours)
            elif choice == 'history':
                report = guard_command('security', '--hours', str(hours))
                guard_timeline_menu(ui, report)
            elif choice == 'offenders': guard_offenders_menu(ui)
            elif choice == 'sources': guard_sources_hub_menu(ui)
            elif choice == 'settings': guard_security_settings(ui)
            elif choice == 'rules': guard_rules_menu(ui)
            elif choice == 'diagnostics': guard_diagnostics_menu(ui)
            elif choice == 'live': guard_live_overview(ui, hours)
            elif choice == 'nodes': guard_nodes_menu(ui)
            elif choice == 'period':
                hours = int(ui.menu('Период', 'Подробные запросы: до 7 дней. Итоги: 31 день. Перерывы сбора указаны в подробностях.',
                                   [('1', 'Час'), ('24', 'Сутки'), ('168', '7 дней'), ('720', '30 дней')], cancel='Назад'))
        except Cancelled:
            continue
        except RuntimeError as error:
            ui.message('Операция не выполнена', str(error))


def guard_legacy_menu(ui: UI) -> None:
    while True:
        try:
            report = guard_command("overview")
            blocks = report.get("blocks") or {}
            count = str(blocks.get("total", 0)) if blocks.get("complete") else "?"
            choice = ui.menu("🛡️ Guard • защита сервера", guard_home_text(report), [
                ("incidents", "Что происходило за сутки"),
                ("blocks", "Заблокированные • " + count),
                ("ssh", "Настроить защиту SSH"),
                ("sources", "Списки и разрешённые адреса"),
                ("more", "История и диагностика"), ("refresh", "Обновить состояние"),
            ], cancel="Назад")
            if choice == "incidents":
                guard_simple_incidents_menu(ui)
            elif choice == "blocks":
                guard_all_blocks_menu(ui)
            elif choice == "ssh":
                guard_ssh_menu(ui)
            elif choice == "sources":
                guard_simple_sources_menu(ui)
            elif choice == "more":
                try:
                    action = ui.menu("История и диагностика", "Подробности для проверки работы защиты.", [
                        ("history", "История решений"), ("statistics", "Статистика"),
                        ("diagnostics", "Проверить исправность защиты"),
                    ], cancel="Назад")
                except Cancelled:
                    continue
                if action == "history":
                    ui.textbox("История", guard_decisions_text(guard_command("decisions")))
                elif action == "statistics":
                    ui.textbox("Статистика", guard_statistics_text(guard_command("statistics")))
                else:
                    guard_diagnostics_menu(ui)
        except Cancelled:
            return
        except RuntimeError as error:
            ui.message("Не удалось получить состояние", str(error) + "\nЗащита не объявляется выключенной или исправной без проверки.")


def routing_status_text(report: dict) -> str:
    mode = str(report.get("mode") or ("foreign" if report.get("enabled") else "unrestricted"))
    tests = report.get("route_tests", {})
    def route(key: str) -> str:
        outbound = str((tests.get(key) or {}).get("outboundTag") or "")
        if not outbound:
            return "обычный выход этой ноды"
        if outbound == "direct":
            return "через эту ноду"
        if outbound == "blocked":
            return "заблокирован"
        return f"передать в {outbound}"
    labels = {
        "foreign": "🌍 Зарубежная нода — RU защищён блокировкой",
        "ru_youtube": "🇷🇺 RU + YouTube — остальной трафик блокируется",
        "ru_only": "🇷🇺 Только RU — YouTube и остальной трафик блокируются",
        "cascade": "🔀 Каскад — трафик передаётся следующей ноде",
        "unrestricted": "🔴 Без серверных ограничений маршрута",
        "partial": "🚨 Правила применены не ко всем подключениям",
    }
    lines = [
        "Текущая схема: " + labels.get(mode, mode),
        f"Подключений под защитой: {report.get('covered_profiles', 0)} из {len(report.get('inbound_tags', []))}", "",
        f"Собственные домены: {route('own_domain')}",
        f"YouTube: {route('youtube')}",
        f"RU-домены: {route('ru_domain')}",
        f"RU-IP: {route('ru_ip')}",
        f"Иностранный трафик: {route('foreign')}", "",
    ]
    if report.get("own_domains"):
        lines.append("Свои имена и зоны:")
        for domain in report["own_domains"]:
            if domain.startswith("domain:"):
                lines.append(f"  {domain[7:]} и все поддомены")
            elif domain.startswith("full:"):
                lines.append(f"  {domain[5:]} — только это имя")
        lines.append("")
    if report.get("warnings"):
        lines.extend(["⚠ Требуется внимание:"] + [
            f"• {item}" for item in report.get("warnings", [])
        ] + [""])
    if mode == "partial":
        lines.extend([
            "Как это работает: обнаружены правила, которые охватывают не все подключения.",
            "Выберите готовый или собственный комплект и примените его заново. "
            "До исправления нельзя считать серверную маршрутизацию одинаковой для всех пользователей.",
        ])
    elif mode in ("ru_youtube", "ru_only"):
        lines.extend([
            "Как это работает: российские домены и адреса выходят через RU-ноду.",
            "YouTube разрешается только в комплекте «RU + YouTube»; в режиме «Только RU» "
            "он блокируется отдельным правилом до проверки российских IP. Всё прочее блокируется.",
        ])
    elif mode == "cascade":
        lines.extend([
            "Как это работает: категории с пометкой «передать» уходят следующей ноде.",
            "Российский трафик, YouTube и остальные ресурсы могут иметь разные выходы.",
            "Выбранный relay должен существовать и быть исправен.",
        ])
    else:
        lines.extend([
            "Как это работает: приложение направляет российские ресурсы мимо зарубежной ноды — "
            "через текущее подключение устройства: мобильного оператора или Wi-Fi-провайдера.",
            "Серверная блокировка — дополнительная страховка: если клиентское правило не сработает, "
            "она не позволит российскому трафику выйти в интернет через зарубежную ноду.",
        ])
    return "\n".join(lines)


def routing_preview_text(plan: dict, explanation: str) -> str:
    labels = {
        "foreign": "🌍 Зарубежная нода с RU-защитой",
        "ru_youtube": "🇷🇺 RU + YouTube",
        "ru_only": "🇷🇺 Только RU",
        "cascade": "🔀 Каскад через следующую ноду",
        "unrestricted": "🔴 Без серверных ограничений",
        "custom": "🧩 Собственный комплект",
        "partial": "🚨 Частично применённые правила",
    }
    route_labels = {
        "own_domain": "Собственные домены", "youtube": "YouTube",
        "ru_domain": "RU-домены", "ru_ip": "RU-IP", "foreign": "Иностранный трафик",
    }
    outbound_labels = {"direct": "через эту ноду", "blocked": "блокировать"}
    lines = [
        f"Сейчас: {labels.get(str(plan.get('current_mode')), plan.get('current_mode'))}",
        f"Будет: {labels.get(str(plan.get('target_mode')), plan.get('target_mode'))}", "",
        explanation, "", "Проверено до применения: конфигурация Xray корректна.",
    ]
    expected = plan.get("expected_routes", {})
    if expected:
        lines.extend(["", "Ожидаемые маршруты:"])
        lines.extend(
            f"• {route_labels.get(key, key)}: "
            f"{outbound_labels.get(value, f'передать в {value}' if value else 'обычный выход этой ноды')}"
            for key, value in expected.items()
        )
    lines.extend([
        "", "Перед изменением будет создана резервная копия.",
        "Если итоговая проверка не пройдёт, прежний комплект восстановится автоматически.",
    ])
    return "\n".join(lines)


def confirm_ru_guard_disable(ui: UI, ru_node: bool = False) -> bool:
    warning = (
        (
            "🚨 ВНИМАНИЕ: снимается серверная блокировка зарубежного трафика на российской ноде!\n\n"
            "После этого через прямые RU-подключения смогут выходить YouTube и любые иностранные "
            "ресурсы. Это нарушает режим «только RU» и может привести к неожиданному использованию "
            "российской ноды.\n\n"
        ) if ru_node else (
            "🚨 ВНИМАНИЕ: снимается серверная защита от выхода российского трафика "
            "через зарубежную ноду!\n\n"
            "Если правила в приложении отключены, устарели или не сработают, российские сайты "
            "и приложения могут увидеть иностранный IP-адрес. Это может вызвать ошибки входа "
            "в банки, магазины, Госуслуги и приложения мобильных операторов.\n\n"
        )
    ) + (
        "Отключайте защиту только для осознанной диагностики. Перед изменением будет создана "
        "резервная копия.\n\n"
        "Чтобы подтвердить, введите точно: ОТКЛЮЧИТЬ"
    )
    answer = ui.input("🚨 Отключение RU-защиты", warning, danger=True)
    if answer != "ОТКЛЮЧИТЬ":
        ui.message(
            "Защита сохранена",
            "Подтверждение не совпало. Серверная блокировка российского трафика не изменена.",
        )
        return False
    return True


ROUTING_EXPLANATIONS = {
    "foreign": (
        "RU-домены и RU-IP, ошибочно дошедшие до зарубежной ноды, блокируются. "
        "Собственные домены разрешены."
    ),
    "ru_youtube": (
        "YouTube, googlevideo, российские домены и RU-IP выходят через российскую ноду. "
        "Любой другой трафик блокируется."
    ),
    "ru_only": (
        "Разрешены только российские домены и RU-IP. YouTube, googlevideo и любой другой "
        "трафик блокируются."
    ),
    "unrestricted": (
        "Управляемые серверные ограничения снимаются. Продолжают действовать остальные "
        "правила Xray и правила приложения."
    ),
}

ROUTING_CATEGORY_LABELS = {
    "own_domain": "🏠 Собственные домены", "youtube": "▶️ YouTube и googlevideo",
    "ru_domain": "🇷🇺 Российские домены", "ru_ip": "🇷🇺 Российские IP",
    "catchall": "🌐 Остальной трафик",
}


def routing_action_label(action: str) -> str:
    if action == "direct":
        return "✅ разрешить через эту ноду"
    if action == "blocked":
        return "⛔ блокировать"
    if action == "inherit":
        return "⚪ не задавать отдельное правило"
    if action.startswith("relay:"):
        return "🔀 передать в " + action.removeprefix("relay:")
    return action


def routing_catalog_text() -> str:
    return "\n\n".join([
        "🌍 Зарубежная нода с RU-защитой\n" + ROUTING_EXPLANATIONS["foreign"],
        "🇷🇺 RU + YouTube\n" + ROUTING_EXPLANATIONS["ru_youtube"],
        "🇷🇺 Только RU\n" + ROUTING_EXPLANATIONS["ru_only"],
        "🔀 Каскад\nРоссийский трафик можно оставить на текущей ноде или блокировать, "
        "а остальной передать выбранному выходу. YouTube можно оставить здесь либо "
        "передать следующей ноде. Комплект появляется после регистрации выхода.",
        "🧩 Собственный комплект\nДействие каждой категории задаётся вручную. "
        "Передача доступна только в реально существующий выход.",
    ])


def routing_spec_text(spec: dict, warnings: list[str] | None = None) -> str:
    lines = [
        f"{ROUTING_CATEGORY_LABELS[key]} → {routing_action_label(str(spec.get(key, 'inherit')))}"
        for key in ROUTING_CATEGORY_LABELS
    ]
    if warnings:
        lines.extend(["", "⚠ Предупреждения:"] + [f"• {item}" for item in warnings])
    return "\n".join(lines)


def apply_routing_plan(ui: UI, mode: str, explanation: str, spec: dict | None = None) -> None:
    arguments = ["preview", "--mode", mode]
    if spec is not None:
        arguments.extend(["--spec-json", json.dumps(spec, ensure_ascii=False, separators=(",", ":"))])
    plan = routing_command(*arguments)
    if not plan.get("changed") and mode != "custom":
        ui.message("Комплект уже активен", routing_preview_text(plan, explanation))
        return
    preview_text = routing_preview_text(plan, explanation)
    if plan.get("warnings"):
        preview_text += "\n\n⚠ Предупреждения:\n" + "\n".join(
            f"• {item}" for item in plan["warnings"]
        )
    if mode == "unrestricted":
        state = load(STATE)
        is_ru = str(state.get("node_country", "")).upper() == "RU" or state.get("role") == "entry"
        if not confirm_ru_guard_disable(ui, is_ru):
            return
    elif not ui.yesno("Применить правила ноды", preview_text, yes="Применить", no="Отмена"):
        return
    apply_args = ["set-mode", "--mode", mode]
    if spec is not None:
        apply_args.extend(["--spec-json", json.dumps(spec, ensure_ascii=False, separators=(",", ":"))])
    updated = routing_command(*apply_args)
    ui.textbox(
        "Правила применены",
        routing_status_text(updated)
        + "\n\n✅ Конфигурация проверена. Маршруты подтверждены."
        + f"\nРезервная копия: {updated.get('backup', '—')}",
    )


def routing_bundle_menu(ui: UI) -> None:
    state = load(STATE)
    is_ru = str(state.get("node_country", "")).upper() == "RU" or state.get("role") == "entry"
    report = routing_command("status")
    options = (
        [
            ("ru_youtube", "🇷🇺 RU + YouTube — остальное блокировать"),
            ("ru_only", "🇷🇺 Только RU • остальное блокировать"),
            ("unrestricted", "🔴 Без серверных ограничений маршрута"),
        ] if is_ru else [
            ("foreign", "🌍 Зарубежная нода — RU блокировать"),
            ("unrestricted", "🔴 Без серверной RU-блокировки"),
        ]
    )
    if report.get("available_outbounds"):
        options.append(("cascade", "🔀 Каскад через следующую ноду"))
    try:
        choice = ui.menu("Готовые комплекты", "Выберите схему для этой ноды.", options, cancel="Назад")
    except Cancelled:
        return
    if choice == "cascade":
        routing_cascade_menu(ui, report)
        return
    apply_routing_plan(ui, choice, ROUTING_EXPLANATIONS[choice])


def routing_cascade_menu(ui: UI, report: dict | None = None) -> None:
    report = report or routing_command("status")
    outbounds = [str(item) for item in report.get("available_outbounds", [])]
    if not outbounds:
        ui.message(
            "Каскад пока недоступен",
            "Сначала зарегистрируйте следующую ноду и создайте исходящий relay. "
            "После этого он автоматически появится здесь.",
        )
        return
    try:
        relay = ui.menu(
            "Следующая нода",
            "Выберите существующий исходящий relay. Показаны только реальные транспортные выходы.",
            [(tag, f"🔀 {tag}") for tag in outbounds], cancel="Назад",
        )
        scheme = ui.menu(
            "Схема каскада",
            "Выберите, какой трафик останется на этой ноде.",
            [
                ("ru_here", "🇷🇺 RU здесь • остальное дальше"),
                ("ru_youtube_here", "🇷🇺 RU + YouTube здесь • остальное дальше"),
                ("foreign_guard", "🌍 RU блокировать • остальное дальше"),
            ], cancel="Назад",
        )
    except Cancelled:
        return
    relay_action = f"relay:{relay}"
    if scheme == "ru_here":
        spec = {
            "own_domain": "direct", "youtube": relay_action,
            "ru_domain": "direct", "ru_ip": "direct", "catchall": relay_action,
        }
        explanation = "RU-трафик остаётся здесь; YouTube и прочий трафик передаются дальше."
    elif scheme == "ru_youtube_here":
        spec = {
            "own_domain": "direct", "youtube": "direct",
            "ru_domain": "direct", "ru_ip": "direct", "catchall": relay_action,
        }
        explanation = "RU-трафик и YouTube остаются здесь; прочий трафик передаётся дальше."
    else:
        spec = {
            "own_domain": "direct", "youtube": relay_action,
            "ru_domain": "blocked", "ru_ip": "blocked", "catchall": relay_action,
        }
        explanation = "RU-трафик блокируется; YouTube и прочий трафик передаются дальше."
    apply_routing_plan(ui, "cascade", explanation + f" Выход: {relay}.", spec)


def routing_custom_menu(ui: UI) -> None:
    report = routing_command("status")
    spec = dict(report.get("spec") or {key: "inherit" for key in ROUTING_CATEGORY_LABELS})
    outbounds = [
        str(item) for item in report.get("available_outbounds", [])
        if str(item) not in ("direct", "blocked")
    ]
    while True:
        options = [
            (key, f"{label} → {routing_action_label(str(spec.get(key, 'inherit')))}")
            for key, label in ROUTING_CATEGORY_LABELS.items()
        ] + [("apply", "✅ Проверить и применить")]
        try:
            choice = ui.menu(
                "Отдельные правила", routing_spec_text(spec), options, cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "apply":
            apply_routing_plan(
                ui, "custom", "Будет применён собственный комплект отдельных правил.", spec,
            )
            return
        actions = [
            ("direct", "✅ Разрешить через эту ноду"),
            ("blocked", "⛔ Блокировать"),
            ("inherit", "⚪ Не задавать отдельное правило"),
        ] + [(f"relay:{tag}", f"🔀 Передать в {tag}") for tag in outbounds]
        try:
            spec[choice] = ui.menu(
                ROUTING_CATEGORY_LABELS[choice],
                "Выберите действие. Передача показывается только для существующих выходов.",
                actions, cancel="Назад",
            )
        except Cancelled:
            continue


def routing_backups_menu(ui: UI) -> None:
    report = routing_command("list-backups")
    backups = report.get("backups", [])
    if not backups:
        ui.message(
            "Резервные копии",
            "Снимков маршрутизации пока нет. Первый снимок будет создан перед следующим изменением.",
        )
        return
    labels = {
        "foreign": "зарубежная RU-защита", "ru_youtube": "RU + YouTube",
        "ru_only": "только RU", "cascade": "каскад",
        "unrestricted": "без ограничений", "custom": "собственный",
    }
    options = [
        (
            str(item["name"]),
            f"{str(item.get('created_at', ''))[:19].replace('T', ' ')} • "
            f"{labels.get(str(item.get('mode')), item.get('mode'))}",
        )
        for item in backups
    ]
    try:
        selected = ui.menu(
            "Резервные копии маршрутизации",
            "Восстанавливаются только правила маршрутизации. Пользователи и подключения не изменяются.",
            options, cancel="Назад",
        )
    except Cancelled:
        return
    item = next(value for value in backups if value["name"] == selected)
    warning = (
        "🚨 ВНИМАНИЕ: текущие правила маршрутизации будут заменены!\n\n"
        f"Снимок: {item['name']}\n"
        f"Комплект: {labels.get(str(item.get('mode')), item.get('mode'))}\n\n"
        "Перед восстановлением будет создан дополнительный страховочный снимок. "
        "Пользователи, подключения и сервисы не изменяются.\n\n"
        "Чтобы подтвердить, введите точно: ВОССТАНОВИТЬ"
    )
    if ui.input("Восстановление маршрутизации", warning, danger=True) != "ВОССТАНОВИТЬ":
        ui.message("Восстановление отменено", "Текущие правила не изменены.")
        return
    restored = routing_command("restore", "--backup", selected)
    ui.textbox(
        "Маршрутизация восстановлена",
        routing_status_text(restored)
        + f"\n\nСтраховочная копия: {restored.get('safety_backup', '—')}",
    )


def routing_rules_menu(ui: UI) -> None:
    while True:
        report = routing_command("status")
        try:
            choice = ui.menu("🧭 Маршрутизация этой ноды", routing_status_text(report), [
                ("status", "📊 Текущая схема и результаты проверки"),
                ("bundle", "📦 Выбрать готовый комплект"),
                ("custom", "🧩 Настроить отдельные правила"),
                ("test", "🧪 Повторно проверить маршруты"),
                ("backups", "💾 Резервные копии и восстановление"),
                ("catalog", "📚 Посмотреть все доступные комплекты"),
            ], cancel="Назад")
        except Cancelled:
            return
        if choice == "status":
            ui.textbox(
                "Текущая схема",
                routing_status_text(report) + "\n\n" + routing_spec_text(
                    report.get("spec") or {},
                ),
            )
        elif choice == "bundle":
            routing_bundle_menu(ui)
        elif choice == "custom":
            routing_custom_menu(ui)
        elif choice == "test":
            ui.textbox("Проверка маршрутов", routing_status_text(routing_command("status")))
        elif choice == "catalog":
            ui.textbox("Каталог комплектов", routing_catalog_text())
        else:
            routing_backups_menu(ui)


def user_access_text(sub_id: str) -> str:
    state, bundle = load(STATE), load(SECRETS)
    record = next((item for item in bundle["lampac"]["clients"] if item.get("sub_id") == sub_id), None)
    if not record:
        return "Данные этого пользователя не управляются DKBOX."
    path = str(bundle.get("subscription", {}).get("path", "")).rstrip("/")
    domains = state.get("domains", {})
    subscription_domain = str(domains.get("subscription", "")).strip()
    service_domain = public_service_domain(state)
    access = user_command("access-status", "--sub-id", sub_id)
    user = next((item for item in user_command("list") if item["sub_id"] == sub_id), {})
    expiry = int(user.get("expiry_time", 0) or 0)
    expiry_text = (
        datetime.fromtimestamp(expiry / 1000).strftime("%d.%m.%Y") if expiry else "бессрочно"
    )
    traffic = int(user.get("total_gb", 0) or 0) // 1024**3
    lines = [
        f"Пользователь: {record['name']}",
        f"Общий доступ: {'🟢 включён' if user.get('enabled', True) else '🔴 отключён'}",
        "",
        "Лимиты:",
        f"• устройств: {user.get('limit_ip', 0) or 'без ограничения'}",
        f"• срок: {expiry_text}",
        f"• трафик: {str(traffic) + ' ГБ' if traffic else 'без ограничения'}",
    ]
    # Старые управляемые записи не содержат inbound_ids, но имеют подписку.
    # Явный пустой список означает нового пользователя только сервисов.
    enabled_connections = sum(1 for item in access["connections"] if item["enabled"])
    if access["connections"]:
        lines.extend([
            "", f"Подключения: 🟢 {enabled_connections} включено из {len(access['connections'])} назначенных",
            *[
                f"• {'🟢' if item['enabled'] else '🔴'} {item['name']}"
                for item in access["connections"]
            ],
        ])
        if subscription_domain and path:
            lines.extend(["Подписка:", f"https://{subscription_domain}{path}/{sub_id}",
                          "Скопируйте весь адрес, включая код после последнего /."])
        else:
            lines.append("Подписка: управляется главной нодой")
    else:
        lines.extend(["", "Подключения: ⚪ не назначены"])
    if access["lampac"]["assigned"]:
        lines.extend([
            "", f"Lampac: {'🟢 включён' if access['lampac']['enabled'] else '🔴 отключён'}",
            f"https://{service_domain}/" if service_domain else "Адрес Lampac не настроен",
            f"Код: {record['lampac_code']}",
        ])
    else:
        lines.extend(["", "Lampac: ⚪ не назначен"])
    if access["torrserver"]["assigned"]:
        details = record["torrserver"]
        lines.extend([
            "", f"TorrServer: {'🟢 включён' if access['torrserver']['enabled'] else '🔴 отключён'}",
            f"https://{state['domains']['torrserver']}/",
            f"Логин: {details['username']}", f"Пароль: {details['password']}",
        ])
    else:
        lines.extend(["", "TorrServer: ⚪ не назначен"])
    try:
        mt_status = mtproto_command("status")
        mt_user = next(
            (item for item in mt_status.get("users", []) if item.get("sub_id") == sub_id),
            None,
        )
        if mt_user and mt_user.get("assigned"):
            mt_link = mtproto_command("link", "--sub-id", sub_id)
            lines.extend([
                "", "Telegram MTProto:",
                "Статус: " + ("включён" if mt_link.get("enabled") else "отключён"),
                str(mt_link["link"]),
            ])
        else:
            lines.extend(["", "Telegram MTProto: ⚪ не назначен"])
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError):
        lines.extend(["", "Telegram MTProto: не удалось получить ссылку"])
    lines.extend(["", "Храните эти данные в закрытом месте."])
    return "\n".join(lines)


def check_copied_subscription(ui: UI, sub_id: str) -> None:
    state, bundle = load(STATE), load(SECRETS)
    domain = str(state.get("domains", {}).get("subscription", "")).strip()
    path = str(bundle.get("subscription", {}).get("path", "")).rstrip("/")
    if not domain or not path:
        ui.message("Проверка ссылки", "Адрес подписки ещё не настроен на этой ноде.")
        return
    expected = f"https://{domain}{path}/{sub_id}"
    copied = ui.input(
        "Проверка ссылки",
        "Вставьте сюда ссылку, которую скопировали из терминала. "
        "DKBOX сравнит её с исходной и не покажет секрет повторно.",
    )
    if copied == expected:
        ui.message("Проверка ссылки", "Ссылка скопирована целиком. Её можно передать пользователю.")
    else:
        ui.message("Проверка ссылки", "Скопированная ссылка отличается от исходной. "
                   "Проверьте, не потерялись ли конец адреса или символы при переносе строки.")


def create_user_wizard(ui: UI) -> None:
    values = {
        "name": "", "devices": "0", "days": "0", "traffic": "0",
        "components": set(),
    }
    stages = ["name", "components", "devices", "days", "traffic", "confirm"]
    stage = 0
    while True:
        current = stages[stage]
        try:
            if current == "name":
                values["name"] = valid_nonempty(ui, "Новый пользователь", "Имя пользователя:", values["name"])
            elif current == "components":
                connections = connection_command("list")
                options = []
                for row in connections:
                    network = str(row["network"]).lower()
                    title = {"xhttp": "XHTTP", "ws": "WebSocket", "tcp": "RAW / REALITY"}.get(
                        network, network.upper()
                    )
                    options.append((f"inbound:{row['id']}", f"🔌 {title}", True))
                options.append(("lampac", "📺 Lampac", True))
                if load(STATE).get("domains", {}).get("torrserver"):
                    options.append(("torrserver", "🎬 TorrServer — личный логин и пароль", True))
                if mtproto_command("status").get("installed"):
                    options.append(("mtproto", "✈️ Telegram MTProto — личный секрет", True))
                defaults = values["components"] or {key for key, _label, _enabled in options}
                values["components"] = ui.checklist(
                    "Доступ пользователя",
                    "Выберите любые подключения и сервисы. Можно выдать только Lampac,\n"
                    "TorrServer или MTProto. Подписка создаётся только при выборе подключений.",
                    [(key, label, key in defaults) for key, label, _enabled in options],
                )
                if not values["components"]:
                    ui.message(
                        "Доступ не выбран",
                        "Выберите хотя бы одно подключение или сервис.",
                    )
                    continue
            elif current == "devices":
                value = ui.optional_limit(
                    "Лимит устройств", "Количество одновременных публичных IP:"
                )
                if not value.isdigit() or not 0 <= int(value) <= 100:
                    ui.message("Некорректное значение", "Введите число от 1 до 100 или нажмите Enter.")
                    continue
                values["devices"] = value
            elif current == "days":
                value = ui.optional_limit("Срок доступа", "Количество дней доступа:")
                if not value.isdigit() or not 0 <= int(value) <= 3650:
                    ui.message("Некорректное значение", "Введите число от 1 до 3650 или нажмите Enter.")
                    continue
                values["days"] = value
            elif current == "traffic":
                value = ui.optional_limit("Лимит трафика", "Количество гигабайт:")
                if not value.isdigit() or not 0 <= int(value) <= 1_000_000:
                    ui.message("Некорректное значение", "Введите число от 1 до 1000000 или нажмите Enter.")
                    continue
                values["traffic"] = value
            else:
                connection_rows = connection_command("list")
                labels = []
                for row in connection_rows:
                    if f"inbound:{row['id']}" in values["components"]:
                        labels.append({"xhttp": "XHTTP", "ws": "WebSocket", "tcp": "RAW / REALITY"}.get(
                            str(row["network"]).lower(), str(row["network"]).upper()
                        ))
                labels.extend(label for key, label in (
                    ("lampac", "Lampac"), ("torrserver", "TorrServer"),
                    ("mtproto", "Telegram MTProto"),
                ) if key in values["components"])
                field = lambda icon, name, value: (
                    f"{icon} {ui._paint('1;36', name + ':')} {ui._paint('1;32', value)}"
                )
                summary = "\n".join([
                    field("👤", "Имя", values["name"]),
                    field("📱", "Устройств", "без ограничения" if values["devices"] == "0" else values["devices"]),
                    field("📅", "Срок", "бессрочно" if values["days"] == "0" else values["days"] + " дней"),
                    field("📊", "Трафик", "без ограничения" if values["traffic"] == "0" else values["traffic"] + " ГБ"),
                    "", ui._paint("1;35", "🔐 Будет выдан доступ:"),
                    *[f"  {ui._paint('1;32', '✓')} {label}" for label in labels],
                    "", (
                        "🔗 Подписка будет создана автоматически."
                        if any(item.startswith("inbound:") for item in values["components"])
                        else "ℹ️ Подключения не выбраны — подписка не создаётся."
                    ),
                ])
                if not ui.yesno("Создание пользователя", summary, yes="Создать", no="Назад"):
                    stage -= 1
                    continue
                arguments = [
                    "create", "--name", values["name"], "--device-limit", values["devices"],
                    "--validity-days", values["days"], "--traffic-gb", values["traffic"],
                    "--lampac", "yes" if "lampac" in values["components"] else "no",
                    "--torrserver", "yes" if "torrserver" in values["components"] else "no",
                ]
                for item in sorted(values["components"]):
                    if item.startswith("inbound:"):
                        arguments.extend(["--inbound-id", item.split(":", 1)[1]])
                if not any(item.startswith("inbound:") for item in values["components"]):
                    arguments.append("--no-connections")
                result = user_command(*arguments)
                try:
                    if "mtproto" in values["components"]:
                        mtproto_command("assign", "--sub-id", result["sub_id"])
                except Exception:
                    user_command("delete", "--sub-id", result["sub_id"])
                    raise
                details = [
                    (
                        "🟢 Пользователь создан и подписка проверена."
                        if result.get("subscription_url")
                        else "🟢 Пользователь сервисов создан."
                    ),
                    "", f"Имя: {result['name']}",
                ]
                if result.get("subscription_url"):
                    details.append(f"Подписка: {result['subscription_url']}")
                else:
                    details.append("Подключения: не выдавались")
                if result.get("lampac_code"):
                    details.extend([f"Lampac: {result['lampac_url']}", f"Код Lampac: {result['lampac_code']}"])
                if result.get("torrserver"):
                    ts = result["torrserver"]
                    details.extend(["", f"TorrServer: {ts['url']}", f"Логин: {ts['username']}", f"Пароль: {ts['password']}"])
                if "mtproto" in values["components"]:
                    link = mtproto_command("link", "--sub-id", result["sub_id"])
                    details.extend(["", "Telegram MTProto:", link["link"]])
                details.extend(["", f"Резервная копия: {result['backup']}"])
                ui.textbox("Пользователь создан", "\n".join(details))
                return
            stage += 1
        except Cancelled:
            if stage == 0:
                return
            stage -= 1


def user_limit_value(
    ui: UI, title: str, label: str, current: int, maximum: int,
) -> int:
    default = "" if current == 0 else str(current)
    while True:
        value = ui.input(
            title,
            f"{label}\n\nEnter — оставить текущее значение.\n"
            "Введите «без», чтобы снять ограничение.",
            default,
        ).strip().casefold()
        if value in {"", "без", "нет", "none", "unlimited"}:
            return 0
        if value.isdigit() and 1 <= int(value) <= maximum:
            return int(value)
        ui.message("Некорректное значение", f"Введите число от 1 до {maximum} или слово «без».")


def user_limits_menu(ui: UI, user: dict) -> None:
    expiry = int(user.get("expiry_time", 0) or 0)
    remaining_days = 0
    if expiry:
        remaining_days = max(1, (expiry - int(time.time() * 1000) + 86_399_999) // 86_400_000)
    current_traffic = int(user.get("total_gb", 0) or 0) // 1024**3
    try:
        devices = user_limit_value(
            ui, "Лимит устройств", "Одновременных публичных IP:",
            int(user.get("limit_ip", 0) or 0), 100,
        )
        days = user_limit_value(
            ui, "Срок доступа", "Количество дней от текущего момента:",
            remaining_days, 3650,
        )
        traffic = user_limit_value(
            ui, "Лимит трафика", "Количество гигабайт:",
            current_traffic, 1_000_000,
        )
    except Cancelled:
        return
    summary = "\n".join([
        f"Пользователь: {user['name']}", "",
        f"📱 Устройства: {devices or 'без ограничения'}",
        f"📅 Срок: {str(days) + ' дней' if days else 'бессрочно'}",
        f"📊 Трафик: {str(traffic) + ' ГБ' if traffic else 'без ограничения'}",
        "", "Изменения применятся ко всем подключениям пользователя и Lampac.",
    ])
    if not ui.yesno("Применить лимиты", summary, yes="Применить", no="Отмена"):
        return
    result = user_command(
        "update-limits", "--sub-id", user["sub_id"],
        "--device-limit", str(devices), "--validity-days", str(days),
        "--traffic-gb", str(traffic),
    )
    ui.message(
        "Лимиты обновлены",
        f"Пользователь: {result['name']}\nРезервная копия: {result['backup']}",
    )


def user_connection_state(report: dict, inbound_id: int) -> str:
    connection = next((
        item for item in report.get("connections", [])
        if int(item.get("inbound_id", 0)) == inbound_id
    ), None)
    if connection is None:
        return "unassigned"
    return "enabled" if bool(connection.get("enabled")) else "disabled"


def user_connection_marker(state: str) -> str:
    return {"enabled": "🟢", "disabled": "🔴", "unassigned": "⚪"}[state]


def set_user_connection_assignment(sub_id: str, report: dict, inbound_id: int, assigned: bool) -> dict:
    current = {int(item["inbound_id"]) for item in report.get("connections", [])}
    desired = (current | {inbound_id}) if assigned else (current - {inbound_id})
    arguments = ["set-user-connections", "--sub-id", sub_id]
    for identifier in sorted(desired):
        arguments.extend(["--inbound-id", str(identifier)])
    return connection_command(*arguments)


def assign_user_connections_bulk(ui: UI, user: dict, report: dict,
                                 available_connections: list[dict]) -> None:
    """Add several profiles while preserving every existing assignment."""
    assigned = {int(item['inbound_id']) for item in report.get('connections', [])}
    candidates = [row for row in available_connections if int(row['id']) not in assigned]
    if not candidates:
        ui.message('Подключения', 'Все доступные подключения уже назначены пользователю.')
        return
    selected = ui.checklist(
        f"Несколько подключений • {user['name']}",
        'Отметьте подключения для добавления. Уже выданные останутся без изменений.',
        [(str(row['id']), str(row['name']), False) for row in candidates],
    )
    selected_ids = {int(value) for value in selected}
    names = [str(row['name']) for row in candidates if int(row['id']) in selected_ids]
    if not names:
        return
    if not ui.yesno(
        'Назначить подключения',
        f"Пользователь: {user['name']}\nДобавить {len(names)} подключений:\n" +
        '\n'.join('• ' + name for name in names) +
        '\n\nОстальные подключения и сервисы не изменятся.',
        yes='Назначить', no='Отмена',
    ):
        return
    current = user_command('access-status', '--sub-id', user['sub_id'])
    current_ids = {int(item['inbound_id']) for item in current.get('connections', [])}
    new_ids = selected_ids - current_ids
    if not new_ids:
        ui.message('Подключения', 'Выбранные подключения уже назначены пользователю.')
        return
    desired = current_ids | selected_ids
    arguments = ['set-user-connections', '--sub-id', user['sub_id']]
    for identifier in sorted(desired):
        arguments.extend(['--inbound-id', str(identifier)])
    ui.status('Назначение подключений',
              f'Добавляю {len(new_ids)} профилей и проверяю подписку. Подождите…')
    connection_command(*arguments)
    ui.message('Подключения назначены',
               f'Добавлено: {len(new_ids)}. Обновите подписку в клиенте.')


def revoke_user_connections_bulk(ui: UI, user: dict, report: dict,
                                 available_connections: list[dict]) -> None:
    """Remove selected profiles from the subscription, preserving the others."""
    assigned = {int(item['inbound_id']) for item in report.get('connections', [])}
    candidates = [row for row in available_connections if int(row['id']) in assigned]
    if not candidates:
        ui.message('Подключения', 'У пользователя нет назначенных подключений.')
        return
    selected = ui.checklist(
        f"Убрать из подписки • {user['name']}",
        'Отметьте подключения для полного отзыва. Остальные останутся у пользователя.',
        [(str(row['id']), str(row['name']), False) for row in candidates],
    )
    selected_ids = {int(value) for value in selected}
    names = [str(row['name']) for row in candidates if int(row['id']) in selected_ids]
    if not names:
        return
    if not ui.yesno(
        'Убрать из подписки',
        f"Пользователь: {user['name']}\nОтозвать {len(names)} подключений:\n" +
        '\n'.join('• ' + name for name in names) +
        '\n\nОни перестанут подключаться и исчезнут после обновления подписки. '
        'Остальные подключения и сервисы не изменятся.',
        yes='Отозвать', no='Отмена',
    ):
        return
    current = user_command('access-status', '--sub-id', user['sub_id'])
    current_ids = {int(item['inbound_id']) for item in current.get('connections', [])}
    revoked = current_ids & selected_ids
    if not revoked:
        ui.message('Подключения', 'Выбранные подключения уже отозваны.')
        return
    arguments = ['set-user-connections', '--sub-id', user['sub_id']]
    for identifier in sorted(current_ids - selected_ids):
        arguments.extend(['--inbound-id', str(identifier)])
    ui.status('Отзыв подключений',
              f'Убираю {len(revoked)} профилей и проверяю подписку. Подождите…')
    connection_command(*arguments)
    ui.message('Подключения отозваны',
               f'Убрано: {len(revoked)}. Обновите подписку в клиенте.')


def toggle_user_connections_bulk(ui: UI, user: dict, report: dict,
                                 available_connections: list[dict], *, enable: bool) -> None:
    """Toggle chosen assigned profiles, restoring earlier changes on failure."""
    target = 'включения' if enable else 'приостановки'
    states = {int(row['inbound_id']): bool(row['enabled']) for row in report.get('connections', [])}
    candidates = [row for row in available_connections
                  if int(row['id']) in states and states[int(row['id'])] != enable]
    if not candidates:
        ui.message('Подключения', f'Нет назначенных подключений для {target}.')
        return
    selected = ui.checklist(
        f"Подключения для {target} • {user['name']}",
        'Отметьте нужные подключения. Профили останутся в подписке пользователя.',
        [(str(row['id']), str(row['name']), False) for row in candidates],
    )
    selected_ids = {int(value) for value in selected}
    names = [str(row['name']) for row in candidates if int(row['id']) in selected_ids]
    if not names:
        return
    verb = 'Включить' if enable else 'Приостановить'
    if not ui.yesno(
        f'{verb} подключения',
        f"Пользователь: {user['name']}\n{verb} выбранные подключения ({len(names)}):\n" +
        '\n'.join('• ' + name for name in names) +
        '\n\nОни останутся в подписке. Остальные подключения и сервисы не изменятся.',
        yes=verb, no='Отмена',
    ):
        return
    current = user_command('access-status', '--sub-id', user['sub_id'])
    current_states = {int(row['inbound_id']): bool(row['enabled'])
                      for row in current.get('connections', [])}
    changed = []
    targets = [identifier for identifier in sorted(selected_ids)
               if identifier in current_states and current_states[identifier] != enable]
    if not targets:
        ui.message('Подключения', 'Выбранные подключения уже в нужном состоянии.')
        return
    ui.status('Изменение доступа',
              f'{verb} {len(targets)} подключений и проверяю результат. Подождите…')
    try:
        for identifier in targets:
            user_command('set-connection', '--sub-id', user['sub_id'],
                         '--inbound-id', str(identifier), '--enabled', 'yes' if enable else 'no')
            changed.append(identifier)
    except Exception as error:
        failed_rollback = []
        for identifier in reversed(changed):
            try:
                user_command('set-connection', '--sub-id', user['sub_id'],
                             '--inbound-id', str(identifier),
                             '--enabled', 'yes' if current_states[identifier] else 'no')
            except Exception:
                failed_rollback.append(identifier)
        if failed_rollback:
            raise RuntimeError(f'Ошибка изменения доступа: {error}. Не удалось восстановить подключения: {failed_rollback}') from error
        raise RuntimeError(f'Ошибка изменения доступа: {error}. Предыдущие изменения отменены.') from error
    ui.message('Доступ изменён',
               f'Изменено: {len(changed)}. Профили остались в подписке.')


def manage_user_connection(ui: UI, user: dict, connection: dict) -> None:
    """Manage assignment and temporary access without touching other profiles."""
    inbound_id = int(connection["id"])
    while True:
        report = user_command("access-status", "--sub-id", str(user["sub_id"]))
        state = user_connection_state(report, inbound_id)
        state_text = {
            "enabled": "🟢 доступ включён",
            "disabled": "🔴 приостановлен; профиль остался в подписке",
            "unassigned": "⚪ не назначен",
        }[state]
        items = []
        if state == "unassigned":
            items.append(("assign", "➕ Назначить пользователю"))
        else:
            items.append((
                "toggle",
                "⏸ Приостановить (останется в подписке)" if state == "enabled" else "▶ Включить доступ",
            ))
            items.append(("revoke", "➖ Убрать из подписки"))
        try:
            choice = ui.menu(
                f"Подключение • {user['name']}",
                f"{connection['name']}\n\nСостояние: {state_text}\n\n"
                "Временное отключение сохраняет подключение в подписке.\n"
                "Полный отзыв удаляет его из подписки пользователя.",
                items, cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "assign":
            if ui.yesno(
                "Назначить подключение",
                f"Добавить «{connection['name']}» пользователю «{user['name']}»?\n\n"
                "Остальные подключения и сервисы не изменятся.",
                yes="Назначить", no="Отмена",
            ):
                set_user_connection_assignment(
                    str(user["sub_id"]), report, inbound_id, True,
                )
                ui.message("Подключение назначено", "🟢 Доступ включён и профиль добавлен в подписку.")
            continue
        if choice == "toggle":
            enable = state == "disabled"
            label = "Включить" if enable else "Отключить"
            if ui.yesno(
                "Изменить доступ",
                f"{label} «{connection['name']}» для «{user['name']}»?\n\n"
                "Подключение останется назначенным и не исчезнет из подписки.",
                yes=label, no="Отмена",
            ):
                user_command(
                    "set-connection", "--sub-id", str(user["sub_id"]),
                    "--inbound-id", str(inbound_id),
                    "--enabled", "yes" if enable else "no",
                )
                ui.message(
                    "Доступ изменён",
                    "🟢 Подключение включено." if enable else "🔴 Подключение временно отключено.",
                )
            continue
        if choice == "revoke" and ui.yesno(
            "Отозвать подключение",
            f"Удалить «{connection['name']}» из подписки пользователя «{user['name']}»?\n\n"
            "Остальные подключения и сервисы не изменятся.",
            yes="Отозвать", no="Отмена",
        ):
            set_user_connection_assignment(
                str(user["sub_id"]), report, inbound_id, False,
            )
            ui.message("Подключение отозвано", "⚪ Профиль удалён из подписки пользователя.")


def manage_one_user(ui: UI, user: dict) -> None:
    while True:
        refreshed = next(
            (item for item in user_command("list") if item["sub_id"] == user["sub_id"]),
            None,
        )
        if refreshed is None:
            return
        user = refreshed
        status = "🟢 [ВКЛ]" if user["enabled"] else "⚪ [ВЫКЛ]"
        access = user_command("access-status", "--sub-id", user["sub_id"])
        connection_count = len(access["connections"])
        enabled_connection_count = sum(1 for item in access["connections"] if item["enabled"])
        total_connections = len(connection_command("list"))
        lampac = "🟢" if access["lampac"]["enabled"] else "🔴" if access["lampac"]["assigned"] else "⚪"
        ts = "🟢" if access["torrserver"]["enabled"] else "🔴" if access["torrserver"]["assigned"] else "⚪"
        mt = "⚪"
        mt_user = None
        try:
            mt_report = mtproto_command("status")
            mt_user = next(
                (item for item in mt_report.get("users", []) if item["sub_id"] == user["sub_id"]),
                None,
            )
            if mt_user and mt_user.get("assigned"):
                mt = "🟢" if mt_user.get("enabled") else "🔴"
        except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError):
            mt = "⚠️"
        expiry = int(user.get("expiry_time", 0) or 0)
        expiry_text = datetime.fromtimestamp(expiry / 1000).strftime("%d.%m.%Y") if expiry else "бессрочно"
        traffic = int(user.get("total_gb", 0) or 0) // 1024**3
        items = [
            ("access", "🔐 Все ссылки, коды и пароли"),
            ("components", "🎛 Подключения и сервисы"),
            ("limits", "📊 Лимиты и срок доступа"),
        ]
        if connection_count:
            items.insert(1, ("check-link", "🔗 Проверить скопированную ссылку"))
        items.append(("disable" if user["enabled"] else "enable", "⏸ Отключить доступ" if user["enabled"] else "▶ Включить доступ"))
        if not user.get("owner"):
            items.append(("delete", "🗑 Удалить пользователя"))
        try:
            choice = ui.menu(
                f"Пользователь • {user['name']}",
                f"Состояние: {status}\n"
                f"Подключений: 🟢 {enabled_connection_count} включено, {connection_count} назначено из {total_connections}\n"
                f"Lampac: {lampac}   TorrServer: {ts}   MTProto: {mt}\n"
                f"Устройства: {user['limit_ip'] or 'без ограничения'}\n"
                f"Срок: {expiry_text}   Трафик: {str(traffic) + ' ГБ' if traffic else 'без ограничения'}",
                items, cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "access":
            ui.textbox("Данные пользователя", user_access_text(user["sub_id"]))
        elif choice == "check-link":
            check_copied_subscription(ui, user["sub_id"])
        elif choice == "components":
            user_components_menu(ui, user)
        elif choice == "limits":
            user_limits_menu(ui, user)
        elif choice in ("enable", "disable"):
            enable = choice == "enable"
            verb = "включить" if enable else "отключить"
            if ui.yesno("Подтверждение", f"{verb.capitalize()} доступ пользователя «{user['name']}»?", yes=verb.capitalize(), no="Отмена"):
                arguments = [choice, "--sub-id", user["sub_id"]]
                if choice == "disable":
                    arguments.extend([
                        "--mtproto-enabled",
                        "yes" if mt_user and mt_user.get("assigned") and mt_user.get("enabled") else "no",
                    ])
                result = user_command(*arguments)
                if mt_user and mt_user.get("assigned"):
                    if choice == "disable" and mt_user.get("enabled"):
                        mtproto_command("disable", "--sub-id", user["sub_id"])
                    elif choice == "enable" and result.get("restore_mtproto"):
                        mtproto_command("enable", "--sub-id", user["sub_id"])
                user["enabled"] = enable
                ui.message("Готово", f"Доступ пользователя «{user['name']}» {'включён' if enable else 'отключён'}.")
        elif choice == "delete":
            if ui.yesno(
                "Удаление пользователя",
                f"Удалить «{user['name']}» из всех подключений, Lampac и подписки?\n\nПеред удалением будет создана резервная копия.",
                yes="Удалить", no="Отмена",
            ):
                mt_status = mtproto_command("status")
                mt_user = next(
                    (item for item in mt_status.get("users", []) if item["sub_id"] == user["sub_id"]),
                    None,
                )
                if mt_user and mt_user.get("assigned"):
                    mtproto_command("unassign", "--sub-id", user["sub_id"])
                result = user_command("delete", "--sub-id", user["sub_id"])
                ui.message("Пользователь удалён", f"Удалён: {result['name']}\nРезервная копия: {result['backup']}")
                return


def users_menu(ui: UI) -> None:
    while True:
        users = managed_user_list()
        items = [
            ("__create__", "➕ Создать нового пользователя"),
            ("__check__", "🔎 Проверить все подписки"),
        ]
        for user in users:
            marker = "🟢" if user["enabled"] else "🔴"
            owner = " • владелец" if user.get("owner") else ""
            items.append((user["sub_id"], f"{marker} {user['name']}{owner}"))
        try:
            choice = ui.menu("Пользователи", f"Всего пользователей: {len(users)}", items, cancel="Назад")
        except Cancelled:
            return
        if choice == "__create__":
            create_user_wizard(ui)
            continue
        if choice == "__check__":
            ui.status("Проверка подписок", "Запрашиваю ответы как Incy. Подождите…")
            report = user_command("check-subscriptions")
            lines = [
                f"Проверено: {report['checked']} из {report['users']}",
                f"Ошибок: {report['errors']}", "",
            ]
            for row in report["results"]:
                if row["status"] == "no-connections":
                    lines.append(f"⚪ {row['name']} • подключения не назначены")
                elif row["status"] == "ok":
                    lines.append(f"🟢 {row['name']} • {row['profiles']} из {row['assigned']}")
                else:
                    lines.append(f"🔴 {row['name']} • {row.get('error', 'подписка не проверена')}")
            ui.textbox("Подписки • Incy", "\n".join(lines))
            continue
        user = next(item for item in users if item["sub_id"] == choice)
        manage_one_user(ui, user)


def trial_profiles_menu(ui: UI) -> None:
    profiles = {
        "raw-packets": {
            "label": "🧪 RAW REALITY • FinalMask packets 1-3",
            "tag": "dkbox-fresh-vless-raw-reality",
            "changes": (
                "Изменяется только FinalMask. Mux и XUDP не включаются.\n\n"
                "delays: 10-20\nlengths: 50-100\npackets: 1-3\nmaxSplit: 100-200"
            ),
            "compatibility": "Экспериментальный полевой профиль для RAW REALITY Vision.",
        },
        "raw-xudp": {
            "label": "🧪 RAW REALITY • FinalMask tlshello + XUDP 1",
            "tag": "dkbox-fresh-vless-raw-reality",
            "changes": (
                "FinalMask: tlshello, 100-200 байт, 3-6 частей.\n"
                "TCP Mux выключен; XUDP: 1; UDP/443: reject."
            ),
            "compatibility": "Защитный вариант для закреплённого Xray 26.11.9.",
        },
        "ws-mux": {
            "label": "🧪 WS TLS • FinalMask tlshello + Mux 4",
            "tag": "dkbox-fresh-vless-ws-tls",
            "changes": (
                "FinalMask: tlshello, 100-200 байт, 3-6 частей.\n"
                "TCP Mux: 4; XUDP выключен; UDP/443: reject."
            ),
            "compatibility": "Только для WebSocket TLS и совместимого клиента.",
        },
        "xhttp-auto": {
            "label": "🧪 XHTTP TLS • AUTO + XMUX 3",
            "tag": "dkbox-fresh-vless-xhttp-tls",
            "changes": "XHTTP AUTO, XMUX на три соединения и случайный padding 100-1000.",
            "compatibility": "Только для XHTTP. Обычный Mux одновременно не используется.",
        },
    }
    while True:
        try:
            choice = ui.menu(
                "🧪 Экспериментальные подключения",
                "Рабочие подключения защищены и не изменяются. Эксперимент выдаётся "
                "выбранному пользователю отдельной подпиской.",
                [
                    ("__custom_finalmask__", "➕ Своя стратегия FinalMask fragment"),
                    ("__custom_fragment__", "➕ Своя обычная фрагментация Happ"),
                    *[(key, str(value["label"])) for key, value in profiles.items()],
                ],
                cancel="Назад",
            )
        except Cancelled:
            return
        if choice in ("__custom_finalmask__", "__custom_fragment__"):
            custom_trial_profile(ui, choice == "__custom_finalmask__")
            continue
        profile = profiles[choice]
        connection = next(
            (row for row in connection_command("list") if row.get("enabled") and row.get("tag") == profile["tag"]),
            None,
        )
        if connection is None:
            ui.message(
                "Нет базового подключения",
                "Совместимое рабочее подключение не найдено. Ничего не изменено.",
            )
            continue
        selected = trial_user_base(ui, int(connection["id"]))
        if selected is None:
            continue
        base, user_name = selected
        ui.textbox("Испытательный профиль", "\n".join([
            str(profile["label"]), f"Пользователь: {user_name}", "", str(profile["compatibility"]), "",
            "Что изменяется:", str(profile["changes"]), "",
            "Адрес отдельной временной подписки:", base + "?trial=" + choice, "",
            "Как проверить:",
            "1. Добавьте этот адрес как новую отдельную подписку.",
            "2. Не удаляйте и не изменяйте основную подписку.",
            "3. Проверьте подключение на нужной сети и в нужном клиенте.",
            "4. Для отмены полностью удалите временную подписку из приложения.", "",
            "⚠ Профиль помечен как экспериментальный и не изменяет обычную подписку пользователя.",
        ]))


def trial_user_base(ui: UI, inbound_id: int) -> tuple[str, str] | None:
    report = connection_command("users", "--id", str(inbound_id))
    eligible = [user for user in report.get("users", []) if user.get("assigned")]
    if not eligible:
        ui.message(
            "Нет доступных пользователей",
            "Сначала назначьте пользователю совместимое рабочее подключение. "
            "Экспериментальная ссылка не создавалась.",
        )
        return None
    try:
        sub_id = ui.menu(
            "Кому выдать эксперимент",
            "Показаны только пользователи, у которых уже есть совместимое базовое подключение.",
            [(str(user["sub_id"]), f"🧪 {user['name']}") for user in eligible],
            cancel="Назад",
        )
    except Cancelled:
        return None
    user = next(value for value in eligible if str(value["sub_id"]) == sub_id)
    state, secrets = load(STATE), load(SECRETS)
    base = (
        f"https://{state['domains']['subscription']}"
        f"{secrets['subscription']['path'].rstrip('/')}/{sub_id}"
    )
    return base, str(user["name"])


def valid_positive_ranges(value: str, *, multiple: bool = False) -> str:
    pattern = r"[1-9][0-9]*(?:-[1-9][0-9]*)?"
    if multiple:
        pattern = rf"{pattern}(?:,{pattern})*"
    if not re.fullmatch(pattern, value):
        raise ValueError("ожидается положительное число или диапазон, например 10-20")
    for item in value.split(","):
        bounds = [int(part) for part in item.split("-")]
        if any(part > 1000000 for part in bounds) or len(bounds) == 2 and bounds[0] > bounds[1]:
            raise ValueError("начало диапазона должно быть не больше конца")
    return value


def trial_value(ui: UI, title: str, prompt: str, default: str, *, multiple: bool = False) -> str:
    while True:
        value = ui.input(title, prompt, default).strip()
        try:
            return valid_positive_ranges(value, multiple=multiple)
        except ValueError as error:
            ui.message("Некорректное значение", str(error))


def trial_connection_target(row: dict) -> tuple[str, str] | None:
    """Map an internal inbound to the public transport emitted in subscriptions."""
    return {
        "dkbox-fresh-vless-xhttp-tls": ("xhttp", "tls"),
        "dkbox-fresh-vless-ws-tls": ("ws", "tls"),
        "dkbox-fresh-vless-raw-reality": ("tcp", "reality"),
    }.get(str(row.get("tag", "")))


def custom_trial_profile(ui: UI, finalmask: bool) -> None:
    compatible = [
        row for row in connection_command("list")
        if row.get("enabled") and row.get("protocol") == "vless"
        and trial_connection_target(row) is not None
    ]
    if not compatible:
        ui.message("Нет совместимых подключений", "На ноде не найдено подходящих активных подключений.")
        return
    try:
        selected = ui.menu(
            "Подключение для испытания",
            "Показаны только активные подключения, совместимые с выбранным механизмом.",
            [(str(row["id"]), str(row["name"])) for row in compatible], cancel="Назад",
        )
    except Cancelled:
        return
    row = next(item for item in compatible if str(item["id"]) == selected)
    target = trial_connection_target(row)
    if target is None:
        ui.message("Подключение изменилось", "Выбранное подключение больше не совместимо.")
        return
    network, security = target
    selected_user = trial_user_base(ui, int(row["id"]))
    if selected_user is None:
        return
    base, user_name = selected_user
    try:
        if finalmask:
            delays = trial_value(ui, "FinalMask • delays", "Задержки в мс. Можно несколько через запятую:", "10-20", multiple=True)
            lengths = trial_value(ui, "FinalMask • lengths", "Размеры частей в байтах. Можно несколько через запятую:", "50-100", multiple=True)
            packets = ui.menu("FinalMask • packets", "Какие записи фрагментировать?", [
                ("tlshello", "TLS ClientHello"), ("custom", "Указать диапазон записей, например 1-3"),
            ], cancel="Назад")
            if packets == "custom":
                packets = trial_value(ui, "FinalMask • packets", "Диапазон записей:", "1-3")
            maxsplit = trial_value(ui, "FinalMask • maxSplit", "Максимальное число разделений:", "100-200")
            parameters = {
                "trial": "custom-finalmask", "network": network, "security": security,
                "delays": delays, "lengths": lengths, "packets": packets, "maxsplit": maxsplit,
            }
        else:
            length = trial_value(ui, "Фрагментация • размер", "Размер части в байтах:", "3")
            delay = trial_value(ui, "Фрагментация • задержка", "Задержка в мс:", "1")
            packets = ui.menu("Фрагментация • пакет", "Что фрагментировать?", [
                ("tlshello", "TLS ClientHello"), ("custom", "Указать диапазон, например 1-3"),
            ], cancel="Назад")
            if packets == "custom":
                packets = trial_value(ui, "Фрагментация • пакет", "Диапазон:", "1-3")
            parameters = {
                "trial": "custom-fragment", "network": network, "security": security,
                "length": length, "delay": delay, "packets": packets,
            }
        mux_options = [("off", "Выключить Mux/XUDP — рекомендуется для чистого теста")]
        if network == "tcp":
            mux_options.append(("xudp1", "XUDP 1 • TCP Mux выключен"))
        elif network == "ws":
            mux_options.append(("mux4", "Mux 4 • XUDP выключен"))
        elif network == "xhttp":
            mux_options.append(("xmux3", "XMUX 3 • обычный Mux выключен"))
        parameters["mux"] = ui.menu(
            "Mux / XUDP", "Выбирается отдельно от фрагментации.", mux_options, cancel="Назад",
        )
    except Cancelled:
        return
    url = base + "?" + urllib.parse.urlencode(parameters)
    summary = [
        f"Подключение: {row['name']}",
        f"Пользователь: {user_name}",
        f"Механизм: {'FinalMask fragment' if finalmask else 'обычная фрагментация Happ'}",
        f"Mux/XUDP: {parameters['mux']}", "", "Адрес отдельной временной подписки:", url, "",
        "🧪 Экспериментальная подписка отмечена отдельно. Основная подписка и рабочее "
        "подключение не изменяются. Для отмены удалите только эту временную подписку из приложения.",
    ]
    ui.textbox("Свой испытательный профиль", "\n".join(summary))


def create_connection_wizard(ui: UI) -> None:
    protocols = {
        "vless-xhttp-tls": "VLESS XHTTP TLS",
        "vless-ws-tls": "VLESS WebSocket TLS",
        "vless-raw-reality-vision": "VLESS RAW REALITY Vision",
        "vless-grpc-tls": "VLESS gRPC TLS",
        "vless-xhttp-reality-selfsteal": "VLESS XHTTP REALITY self-steal",
    }
    try:
        protocol_options = [
            (key, ("🧪 " if key in {
                "vless-grpc-tls", "vless-xhttp-reality-selfsteal",
            } else "✅ ") + value)
            for key, value in protocols.items()
        ]
        protocol = ui.menu(
            "Создание подключения",
            "✅ рабочий профиль  •  🧪 испытательный профиль",
            protocol_options, cancel="Назад",
        )
        state = load(STATE)
        country = str(state.get("node_country", "")).upper()
        flag = country_flag(country) if re.fullmatch(r"[A-Z]{2}", country) else "🏳"
        trial_mark = "🧪 " if protocol in {
            "vless-grpc-tls", "vless-xhttp-reality-selfsteal",
        } else ""
        default_name = f"{flag} {trial_mark}ПРЯМОЙ • {protocols[protocol]} 443"
        name = ui.input("Название подключения", "Понятное название в подписке:", default_name).strip()
        if protocol in ("vless-xhttp-tls", "vless-ws-tls", "vless-grpc-tls"):
            domain_mode = ui.menu(
                "Домен подключения",
                "Основной домен не требует нового сертификата. Отдельный поддомен должен "
                "уже указывать на IP этой ноды; сертификат и Nginx настроятся автоматически.",
                [
                    ("primary", f"✅ Основной домен: {state['domains']['primary']}"),
                    ("custom", "➕ Указать отдельный поддомен"),
                ], cancel="Назад",
            )
            domain = (
                str(state["domains"]["primary"])
                if domain_mode == "primary" else ui.input(
                    "Отдельный поддомен",
                    "Введите домен без https://. Его A-запись должна указывать на эту ноду:",
                ).strip()
            )
        else:
            domain = ui.input(
                "REALITY-домен",
                "Введите отдельный поддомен, который уже указывает на эту ноду.\n"
                "Занятый другим REALITY-профилем домен использовать нельзя:",
            ).strip()
        users = managed_user_list()
        selected = ui.checklist(
            "Пользователи подключения",
            "Выберите пользователей, которым подключение сразу попадёт в подписку. "
            "Можно оставить список пустым и назначить доступ позже из карточки пользователя.",
            [
                (str(item["sub_id"]), str(item["name"]), bool(item.get("owner")))
                for item in users
            ],
        )
    except Cancelled:
        return
    arguments = ["--protocol", protocol, "--name", name, "--domain", domain]
    for sub_id in sorted(selected):
        arguments.extend(["--sub-id", sub_id])
    plan = connection_command("create-preview", *arguments)
    details = "\n".join([
        f"Название: {plan['name']}", f"Протокол: {protocols[protocol]}",
        f"Домен: {plan['domain']}",
        "Сертификат: " + (
            "используется существующий" if plan.get("certificate") == "existing"
            else "будет выпущен отдельный и настроен Nginx"
        ),
        "Пользователи: " + (", ".join(plan["users"]) if plan["users"] else "пока не назначены"), "",
        "Будут созданы внутренний listener Xray, маршрут Nginx и резервная копия.",
        "После применения проверяются Xray, Nginx, маршрутизация и подписки.",
        "При ошибке новое подключение удаляется автоматически.",
    ])
    if not ui.yesno("Применить подключение", details, yes="Создать", no="Отмена"):
        return
    result = connection_command("create", *arguments)
    ui.textbox("Подключение создано", "\n".join([
        f"✅ {result['name']}", f"ID: {result['id']}",
        f"Внутренний порт: {result['internal_port']}",
        "Пользователи: " + (", ".join(result["users"]) if result["users"] else "пока не назначены"), "",
        "Конфигурации проверены, подключение добавлено в выбранные подписки.",
        f"Резервная копия: {result['backup']}",
    ]))


def connection_detail_menu(ui: UI, identifier: int) -> None:
    while True:
        rows = connection_command("list")
        row = next((item for item in rows if int(item["id"]) == identifier), None)
        if row is None:
            return
        marker = "🟢 [ВКЛ]" if row["enabled"] else "⚪ [ВЫКЛ]"
        domain = row.get("domain") or "основной домен ноды"
        items = [
            ("rename", "✏️ Изменить название"),
            ("toggle", "⏸ Отключить" if row["enabled"] else "▶ Включить"),
            ("health", "🩺 Выполнить проверку"),
        ]
        if row.get("managed"):
            items.append(("delete", "🗑 Удалить подключение"))
        details = "\n".join([
            f"Состояние: {marker}", f"Протокол: {row['protocol']}",
            f"Транспорт: {row['network']}",
            f"Защита: {row.get('public_security', row['security'])}",
            f"Домен: {domain}", f"Внутренний порт: {row['port']}",
            f"Пользователей: {row['clients']}",
        ])
        try:
            choice = ui.menu(row["name"], details, items, cancel="Назад к подключениям")
        except Cancelled:
            return
        if choice == "rename":
            try:
                value = ui.input(
                    "Название подключения",
                    "Флаг страны будет добавлен автоматически:", row["name"],
                ).strip()
            except Cancelled:
                continue
            result = connection_command(
                "set-name", "--id", str(identifier), "--name", value,
            )
            ui.message("Название изменено", f"{result['name']}\nРезервная копия: {result['backup']}")
        elif choice == "toggle":
            action = "Отключить" if row["enabled"] else "Включить"
            if ui.yesno(
                f"{action} подключение",
                f"{row['name']}\n\nПеред изменением будет создана резервная копия.",
                yes=action, no="Отмена",
            ):
                result = connection_command(
                    "set-enabled", "--id", str(identifier),
                    "--enabled", "no" if row["enabled"] else "yes",
                )
                ui.message(
                    "Готово",
                    f"Состояние: {'включено' if result['enabled'] else 'отключено'}\n"
                    f"Резервная копия: {result['backup']}",
                )
        elif choice == "health":
            result = connection_command("health", "--id", str(identifier))
            labels = {
                "3x-ui": "Запись в 3X-UI", "xray_listener": "Порт Xray",
                "nginx": "Конфигурация Nginx", "dns": "DNS домена",
                "subscriptions": "Подписки пользователей",
            }
            lines = [
                f"{'✅' if value else '❌'} {labels.get(key, key)}"
                for key, value in result["checks"].items()
            ]
            ui.textbox(
                "Проверка подключения",
                "\n".join([f"{'✅ Исправно' if result['healthy'] else '❌ Найдены ошибки'}", "", *lines]),
            )
        elif choice == "delete":
            try:
                confirmation = ui.input(
                    "Удаление подключения",
                    "Будут удалены подключение, маршрут Nginx и ссылки из подписок.\n"
                    "Резервная копия будет сохранена. Для подтверждения введите: УДАЛИТЬ",
                ).strip().upper()
            except Cancelled:
                continue
            if confirmation != "УДАЛИТЬ":
                ui.message("Удаление отменено", "Подключение не изменено.")
                continue
            result = connection_command("delete", "--id", str(identifier))
            certificate_note = ""
            if result.get("certificate_removed") is False:
                certificate_note = (
                    "\n⚠ Подключение удалено, но неиспользуемый сертификат Certbot "
                    "не удалось очистить автоматически."
                )
            ui.message(
                "Подключение удалено",
                f"{result['name']}\nАрхив: {result['archive']}\n"
                f"Резервная копия: {result['backup']}{certificate_note}",
            )
            return


def connections_menu(ui: UI) -> None:
    while True:
        rows = connection_command("list")
        items = [
            ("__create__", "➕ Создать новое подключение"),
            ("__trials__", "🧪 Испытательные профили"),
            ("__repair_users__", "🧹 Проверить пользователей"),
            ("__country__", "🏳 Страна ноды и флаги"),
        ]
        for row in rows:
            marker = "🟢" if row["enabled"] else "🔴"
            label = f"{marker} {row['name']} • пользователей: {row['clients']}"
            items.append((str(row["id"]), label))
        try:
            choice = ui.menu("Подключения главной ноды", f"Проверенных профилей: {len(rows)}", items, cancel="Назад")
        except Cancelled:
            return
        if choice == "__create__":
            create_connection_wizard(ui)
            continue
        if choice == "__trials__":
            trial_profiles_menu(ui)
            continue
        if choice == "__repair_users__":
            if not ui.yesno(
                "Проверка всех пользователей",
                "Будут проверены все подключения и все пользователи. Старые дубликаты "
                "и невидимые записи удалятся, параметры транспорта восстановятся, а "
                "подписки пройдут повторную проверку. Перед каждым изменением создаётся "
                "резервная копия.",
                yes="Проверить и исправить", no="Отмена",
            ):
                continue
            result = connection_command("repair-users")
            lines = ["✅ Все подключения и пользователи проверены", ""]
            for item in result["connections"]:
                users = ", ".join(item["users"]) if item["users"] else "нет пользователей"
                cleaned = f"; удалено старых записей: {item['removed_stale']}" if item["removed_stale"] else ""
                lines.append(f"✅ {item['name']}: {users}{cleaned}")
            ui.textbox("Целостность восстановлена", "\n".join(lines))
            continue
        if choice == "__country__":
            current = str(load(STATE).get("node_country", "")) if STATE.exists() else ""
            code = ui.input(
                "Страна ноды", "Двухбуквенный код страны, например FI, DE или NL:", current
            ).strip().upper()
            if not re.fullmatch(r"[A-Z]{2}", code):
                ui.message("Некорректная страна", "Введите две латинские буквы, например FI.")
                continue
            if ui.yesno(
                "Изменить флаги", f"Назначить этой ноде {country_flag(code)} {code} и переименовать три профиля?",
                yes="Применить", no="Отмена",
            ):
                result = connection_command("set-country", "--country", code)
                ui.textbox("Страна ноды обновлена", "\n".join([
                    f"Нода: {result['flag']} {result['country']}", "",
                    *result["connections"], "", f"Резервная копия: {result['backup']}",
                ]))
            continue
        connection_detail_menu(ui, int(choice))


def mtproto_user_menu(ui: UI, user: dict) -> None:
    while True:
        if not user["assigned"]:
            if ui.yesno(
                "Назначить MTProto",
                f"Создать отдельный секрет Telegram для пользователя «{user['name']}»?",
                yes="Создать", no="Назад",
            ):
                mtproto_command("assign", "--sub-id", user["sub_id"])
                user["assigned"], user["enabled"] = True, True
                ui.message("Готово", "Отдельный секрет создан. Теперь можно показать ссылку подключения.")
            return
        marker = "🟢 [ВКЛ]" if user["enabled"] else "⚪ [ВЫКЛ]"
        try:
            choice = ui.menu(
                f"MTProto • {user['name']}", f"Состояние: {marker}", [
                    ("link", "🔗 Показать личную ссылку"),
                    ("disable" if user["enabled"] else "enable",
                     "⏸ Отключить MTProto" if user["enabled"] else "▶ Включить MTProto"),
                    ("rotate", "🔄 Заменить секрет и старую ссылку"),
                    ("unassign", "🗑 Полностью отозвать MTProto"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "link":
            result = mtproto_command("link", "--sub-id", user["sub_id"])
            ui.textbox("Личная ссылка MTProto", "\n".join([
                f"Пользователь: {result['name']}", "",
                result["link"], "",
                "Не публикуйте эту ссылку: она содержит личный секрет пользователя.",
            ]))
        elif choice in ("enable", "disable"):
            enable = choice == "enable"
            if ui.yesno(
                "Изменить доступ",
                f"{'Включить' if enable else 'Отключить'} MTProto для «{user['name']}»?",
                yes="Применить", no="Отмена",
            ):
                mtproto_command(choice, "--sub-id", user["sub_id"])
                user["enabled"] = enable
        elif choice == "rotate":
            if ui.yesno(
                "Заменить секрет",
                "Старая ссылка сразу перестанет работать. Создать новую?",
                yes="Заменить", no="Отмена",
            ):
                mtproto_command("rotate", "--sub-id", user["sub_id"])
                user["enabled"] = True
                result = mtproto_command("link", "--sub-id", user["sub_id"])
                ui.textbox("Новая ссылка MTProto", result["link"])
        elif choice == "unassign":
            if ui.yesno(
                "Отозвать MTProto",
                "Личный секрет и старая ссылка перестанут работать. Продолжить?",
                yes="Отозвать", no="Отмена",
            ):
                mtproto_command("unassign", "--sub-id", user["sub_id"])
                user["assigned"], user["enabled"] = False, False
                ui.message("MTProto отозван", "Личная ссылка пользователя удалена.")
                return


def user_components_menu(ui: UI, user: dict) -> None:
    while True:
        report = user_command("access-status", "--sub-id", user["sub_id"])
        available_connections = connection_command("list")
        assigned_ids = {int(item["inbound_id"]) for item in report["connections"]}
        items = [(
            "connections",
            f"🔌 Подключения — назначено {len(assigned_ids)} из {len(available_connections)}",
        )]
        items.append(("bulk-connections", "➕ Назначить несколько подключений"))
        items.append(("bulk-revoke", "➖ Убрать выбранные из подписки"))
        items.append(("bulk-disable", "⏸ Приостановить выбранные (останутся в подписке)"))
        items.append(("bulk-enable", "▶ Включить приостановленные подключения"))
        lampac_enabled = bool(report["lampac"]["enabled"])
        lampac_assigned = bool(report["lampac"].get("assigned", True))
        lampac_marker = "⚪" if not lampac_assigned else ("🟢" if lampac_enabled else "🔴")
        items.append(("lampac", f"{lampac_marker} Lampac"))
        ts = report.get("torrserver", {})
        ts_marker = "⚪" if not ts.get("assigned") else ("🟢" if ts.get("enabled") else "🔴")
        if load(STATE).get("domains", {}).get("torrserver"):
            items.append(("torrserver", f"{ts_marker} TorrServer"))
        mt_report = mtproto_command("status")
        mt_user = next(
            (item for item in mt_report.get("users", []) if item["sub_id"] == user["sub_id"]),
            None,
        )
        if mt_report.get("installed") and mt_user is not None:
            marker = "⚪" if not mt_user["assigned"] else ("🟢" if mt_user["enabled"] else "🔴")
            items.append(("mtproto", f"{marker} Telegram MTProto"))
        try:
            choice = ui.menu(
                f"Подключения и сервисы • {user['name']}",
                "Выберите, чем управлять.\n"
                "🟢 работает  •  🔴 приостановлено  •  ⚪ не выдано",
                items, cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "connections":
            try:
                selected = ui.menu(
                    f"Подключения • {user['name']}",
                    "Выберите подключение для управления.\n"
                    "🟢 включено  •  🔴 временно отключено  •  ⚪ не назначено",
                    [
                        (
                            str(row["id"]),
                            (
                                f"{user_connection_marker(user_connection_state(report, int(row['id'])))} "
                                f"{row['name']}"
                            ),
                        )
                        for row in available_connections
                    ], cancel="Назад",
                )
            except Cancelled:
                continue
            selected_connection = next(
                row for row in available_connections if str(row["id"]) == selected
            )
            manage_user_connection(ui, user, selected_connection)
            continue
        if choice == "bulk-connections":
            assign_user_connections_bulk(ui, user, report, available_connections)
            continue
        if choice == "bulk-revoke":
            revoke_user_connections_bulk(ui, user, report, available_connections)
            continue
        if choice in {"bulk-disable", "bulk-enable"}:
            toggle_user_connections_bulk(ui, user, report, available_connections,
                                         enable=choice == "bulk-enable")
            continue
        if choice == "mtproto" and mt_user is not None:
            mtproto_user_menu(ui, mt_user)
            continue
        if choice == "lampac":
            enabled = not lampac_enabled
            label = "Включить" if enabled else "Отключить"
            if ui.yesno(
                "Доступ к Lampac", f"{label} Lampac для «{user['name']}»?",
                yes=label, no="Отмена",
            ):
                user_command(
                    "set-lampac", "--sub-id", user["sub_id"],
                    "--enabled", "yes" if enabled else "no",
                )
            continue
        if choice == "torrserver":
            enabled = not bool(ts.get("enabled"))
            label = "Включить" if enabled else "Отключить"
            if ui.yesno(
                "Доступ к TorrServer", f"{label} TorrServer для «{user['name']}»?",
                yes=label, no="Отмена",
            ):
                result = user_command(
                    "set-torrserver", "--sub-id", user["sub_id"],
                    "--enabled", "yes" if enabled else "no",
                )
                if enabled:
                    ui.textbox("Доступ TorrServer", "\n".join([
                        result["url"], f"Логин: {result['username']}",
                        f"Пароль: {result['password']}",
                    ]))
            continue
def mtproto_menu(ui: UI) -> None:
    while True:
        report = mtproto_command("status")
        if not report["installed"]:
            primary = str(load(STATE)["domains"]["primary"])
            default = f"tg.{primary}"
            try:
                choice = ui.menu(
                    "Telegram MTProto", "MTProto ещё не установлен на этой ноде.", [
                        ("install", "➕ Установить MTProto за доменом"),
                    ], cancel="Назад",
                )
            except Cancelled:
                return
            domain = ui.input(
                "Домен MTProto", "DNS A-запись должна указывать на IP этой ноды:", default
            ).strip().lower()
            if not ui.yesno(
                "Установить MTProto",
                f"Домен: {domain}\nПорт: 443\nМаскировка: Lampac\n\n"
                "Будет выпущен сертификат и создан личный секрет владельца.",
                yes="Установить", no="Отмена",
            ):
                continue
            result = mtproto_command("install", "--domain", domain)
            ui.textbox("MTProto установлен", "\n".join([
                "🟢 Подключение запущено и проверено.", "",
                f"Домен: {result['domain']}", "Порт: 443",
                f"Резервная копия: {result['backup']}",
            ]))
            continue
        users = report["users"]
        assigned = sum(bool(user["assigned"]) for user in users)
        items = []
        for user in users:
            marker = "⚪"
            if user["assigned"]:
                marker = "🟢" if user["enabled"] else "🔴"
            items.append((user["sub_id"], f"{marker} {user['name']}"))
        try:
            choice = ui.menu(
                "Telegram MTProto",
                f"🟢 Сервер работает: {report.get('dial_domain') or report['domain']}:{report.get('port', 443)}\n"
                f"Личные секреты: {assigned} из {len(users)}",
                items, cancel="Назад",
            )
        except Cancelled:
            return
        mtproto_user_menu(ui, next(user for user in users if user["sub_id"] == choice))


NODE_STATUS_LABELS = {
    "local": "🟢 [ЭТА НОДА]",
    "healthy": "🟢 [ГОТОВА]",
    "pending-verification": "🟡 [ПРОВЕРКА]",
    "unhealthy": "🔴 [СБОЙ]",
}


def node_record_text(record: dict) -> str:
    domains = record.get("domains") or {}
    domain_names = {
        'camouflage':'Сайт / HTTPS', 'panel':'Панель управления',
        'subscription':'Подписки', 'sub':'Подписки',
        'reality_auto_raw':'AUTO REALITY • RAW', 'reality_auto_xhttp':'AUTO REALITY • XHTTP',
        'reality_direct':'Прямой вход REALITY', 'reality_primary':'Основной вход REALITY',
        'reality_secondary':'Дополнительный вход REALITY', 'reality_relay':'Межсерверный REALITY',
        'lampac':'Lampac', 'torrserver':'TorrServer', 'mtproto':'Telegram MTProto',
    }
    capabilities = {
        'direct':'Прямые подключения пользователей',
        'relay-inbound':'Приём межсерверных подключений',
        'cascade-entry':'Входная нода каскада', 'cascade-exit':'Выходная нода каскада',
        'transit':'Передача трафика между нодами',
        'optional-cascade':'Каскад по выбору', 'ru-routing':'Маршрутизация российских ресурсов',
    }
    lines = [
        f"{country_flag(str(record.get('country', '')))} {record.get('name', 'Нода')}",
        f"Роль: {record.get('role_label', record.get('role', '—'))}",
        f"Состояние: {NODE_STATUS_LABELS.get(str(record.get('status')), record.get('status', '—'))}",
        f"Доступ: {'🟢 включён' if record.get('enabled', True) else '🔴 отключён'}",
        f"IPv4: {record.get('ipv4') or 'нет'}",
        f"IPv6: {record.get('ipv6') or 'нет'}", "", "🌐 ДОМЕНЫ",
    ]
    for key,value in sorted(domains.items()):
        lines.extend([domain_names.get(key, 'Дополнительный домен (' + key + ')') + ':', str(value)])
    lines += ["", "🔗 ВОЗМОЖНОСТИ"]
    lines += ['• ' + capabilities.get(str(c), 'Дополнительная возможность (' + str(c) + ')') for c in record.get('capabilities') or []]
    last = record.get("last_check") or {}
    if last:
        lines.extend(["", 'Последняя сохранённая проверка: ' + guard_event_time(last.get('checked_at')),
                      'Это дата сохранённого результата, не проверка сейчас.'])
    return "\n".join(lines)


def node_probe_text(report: dict) -> str:
    lines = [
        "🟢 Нода отвечает" if report.get("status") == "healthy" else "🔴 Проверка не пройдена",
        "", "DNS:",
    ]
    for item in report.get("dns", {}).values():
        mark = "✅" if item.get("ok") else "❌"
        addresses = ", ".join(item.get("addresses") or []) or "не разрешается"
        lines.append(f"  {mark} {item.get('domain')} → {addresses}")
    lines.extend(["", "TCP 443:"])
    for address, item in report.get("tcp_443", {}).items():
        lines.append(f"  {'✅' if item.get('ok') else '❌'} {address}:443")
    return "\n".join(lines)


def create_node_invite_menu(ui: UI) -> None:
    invite = node_registry_command("invite-create", "--ttl", "900")
    ui.textbox(
        "Одноразовый код подключения",
        "\n".join([
            "Передайте этот код администратору дополнительной ноды:",
            "",
            str(invite["code"]),
            "",
            f"Действует до: {invite['expires_at']}",
            "Код подходит только для одной регистрации и затем уничтожается.",
            "Он не даёт доступа к пользователям, подключениям или командной оболочке.",
        ]),
    )


def connect_to_primary_menu(ui: UI) -> None:
    state = load(STATE)
    if state.get("role") == "primary":
        raise ValueError("главную ноду нельзя подключить к другой главной ноде")
    primary = valid_nonempty(
        ui, "Подключение к главной ноде",
        "HTTPS-адрес главной ноды, например https://gateway.example:",
    )
    default_name = f"{country_flag(str(state.get('node_country', '')))} {state.get('node_country', 'Дополнительная')} нода".strip()
    name = valid_nonempty(
        ui, "Название ноды", "Так нода будет отображаться на главном сервере:", default_name,
    )
    code = ui.secret(
        "Одноразовый код",
        "Введите код подключения, созданный на главной ноде. Символы не отображаются. Код действует 15 минут и используется один раз.",
    )
    descriptor, temporary = tempfile.mkstemp(prefix=".dkbox-enroll-code.", dir=RUNTIME)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(code + "\n")
        os.chmod(temporary, 0o600)
        result = subprocess.run([
            sys.executable, str(NODE_ENROLLMENT_CLIENT),
            "--primary", primary, "--name", name, "--code-file", temporary,
        ], capture_output=True, text=True, check=False)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "Главная нода отклонила регистрацию").strip())
    response = json.loads(result.stdout)
    guard_peers = response.get('guard_peers') or {}
    ui.textbox(
        "Нода зарегистрирована",
        "\n".join([
            "🟢 Главная нода приняла и проверила дополнительную ноду.",
            f"ID ноды: {response.get('node_id')}",
            f"Отпечаток: {response.get('identity_fingerprint')}",
            f"Подключений синхронизировано: {response.get('synced_profiles', 0)} из 5",
            f"Добавлены владельцу: {'да' if response.get('owner_assigned') else 'нет'}",
            "Служебная связь: " + (
                "🟢 работает" if (response.get("node_control") or {}).get("active") else
                "🟡 требует запуска: " + str((response.get("node_control") or {}).get("message", "проверьте службу"))
            ),
            "Guard на главной: " + ("🟢 исключение настроено" if
                (guard_peers.get('primary') or {}).get('state') == 'configured' else
                "🟡 в очереди до минуты" if
                (guard_peers.get('primary') or {}).get('state') == 'queued' else
                "🟡 требуется проверка"),
            "Guard на дополнительной: " + ("🟢 исключение настроено" if
                (guard_peers.get('additional') or {}).get('state') == 'configured' else
                "🟡 требуется проверка"),
            "",
            "Нода уже отображается в главной 3X-UI. Все пять прямых профилей доступны владельцу.",
        ]),
    )


def register_node_menu(ui: UI) -> None:
    name = valid_nonempty(ui, "Регистрация ноды", "Понятное название, например «Нидерланды 1»:")
    role = ui.menu(
        "Роль ноды",
        "Роль задаёт первоначальные возможности, но не запрещает создавать каскады позже.",
        [
            ("entry", "🇷🇺 Входная нода"),
            ("exit", "🌍 Выходная/транзитная нода"),
            ("direct", "🔌 Универсальная дополнительная нода"),
        ], cancel="Назад",
    )
    country = valid_nonempty(
        ui, "Страна ноды", "Двухбуквенный код страны, например NL:", detect_country() or "NL",
    ).upper()
    ipv4 = valid_nonempty(ui, "Адрес ноды", "Публичный IPv4 дополнительной VPS:")
    ipv6 = ui.input("IPv6 ноды", "Публичный IPv6. Если его нет, оставьте поле пустым.")
    domains = {
        "camouflage": valid_nonempty(ui, "Домены ноды", "Домен сайта или Lampac:"),
        "panel": valid_nonempty(ui, "Домены ноды", "Домен панели 3X-UI:"),
        "reality_direct": valid_nonempty(ui, "Домены ноды", "SNI REALITY прямого подключения:"),
        "reality_relay": valid_nonempty(ui, "Домены ноды", "SNI REALITY межсерверного подключения:"),
    }
    arguments = ["--name", name, "--role", role, "--country", country, "--ipv4", ipv4]
    if ipv6:
        arguments.extend(["--ipv6", ipv6])
    for key, value in domains.items():
        arguments.extend(["--domain", f"{key}={value}"])
    plan = node_registry_command("plan-add", *arguments)
    preview = (
        node_record_text(plan["record"])
        + "\n\nНа этом этапе сохраняются только публичные сведения. "
        "Подключения не публикуются, каскады не изменяются, секреты не запрашиваются."
    )
    if not ui.yesno("Зарегистрировать ноду", preview, yes="Зарегистрировать", no="Назад"):
        return
    result = node_registry_command(
        "add", *arguments, "--confirm-sha256", str(plan["confirm_sha256"]),
    )
    ui.textbox(
        "Нода зарегистрирована",
        node_record_text(result["record"])
        + "\n\n🟡 Теперь выполните проверку ноды. До успешной проверки её подключения "
        "не должны добавляться пользователям.",
    )


def run_node_service_job(
    ui: UI, node_id: str, action: str, payload: dict | None = None,
    title: str = "Управление службой ноды",
) -> dict:
    queued = node_job_command(
        "create", "--node", node_id, "--action", action,
        "--payload", json.dumps(payload or {}, ensure_ascii=False),
    )
    return wait_for_node_job(ui, str(queued["id"]), title=title)


REMOTE_SERVICES_CACHE: dict[str, dict] = {}


def store_remote_services_report(node_id: str, report: dict) -> dict:
    value = json.loads(json.dumps(report))
    value["checked_at"] = int(value.get("checked_at", 0) or time.time())
    REMOTE_SERVICES_CACHE[node_id] = value
    return value


def remote_services_report(
    ui: UI, node_id: str, *, force: bool = False,
    title: str = "Проверка служб дополнительной ноды", max_age: int = 60,
) -> dict:
    cached = REMOTE_SERVICES_CACHE.get(node_id)
    if not force and cached:
        checked = int(cached.get("checked_at", 0) or 0)
        if checked and int(time.time()) - checked <= max_age:
            return cached
    report = run_node_service_job(
        ui, node_id, "services-status", title=title,
    ).get("result") or {}
    return store_remote_services_report(node_id, report)


def merge_remote_services_report(node_id: str, section: str, value: dict) -> dict:
    report = REMOTE_SERVICES_CACHE.setdefault(node_id, {"checked_at": int(time.time())})
    current = report.get(section)
    merged = dict(current) if isinstance(current, dict) else {}
    merged.update(value)
    report[section] = merged
    report["checked_at"] = int(time.time())
    return report


def remote_report_age_label(report: dict) -> str:
    checked = int(report.get("checked_at", 0) or 0)
    if not checked:
        return "время проверки неизвестно"
    age = max(0, int(time.time()) - checked)
    if age < 60:
        return f"проверено {age} сек. назад"
    return f"проверено {age // 60} мин. назад"


def remote_services_status_text(report: dict) -> str:
    lampac = report.get("lampac") or {}
    embedded = report.get("embedded_torrserver") or {}
    standalone = report.get("standalone_torrserver") or {}
    enabled_modules = [
        str(item.get("label") or item.get("key"))
        for item in (lampac.get("modules") or []) if item.get("enabled")
    ]
    lines = ["ФАКТИЧЕСКОЕ СОСТОЯНИЕ", remote_report_age_label(report), ""]
    if lampac.get("installed"):
        lines.extend([
            "🟢 Lampac работает" if lampac.get("service") else "🔴 Lampac не работает",
            "Модули: " + (", ".join(enabled_modules) if enabled_modules else "все отключены"),
        ])
    else:
        lines.append("⚪ Lampac не установлен")
    if embedded.get("available"):
        lines.extend([
            "", "Встроенный TorrServer Lampac:",
            "  🟢 работает" if embedded.get("service") else "  🔴 не работает",
            f"  Кеш: {embedded.get('cache_mb', 0)} МБ",
        ])
    else:
        lines.extend(["", "⚪ Встроенный TorrServer не включён"])
    if standalone.get("available"):
        lines.extend([
            "", "Отдельный TorrServer:",
            "  🟢 работает" if standalone.get("service") else "  🔴 не работает",
            "  🟢 защита настроек работает" if standalone.get("guard") else "  🔴 защита настроек не работает",
            f"  Кеш: {standalone.get('cache_mb', 0)} МБ",
            f"  Учётных записей: {standalone.get('accounts', 0)}",
            "  Автоочистка: " + cleanup_delay_label(
                int(standalone.get("cleanup_delay", 0)), bool(standalone.get("cleanup_timer")),
            ),
        ])
    else:
        lines.extend(["", "⚪ Отдельный TorrServer не установлен"])
    return "\n".join(lines)


def remote_lampac_menu(ui: UI, node_id: str) -> None:
    while True:
        full_report = remote_services_report(ui, node_id, title="Состояние Lampac")
        report = full_report.get("lampac") or {}
        if not report.get("installed"):
            ui.textbox("Lampac дополнительной ноды", "⚪ На выбранной ноде Lampac не установлен.")
            return
        modules = [item for item in (report.get("modules") or []) if isinstance(item, dict)]
        enabled = sum(bool(item.get("enabled")) for item in modules)
        auth = report.get("auth") or {}
        try:
            choice = ui.menu(
                "Lampac дополнительной ноды",
                "\n".join([
                    "🟢 Lampac работает" if report.get("service") else "🔴 Lampac не работает",
                    remote_report_age_label(full_report),
                    f"Активно модулей: {enabled} из {len(modules)}",
                    "Авторизация: " + ("🟢 вход по кодам" if auth.get("enabled") else "🟡 открытый доступ"),
                    f"Пользователей Lampac: {auth.get('users', 0)}",
                    "Клиентская политика: " + ("🟢 применена" if report.get("client_policy") else "🔴 требует исправления"),
                ]),
                [
                    ("modules", "🧩 Включить или отключить модули"),
                    ("auth", "🔐 Изменить авторизацию Lampac"),
                    ("restart", "🔄 Перезапустить Lampac и проверить модули"),
                    ("refresh", "📊 Обновить состояние"),
                ], cancel="К службам ноды",
            )
        except Cancelled:
            return
        if choice == "refresh":
            remote_services_report(ui, node_id, force=True, title="Обновление состояния Lampac")
            continue
        if choice == "modules":
            try:
                selected = ui.checklist(
                    "Модули Lampac дополнительной ноды",
                    "Пробел — изменить отметку; Enter — применить показанный набор.\n"
                    "Lampac будет перезапущен и проверен. При ошибке конфигурация откатится.",
                    [
                        (str(item.get("key")), str(item.get("label") or item.get("key")), bool(item.get("enabled")))
                        for item in modules if item.get("key")
                    ],
                )
            except Cancelled:
                continue
            if not ui.yesno(
                "Применить модули Lampac",
                "Изменение относится только к выбранной ноде.\n"
                "Перед применением будет создана резервная копия, затем Lampac перезапустится.",
                yes="Применить", no="Отмена",
            ):
                continue
            result = (run_node_service_job(
                ui, node_id, "lampac-modules-apply", {"enabled": sorted(selected)},
                title="Применение модулей Lampac",
            ).get("result") or {})
            remote_services_report(
                ui, node_id, force=True, title="Проверка Lampac после изменения модулей",
            )
            ui.textbox("Модули Lampac", "\n".join([
                "🟢 Набор модулей применён и проверен.",
                f"Резервная копия: {result.get('backup') or 'создана на дополнительной ноде'}",
            ]))
        elif choice == "auth":
            target = not bool(auth.get("enabled"))
            active_sensitive = [
                str(item.get("label") or item.get("key"))
                for item in modules
                if item.get("enabled") and item.get("key") in {"adult", "torrserver"}
            ]
            warning = ""
            if not target:
                warning = (
                    "\n\n🚨 Lampac станет доступен без пользовательского кода."
                    + ("\nОткрыты чувствительные модули: " + ", ".join(active_sensitive) if active_sensitive else "")
                )
            if not ui.yesno(
                "Изменить авторизацию Lampac",
                ("Включить вход пользователей по личным кодам?" if target else "Отключить вход по кодам?")
                + warning + "\n\nПеред изменением будет создана резервная копия.",
                yes="Включить защиту" if target else "Да, открыть доступ", no="Отмена",
            ):
                continue
            result = run_node_service_job(
                ui, node_id, "lampac-auth-set", {"enabled": target},
                title="Настройка авторизации Lampac",
            ).get("result") or {}
            lampac = dict((REMOTE_SERVICES_CACHE.get(node_id) or {}).get("lampac") or {})
            lampac["auth"] = result
            merge_remote_services_report(node_id, "lampac", lampac)
            ui.textbox("Авторизация Lampac", "\n".join([
                "🟢 Вход по кодам включён." if result.get("enabled") else "🟡 Lampac работает без входа по кодам.",
                f"Пользователей сохранено: {result.get('users', 0)}",
                f"Резервная копия: {result.get('backup') or 'создана на дополнительной ноде'}",
            ]))
        elif choice == "restart":
            if ui.yesno(
                "Перезапустить Lampac",
                "Текущий просмотр на выбранной ноде кратковременно прервётся.\n"
                "После запуска агент проверит все настроенные модули.",
                yes="Перезапустить", no="Отмена",
            ):
                result = run_node_service_job(
                    ui, node_id, "lampac-restart", title="Перезапуск Lampac",
                ).get("result") or {}
                merge_remote_services_report(node_id, "lampac", result)
                ui.textbox(
                    "Lampac дополнительной ноды",
                    "🟢 Lampac перезапущен и модули проверены."
                    if result.get("service") else "🔴 Lampac не подтвердил готовность.",
                )


def remote_embedded_torrserver_menu(ui: UI, node_id: str) -> None:
    while True:
        services = remote_services_report(
            ui, node_id, title="Состояние встроенного TorrServer",
        )
        report = services.get("embedded_torrserver") or {}
        if not report.get("available"):
            ui.textbox(
                "Встроенный TorrServer",
                "⚪ Модуль TorrServer не включён в Lampac этой ноды.\n\n"
                "Включить его можно в разделе модулей Lampac.",
            )
            return
        try:
            choice = ui.menu(
                "Встроенный TorrServer Lampac",
                "\n".join([
                    "🟢 Работает" if report.get("service") else "🔴 Не работает",
                    remote_report_age_label(services),
                    "Защита настроек: " + ("🟢 работает" if report.get("guard") else "🔴 требует проверки"),
                    f"Кеш: {report.get('cache_mb', 0)} МБ",
                    f"Тайм-аут отключения: {report.get('disconnect_seconds', 0)} сек.",
                ]),
                [
                    ("cache", f"🧠 Изменить кеш • сейчас {report.get('cache_mb', 0)} МБ"),
                    ("restart", "🔄 Перезапустить Lampac и встроенный TorrServer"),
                    ("refresh", "📊 Обновить состояние"),
                ], cancel="К службам ноды",
            )
        except Cancelled:
            return
        if choice == "refresh":
            remote_services_report(
                ui, node_id, force=True, title="Обновление встроенного TorrServer",
            )
            continue
        if choice == "cache":
            value = ui.input(
                "Кеш встроенного TorrServer", "Введите целое число от 32 до 65536 МБ:",
                str(report.get("cache_mb", 64)),
            )
            if not value.isdigit() or not 32 <= int(value) <= 65536:
                ui.message("Некорректный размер", "Введите целое число от 32 до 65536 МБ.")
                continue
            if ui.yesno(
                "Изменить кеш", f"Установить кеш {value} МБ? Lampac кратковременно перезапустится.",
                yes="Применить", no="Отмена",
            ):
                result = run_node_service_job(
                    ui, node_id, "torrserver-embedded-set-cache", {"mb": int(value)},
                    title="Настройка встроенного TorrServer",
                ).get("result") or {}
                merge_remote_services_report(node_id, "embedded_torrserver", result)
                ui.textbox("Кеш обновлён", "\n".join([
                    f"🟢 Новый размер: {result.get('cache_mb', value)} МБ",
                    f"Резервная копия: {result.get('backup') or 'создана на дополнительной ноде'}",
                ]))
        elif choice == "restart" and ui.yesno(
            "Перезапустить встроенный TorrServer",
            "Текущие просмотры на выбранной ноде кратковременно прервутся.",
            yes="Перезапустить", no="Отмена",
        ):
            result = run_node_service_job(
                ui, node_id, "torrserver-embedded-restart", title="Перезапуск встроенного TorrServer",
            ).get("result") or {}
            merge_remote_services_report(node_id, "embedded_torrserver", result)
            ui.textbox(
                "Встроенный TorrServer",
                "🟢 Lampac и встроенный TorrServer перезапущены."
                if result.get("service") else "🔴 Служба не подтвердила готовность.",
            )


def remote_standalone_torrserver_menu(ui: UI, node_id: str) -> None:
    cleanup_choices = [
        (1800, "30 минут"), (7200, "2 часа"), (21600, "6 часов"),
        (86400, "1 сутки"), (2592000, "1 месяц"), (7776000, "3 месяца"),
        (15552000, "6 месяцев"), (31104000, "12 месяцев"), (0, "не удалять автоматически"),
    ]
    while True:
        services = remote_services_report(
            ui, node_id, title="Состояние отдельного TorrServer",
        )
        report = services.get("standalone_torrserver") or {}
        if not report.get("available"):
            ui.textbox("Отдельный TorrServer", "⚪ На выбранной ноде отдельный TorrServer не установлен.")
            return
        cleanup = cleanup_delay_label(
            int(report.get("cleanup_delay", 0)), bool(report.get("cleanup_timer")),
        )
        try:
            choice = ui.menu(
                "Отдельный TorrServer дополнительной ноды",
                "\n".join([
                    "🟢 TorrServer работает" if report.get("service") else "🔴 TorrServer не работает",
                    remote_report_age_label(services),
                    "Защита настроек: " + ("🟢 работает" if report.get("guard") else "🔴 требует проверки"),
                    f"Учётных записей: {report.get('accounts', 0)}",
                    f"Кеш: {report.get('cache_mb', 0)} МБ",
                    f"Автоочистка: {cleanup}",
                    f"Ожидают истечения срока: {report.get('tracked_inactive', 0)}",
                ]),
                [
                    ("cache", f"🧠 Изменить кеш • сейчас {report.get('cache_mb', 0)} МБ"),
                    ("cleanup", f"🧹 Изменить автоочистку • {cleanup}"),
                    ("cleanup-now", "🗑 Проверить и удалить только просроченные записи"),
                    ("restart", "🔄 Перезапустить TorrServer"),
                    ("refresh", "📊 Обновить состояние"),
                ], cancel="К службам ноды",
            )
        except Cancelled:
            return
        if choice == "refresh":
            remote_services_report(
                ui, node_id, force=True, title="Обновление отдельного TorrServer",
            )
            continue
        if choice == "cache":
            value = ui.input(
                "Кеш отдельного TorrServer", "Введите целое число от 32 до 65536 МБ:",
                str(report.get("cache_mb", 64)),
            )
            if not value.isdigit() or not 32 <= int(value) <= 65536:
                ui.message("Некорректный размер", "Введите целое число от 32 до 65536 МБ.")
                continue
            if ui.yesno(
                "Изменить кеш", f"Установить кеш {value} МБ и перезапустить TorrServer?",
                yes="Применить", no="Отмена",
            ):
                result = run_node_service_job(
                    ui, node_id, "torrserver-standalone-set-cache", {"mb": int(value)},
                    title="Настройка отдельного TorrServer",
                ).get("result") or {}
                merge_remote_services_report(node_id, "standalone_torrserver", result)
                ui.textbox("Кеш обновлён", "\n".join([
                    f"🟢 Новый размер: {result.get('cache_mb', value)} МБ",
                    f"Резервная копия: {result.get('backup') or 'создана на дополнительной ноде'}",
                ]))
        elif choice == "cleanup":
            try:
                seconds = int(ui.menu(
                    "Автоочистка отдельного TorrServer",
                    "Удаляются только неактивные записи после выбранного срока. Активные просмотры сохраняются.",
                    [(str(value), label) for value, label in cleanup_choices], cancel="Назад",
                ))
            except Cancelled:
                continue
            if ui.yesno(
                "Изменить автоочистку", "Новый срок: " + cleanup_delay_label(seconds, seconds != 0),
                yes="Применить", no="Отмена",
            ):
                result = run_node_service_job(
                    ui, node_id, "torrserver-standalone-set-cleanup", {"seconds": seconds},
                    title="Настройка автоочистки TorrServer",
                ).get("result") or {}
                merge_remote_services_report(node_id, "standalone_torrserver", result)
                ui.textbox(
                    "Автоочистка обновлена",
                    "🟢 Новый срок: " + cleanup_delay_label(
                        int(result.get("cleanup_delay", seconds)), bool(result.get("cleanup_timer")),
                    ),
                )
        elif choice == "cleanup-now":
            if ui.yesno(
                "Очистить просроченные записи",
                "Будут обработаны только уже просроченные неактивные записи. Текущие просмотры не удаляются.",
                yes="Проверить и очистить", no="Отмена",
            ):
                result = run_node_service_job(
                    ui, node_id, "torrserver-standalone-cleanup-now", title="Очистка TorrServer",
                ).get("result") or {}
                merge_remote_services_report(node_id, "standalone_torrserver", result)
                ui.textbox(
                    "Очистка завершена", f"🟢 Ожидают истечения срока: {result.get('tracked_inactive', 0)}.",
                )
        elif choice == "restart" and ui.yesno(
            "Перезапустить TorrServer",
            "Текущие просмотры на выбранной ноде кратковременно прервутся.",
            yes="Перезапустить", no="Отмена",
        ):
            result = run_node_service_job(
                ui, node_id, "torrserver-standalone-restart", title="Перезапуск TorrServer",
            ).get("result") or {}
            merge_remote_services_report(node_id, "standalone_torrserver", result)
            ui.textbox(
                "Отдельный TorrServer",
                "🟢 TorrServer перезапущен." if result.get("service") else "🔴 Служба не подтвердила готовность.",
            )


def remote_node_services_menu(ui: UI, node_id: str) -> None:
    while True:
        report = remote_services_report(ui, node_id)
        lampac = report.get("lampac") or {}
        embedded = report.get("embedded_torrserver") or {}
        standalone = report.get("standalone_torrserver") or {}
        options = [("refresh", "📊 Обновить фактическое состояние")]
        if lampac.get("installed"):
            options.insert(0, ("lampac", "📺 Lampac и его модули"))
        if embedded.get("available"):
            options.insert(len(options) - 1, ("embedded", "📺 Встроенный TorrServer Lampac"))
        if standalone.get("available"):
            options.insert(len(options) - 1, ("standalone", "🎬 Отдельный TorrServer"))
        try:
            choice = ui.menu(
                "Службы дополнительной ноды", remote_services_status_text(report),
                options, cancel="К выбранной ноде",
            )
        except Cancelled:
            return
        if choice == "refresh":
            remote_services_report(ui, node_id, force=True)
        elif choice == "lampac":
            remote_lampac_menu(ui, node_id)
        elif choice == "embedded":
            remote_embedded_torrserver_menu(ui, node_id)
        elif choice == "standalone":
            remote_standalone_torrserver_menu(ui, node_id)


def one_node_menu(ui: UI, identifier: str) -> None:
    while True:
        record = node_registry_command("show", "--id", identifier)
        options = [("probe", "🩺 Проверить DNS и доступность TCP 443")]
        if identifier != "primary":
            options.append(("services", "📺 Lampac и TorrServer этой ноды"))
            options.append((
                "toggle", "⏸ Отключить ноду в реестре" if record.get("enabled", True)
                else "▶ Включить ноду в реестре",
            ))
        try:
            choice = ui.menu(
                f"Нода • {record.get('name', identifier)}",
                node_record_text(record), options, cancel="К списку нод",
            )
        except Cancelled:
            return
        if choice == "probe":
            arguments = ["probe", "--id", identifier]
            if identifier != "primary":
                arguments.append("--apply")
            ui.textbox("Проверка ноды", node_probe_text(node_registry_command(*arguments)))
        elif choice == "services":
            remote_node_services_menu(ui, identifier)
        else:
            enabled = not bool(record.get("enabled", True))
            action = "включить" if enabled else "отключить"
            if ui.yesno(
                "Изменение доступа ноды",
                f"{action.capitalize()} «{record.get('name')}» в реестре?\n\n"
                "Это не удаляет подключения и не меняет действующие каскады.",
                yes=action.capitalize(), no="Назад",
            ):
                node_registry_command(
                    "set-enabled", "--id", identifier,
                    "--enabled", "true" if enabled else "false",
                )


def cascade_plan_text(relay: dict) -> str:
    family = {
        "ipv4": "IPv4", "ipv6": "IPv6", "auto": "автоматически IPv6 → IPv4",
    }.get(str(relay.get("family", "")), "не определена")
    expected = ", ".join(relay.get("expected_egress") or []) or "не определён"
    flag = country_flag(str(relay.get("country", "")))
    return "\n".join([
        f"Маршрут: 🇷🇺 входная нода → {flag} {relay.get('country') or relay.get('exit_id')}",
        f"Межсерверная связь: {family}",
        f"Служебный выход: {relay.get('tag')}",
        f"Ожидаемый внешний IP: {expected}", "",
        "Российские домены и IP → выход через RU",
        "YouTube и остальной иностранный трафик → следующая нода", "",
        "Перед применением будет проверена конфигурация Xray.",
        "После применения мастер проверит реальные маршруты и внешний IP.",
        "При любой ошибке inbound, маршруты и Nginx восстановятся автоматически.",
        "Рабочие прямые подключения не изменяются.",
    ])


CASCADE_ROUTING_LABELS = {
    "direct": "через входную ноду", "relay": "через выходную ноду", "blocked": "Блокировать",
}
CASCADE_ROUTING_BUNDLES = {
    "safe": {
        "ru_domains": "direct", "ru_ip": "direct", "youtube": "relay", "foreign": "relay",
    },
    "all-relay": {
        "ru_domains": "relay", "ru_ip": "relay", "youtube": "relay", "foreign": "relay",
    },
    "ru-only": {
        "ru_domains": "direct", "ru_ip": "direct", "youtube": "blocked", "foreign": "blocked",
    },
}


def cascade_routing_policy(record: dict | None = None) -> dict[str, str]:
    record = record or {}
    youtube_mode = str(record.get("youtube_mode", "relay"))
    default = dict(CASCADE_ROUTING_BUNDLES["safe"])
    default["youtube"] = {"relay": "relay", "ru": "direct", "blocked": "blocked"}.get(
        youtube_mode, "relay",
    )
    value = record.get("routing_policy")
    if isinstance(value, dict):
        for key in default:
            if str(value.get(key, "")) in CASCADE_ROUTING_LABELS:
                default[key] = str(value[key])
    return default


def cascade_routing_summary(policy: dict) -> str:
    return "\n".join([
        f"RU-домены → {CASCADE_ROUTING_LABELS[policy['ru_domains']]}",
        f"RU-IP → {CASCADE_ROUTING_LABELS[policy['ru_ip']]}",
        f"YouTube → {CASCADE_ROUTING_LABELS[policy['youtube']]}",
        f"Остальной трафик → {CASCADE_ROUTING_LABELS[policy['foreign']]}",
    ])


def choose_cascade_routing(ui: UI, current: dict | None = None) -> tuple[str, dict]:
    selected = ui.menu(
        "Правила маршрутизации каскада",
        "Выберите готовый комплект или настройте каждую категорию отдельно.\n"
        "Входная нода — сервер, к которому подключается пользователь; выходная — конечный сервер.",
        [
            ("safe", "🛡️ Стандартный • RU локально, остальное через выход"),
            ("all-relay", "🌍 Всё через выходную ноду"),
            ("ru-only", "🇷🇺 Только RU • остальное блокировать"),
            ("custom", "⚙ Свой комплект"),
        ], cancel="Назад",
    )
    if selected != "custom":
        return selected, dict(CASCADE_ROUTING_BUNDLES[selected])
    policy = cascade_routing_policy(current)
    categories = (
        ("ru_domains", "RU-домены"), ("ru_ip", "RU-IP"),
        ("youtube", "YouTube"), ("foreign", "Остальной трафик"),
    )
    for key, label in categories:
        policy[key] = ui.menu(
            f"Свой комплект • {label}",
            "Выберите действие для этой категории.",
            [
                ("direct", "↩ Через входную ноду"),
                ("relay", "🌍 Через выходную ноду"),
                ("blocked", "⛔ Блокировать"),
            ], cancel="Назад",
        )
    return "custom", policy


def shared_cascade_text(record: dict) -> str:
    family = {"ipv4": "IPv4", "ipv6": "IPv6", "auto": "автоматически"}.get(
        str(record.get("address_family")), str(record.get("address_family", "—")),
    )
    return "\n".join([
        f"ID: {record.get('id', '—')}",
        f"Входная нода: {record.get('source_node_id', '—')}",
        f"Вход пользователя: {record.get('transport', '—')}",
        "Межсерверный транспорт: " + {
            "raw-reality": "VLESS RAW/REALITY",
            "xhttp-tls": "VLESS XHTTP TLS",
            "xhttp-reality": "VLESS XHTTP/REALITY",
        }.get(str(record.get("relay_transport", "raw-reality")), str(record.get("relay_transport", "—"))),
        f"Межсерверная связь: {family}",
        f"Домен: {record.get('domain', '—')}",
        f"Служебный выход: {record.get('exit_relay_tag', '—')}",
        f"Подтверждённый выход: {', '.join(record.get('expected_egress') or []) or '—'}",
        f"Доступ: {'🟢 включён' if record.get('enabled', True) else '🔴 отключён'}",
        "Маршрутизация:",
        cascade_routing_summary(cascade_routing_policy(record)),
        f"Состояние: {'🟢 проверен' if record.get('status') == 'healthy' else '🟡 требует внимания'}",
        f"Обновлено: {record.get('updated_at', '—')}",
    ])


def cascade_is_published(record: dict, nodes: list[dict]) -> bool:
    source = str(record.get("source_node_id", ""))
    tag = str(record.get("entry_tag", ""))
    node = next((item for item in nodes if str(item.get("id", "")) == source), None)
    return bool(node and tag and tag in ((node.get("xui") or {}).get("source_tags") or []))


def central_cascade_plan(
    shared: dict, node: dict, relay: dict, domain_key: str, youtube_mode: str,
    transport: str = "raw-reality", routing_policy: dict | None = None,
) -> dict:
    node_id = str(node.get("id", ""))
    if relay.get("source_node_id") != node_id:
        raise ValueError("relay не принадлежит выбранной входной ноде")
    if any(
        item.get("source_node_id") == node_id
        and item.get("exit_relay_tag") == relay.get("tag")
        and item.get("transport") == transport
        for item in shared.get("cascades", [])
    ):
        raise ValueError("каскад этого типа через выбранный выход уже существует")
    domains = node.get("domains") or {}
    if transport in {"raw-reality", "xhttp-reality"} and domain_key in {"reality_direct", "reality_relay"}:
        raise ValueError("прямой и служебный REALITY-домены нельзя занимать пользовательским каскадом")
    domain = str(domains.get(domain_key, ""))
    if not domain:
        raise ValueError("у входной ноды отсутствует выбранный REALITY-домен")
    used_domains = {str(item.get("domain")) for item in shared.get("cascades", [])}
    if transport in {"raw-reality", "xhttp-reality"} and domain in used_domains:
        raise ValueError("выбранный REALITY-домен уже используется другим каскадом")
    used_ports = {int(item.get("port", 0) or 0) for item in shared.get("cascades", [])}
    port = next((value for value in range(31103, 31200) if value not in used_ports), None)
    if port is None:
        raise ValueError("свободный внутренний порт каскада не найден")
    exit_id = re.sub(r"[^a-z0-9-]+", "-", str(relay.get("exit_id", "exit")).casefold()).strip("-")
    family = str(relay.get("family", "ipv4"))
    relay_transport = str(relay.get("transport", "raw-reality"))
    if relay_transport not in {"raw-reality", "xhttp-tls", "xhttp-reality"}:
        raise ValueError("неподдерживаемый межсерверный транспорт")
    relay_suffix = "" if relay_transport == "raw-reality" else f"-via-{relay_transport}"
    local_id = f"{exit_id}-{family}-{transport}{relay_suffix}"
    country = str(relay.get("country", ""))
    transport_names = {
        "xhttp-tls": "VLESS XHTTP TLS", "ws-tls": "VLESS WS TLS",
        "raw-reality": "VLESS RAW REALITY", "grpc-tls": "VLESS gRPC TLS",
        "xhttp-reality": "VLESS XHTTP REALITY",
    }
    if transport not in transport_names:
        raise ValueError("неподдерживаемый транспорт каскада")
    source_country = str(node.get("country", ""))
    remark = (
        f"🔀 {country_flag(source_country)}→{country_flag(country)} "
        f"КАСКАД {family.upper()} • {transport_names[transport]} 443"
        + ("" if relay_transport == "raw-reality" else f" → {transport_names[relay_transport]}")
    )
    return {
        "node_id": node_id, "cascade_id": local_id, "domain_key": domain_key,
        "domain": domain, "port": port, "remark": remark,
        "youtube_mode": youtube_mode, "routing_policy": cascade_routing_policy({
            "youtube_mode": youtube_mode, "routing_policy": routing_policy,
        }), "relay_tag": str(relay.get("tag", "")),
        "expected_egress": list(relay.get("expected_egress") or []),
        "transport": transport, "relay_transport": relay_transport, "family": family,
    }


def central_cascade_plan_text(plan: dict) -> str:
    transport = {
        "xhttp-tls": "VLESS XHTTP TLS", "ws-tls": "VLESS WebSocket TLS",
        "raw-reality": "VLESS RAW/REALITY Vision", "grpc-tls": "VLESS gRPC TLS",
        "xhttp-reality": "VLESS XHTTP/REALITY",
    }[plan["transport"]]
    relay_transport = {
        "raw-reality": "VLESS RAW/REALITY", "xhttp-tls": "VLESS XHTTP TLS",
        "xhttp-reality": "VLESS XHTTP/REALITY",
    }[plan.get("relay_transport", "raw-reality")]
    return "\n".join([
        f"Входная нода: {plan['node_id']}",
        f"Вход пользователя: {transport}",
        f"Межсерверный транспорт: {relay_transport}",
        f"Межсерверная связь: {plan['family'].upper()}",
        f"Служебный выход: {plan['relay_tag']}",
        f"Домен входа: {plan['domain']}",
        f"Внутренний порт: {plan['port']}",
        "Маршрутизация:",
        cascade_routing_summary(cascade_routing_policy(plan)), "",
        "Перед применением RU создаст резервную копию.",
        "Публикация пользователям разрешается только после сквозной проверки.",
    ])


def group_cascade_relays(relays: list[dict]) -> dict[str, dict[str, dict[str, dict]]]:
    """Group verified relays by exit, transport and address family."""
    result: dict[str, dict[str, dict[str, dict]]] = {}
    for relay in relays:
        exit_id = str(relay.get("exit_id", "")).strip()
        family = str(relay.get("family", ""))
        if not exit_id or family not in {"ipv4", "ipv6", "auto"}:
            continue
        transport = str(relay.get("transport", "raw-reality"))
        if transport not in {"raw-reality", "xhttp-tls", "xhttp-reality"}:
            continue
        result.setdefault(exit_id, {}).setdefault(transport, {})[family] = relay
    return result


def central_cascade_plans(
    shared: dict, node: dict, relays: list[dict], domain_keys: list[str],
    youtube_mode: str, transport: str, routing_policy: dict | None = None,
) -> list[dict]:
    if not relays:
        raise ValueError("не выбран ни один служебный relay")
    reality = transport in {"raw-reality", "xhttp-reality"}
    if reality and len(domain_keys) != len(relays):
        raise ValueError("каждому REALITY-профилю нужен отдельный домен")
    if not reality and len(domain_keys) != 1:
        raise ValueError("TLS-каскаду требуется один домен входной ноды")
    working = json.loads(json.dumps(shared))
    working.setdefault("cascades", [])
    result = []
    for index, relay in enumerate(relays):
        domain_key = domain_keys[index] if reality else domain_keys[0]
        plan = central_cascade_plan(
            working, node, relay, domain_key, youtube_mode, transport, routing_policy,
        )
        result.append(plan)
        working["cascades"].append({
            "source_node_id": plan["node_id"],
            "exit_relay_tag": plan["relay_tag"],
            "transport": plan["transport"],
            "domain": plan["domain"], "port": plan["port"],
        })
    return result


def wait_for_node_job(
    ui: UI, job_id: str, attempts: int = 150, delay: float = 2.0,
    title: str = "Задание дополнительной ноды",
) -> dict:
    previous = ""
    for _ in range(attempts):
        job = node_job_command("get", "--id", job_id)
        status = str(job.get("status", ""))
        if status != previous:
            label = {
                "queued": "Ожидаем, когда дополнительная нода заберёт подписанное задание…",
                "dispatched": "Дополнительная нода выполняет операцию и проверяет результат…",
            }.get(status, "Проверяем результат задания…")
            ui.status(title, label)
            previous = status
        if status == "completed":
            return job
        if status == "failed":
            detail = str((job.get("result") or {}).get("error", "неизвестная ошибка"))
            raise RuntimeError(f"дополнительная нода не выполнила задание: {detail}")
        time.sleep(delay)
    raise RuntimeError(
        "операция продолжается в фоне. Её состояние доступно в разделе заданий нод"
    )


def find_shared_cascade(source_node_id: str, local_id: str) -> dict:
    if not SHARED_CASCADE_REGISTRY.exists():
        raise RuntimeError("входная нода не опубликовала общий реестр каскадов")
    records = load(SHARED_CASCADE_REGISTRY).get("cascades") or []
    record = next((
        item for item in records
        if item.get("source_node_id") == source_node_id and item.get("local_id") == local_id
    ), None)
    if not record or record.get("status") != "healthy":
        raise RuntimeError("созданный каскад ещё не подтверждён общим реестром")
    return record


def assign_new_cascade_users(ui: UI, inbound_id: int) -> list[str]:
    users = user_command("list")
    candidates = [item for item in users if not item.get("owner") and item.get("managed")]
    if not candidates:
        return []
    try:
        selected = ui.checklist(
            "Кому выдать новый каскад",
            "Владелец уже получил подключение. Отметьте дополнительных пользователей.\n"
            "Введите номера через пробел; Enter — никому больше не выдавать.",
            [(str(index), str(item["name"]), False) for index, item in enumerate(candidates, 1)],
        )
    except Cancelled:
        return []
    assigned = []
    for value in selected:
        user = candidates[int(value) - 1]
        access = user_command("access-status", "--sub-id", str(user["sub_id"]))
        current = {int(item["inbound_id"]) for item in access.get("connections", [])}
        arguments = ["set-user-connections", "--sub-id", str(user["sub_id"])]
        for identifier in sorted(current | {inbound_id}):
            arguments.extend(["--inbound-id", str(identifier)])
        connection_command(*arguments)
        assigned.append(str(user["name"]))
    return assigned


def publish_cascade(ui: UI, record: dict, *, confirm: bool = True) -> dict | None:
    if confirm and not ui.yesno(
        "Публикация каскада",
        shared_cascade_text(record) + "\n\n"
        "Главная 3X-UI импортирует только этот проверенный inbound. "
        "Пять прямых подключений ноды сохранятся. Каскад сразу получит владелец.",
        yes="Опубликовать", no="Назад",
    ):
        return None
    ui.status("Публикация каскада", "3X-UI импортирует проверенный inbound. Подождите…")
    result = node_xui_sync_command(
        "--registry-id", str(record.get("source_node_id", "")),
        "--extend-tag", str(record.get("entry_tag", "")), "--apply",
    )
    adopted = result.get("adopted") or []
    if not adopted or not adopted[0].get("id"):
        raise RuntimeError("3X-UI не вернула ID опубликованного каскада")
    inbound_id = int(adopted[0]["id"])
    ui.status(
        "Публикация каскада",
        "Входная нода применяет доступ владельца в runtime Xray и проверяет соединение…",
    )
    run_cascade_job(ui, record, "cascade-reconcile")
    assigned = assign_new_cascade_users(ui, inbound_id)
    ui.textbox(
        "Каскад опубликован",
        "\n".join([
            "🟢 Подключение добавлено в главную 3X-UI.", f"Inbound ID: {inbound_id}",
            "Владелец уже получил подключение.",
            "Дополнительные пользователи: " + (", ".join(assigned) if assigned else "не выбраны"),
            f"Резервная копия: {result.get('backup', 'создана')}",
        ]),
    )
    return result


def delete_cascade_centrally(ui: UI, record: dict, published: bool) -> None:
    if not ui.yesno(
        "🚨 Удаление каскада",
        shared_cascade_text(record) + "\n\n"
        "Будет удалено только это каскадное подключение. Оно исчезнет из подписок всех "
        "пользователей. Прямые подключения, другие каскады и служебный relay сохранятся.\n\n"
        "На входной и главной нодах будут созданы резервные копии.",
        yes="Удалить каскад", no="Отмена",
    ):
        return
    payload = {key: record[key] for key in (
        "local_id", "domain_key", "port", "remark", "youtube_mode", "transport",
    )}
    payload["cascade_id"] = payload.pop("local_id")
    payload["remark"] = str(payload.get("remark") or f"🔀 КАСКАД • {payload['cascade_id']}")
    result = node_job_command(
        "create", "--node", str(record["source_node_id"]), "--action", "cascade-delete",
        "--payload", json.dumps(payload, ensure_ascii=False),
    )
    wait_for_node_job(ui, str(result["id"]))
    if published:
        ui.status("Удаление каскада", "Главная 3X-UI удаляет профиль из подписок…")
        node_xui_sync_command(
            "--registry-id", str(record["source_node_id"]),
            "--remove-tag", str(record["entry_tag"]), "--apply",
        )
    ui.textbox(
        "Каскад удалён",
        "🟢 Каскад удалён с входной ноды, из общего реестра и пользовательских подписок.\n"
        "Прямые подключения и остальные каскады не изменены.",
    )


def create_cascade_centrally(ui: UI) -> None:
    shared = load(SHARED_CASCADE_REGISTRY) if SHARED_CASCADE_REGISTRY.exists() else {"cascades": [], "available_relays": []}
    nodes = node_registry_command("list").get("nodes", [])
    relay_sources = {
        str(item.get("source_node_id", ""))
        for item in shared.get("available_relays", []) if isinstance(item, dict)
    }
    entries = [
        item for item in nodes
        if str(item.get("id", "")) in relay_sources and item.get("enabled", True)
    ]
    if not entries:
        ui.textbox(
            "Создание каскада",
            "🟡 Ни на одной дополнительной ноде пока нет проверенного служебного выхода.\n\n"
            "Нода может иметь любую стартовую роль. Сначала подключите к ней выходную "
            "ноду и выполните внешнюю проверку relay.",
        )
        return
    node_by_id = {str(item["id"]): item for item in entries}
    try:
        node_id = ui.menu(
            "Новый каскад • первая нода",
            "Пользователь подключается к этой ноде. Стартовая роль сервера не ограничивает выбор.",
            [(identifier, f"{country_flag(str(item.get('country', '')))} {item.get('name')} • {identifier}") for identifier, item in node_by_id.items()],
            cancel="Назад",
        )
        transport = ui.menu(
            "Новый каскад • вход пользователя",
            "Выберите транспорт от устройства до входной ноды. После применения правил "
            "трафик передаётся следующей ноде через защищённый RAW/REALITY relay.\n"
            "Каждый каскад создаётся отдельным inbound и не изменяет прямые подключения.",
            [
                ("xhttp-tls", "🔌 VLESS XHTTP TLS"),
                ("ws-tls", "🔌 VLESS WebSocket TLS"),
                ("raw-reality", "🔌 VLESS RAW/REALITY Vision"),
                ("grpc-tls", "🧪 VLESS gRPC TLS"),
                ("xhttp-reality", "🧪 VLESS XHTTP/REALITY"),
            ], cancel="Назад",
        )
        used_relays = {
            str(item.get("exit_relay_tag", ""))
            for item in shared.get("cascades", [])
            if item.get("source_node_id") == node_id and item.get("transport") == transport
        }
        relays = [
            item for item in shared.get("available_relays", [])
            if item.get("source_node_id") == node_id and str(item.get("tag", "")) not in used_relays
        ]
        if not relays:
            ui.textbox(
                "Создание каскада",
                "🟡 Все проверенные выходы этой ноды уже используются каскадами выбранного типа.\n\n"
                "Для второго каскада сначала зарегистрируйте другой выход или другой "
                "проверенный служебный relay.",
            )
            return
        grouped = group_cascade_relays(relays)
        target = ui.menu(
            "Новый каскад • выход",
            "Выберите выходную ноду. Показаны только relay с успешной внешней проверкой.",
            [
                (
                    exit_id,
                    f"{country_flag(str(next(iter(next(iter(transports.values())).values())).get('country', '')))} "
                    f"{next(iter(next(iter(transports.values())).values())).get('country') or exit_id} • "
                    + ", ".join({
                        "raw-reality": "RAW/REALITY",
                        "xhttp-tls": "XHTTP TLS",
                        "xhttp-reality": "XHTTP/REALITY",
                    }.get(item, item) for item in transports),
                )
                for exit_id, transports in grouped.items()
            ],
            cancel="Назад",
        )
        relay_transports = grouped[target]
        relay_transport = ui.menu(
            "Новый каскад • связь между нодами",
            "Этот транспорт работает только между входной и выходной нодами. "
            "Он выбирается независимо от входа пользователя.",
            [
                (item, {
                    "raw-reality": "✅ VLESS RAW/REALITY • проверенный основной",
                    "xhttp-tls": "🧪 VLESS XHTTP TLS",
                    "xhttp-reality": "🧪 VLESS XHTTP/REALITY",
                }[item])
                for item in ("raw-reality", "xhttp-tls", "xhttp-reality")
                if item in relay_transports
            ],
            cancel="Назад",
        )
        families = relay_transports[relay_transport]
        family_options = []
        if "auto" in families:
            family_options.append((
                "auto", "🔁 Автоматически • IPv6 → IPv4",
            ))
        if "ipv4" in families:
            family_options.append(("ipv4", "4️⃣ Только IPv4"))
        if "ipv6" in families:
            family_options.append(("ipv6", "6️⃣ Только IPv6"))
        family_choice = ui.menu(
            "Новый каскад • межсерверная связь",
            "Автоматический режим создаёт один каскад: сначала IPv6, при недоступности — IPv4.",
            family_options, cancel="Назад",
        )
        chosen_relays = [families[family_choice]]
        node = node_by_id[node_id]
        if transport in {"raw-reality", "xhttp-reality"}:
            used = {str(item.get("domain")) for item in shared.get("cascades", [])}
            domain_options = [
                (key, f"{value} • {key}") for key, value in (node.get("domains") or {}).items()
                if key.startswith("reality_") and key not in {"reality_direct", "reality_relay"}
                and value and str(value) not in used
            ]
            if not domain_options:
                ui.textbox("Создание каскада", "🟡 Нет свободного REALITY-домена входной ноды.")
                return
            if len(domain_options) < len(chosen_relays):
                ui.textbox(
                    "Создание каскада",
                    f"🟡 Для {len(chosen_relays)} REALITY-профилей нужны разные домены, "
                    f"а свободно только {len(domain_options)}.",
                )
                return
            domain_keys = []
            available_domains = list(domain_options)
            for relay in chosen_relays:
                family_label = str(relay.get("family", "")).upper()
                selected_domain = ui.menu(
                    f"Новый каскад • домен {family_label}",
                    "Каждый REALITY-каскад получает отдельный SNI.",
                    available_domains, cancel="Назад",
                )
                domain_keys.append(selected_domain)
                available_domains = [item for item in available_domains if item[0] != selected_domain]
        else:
            domain_keys = ["camouflage"]
        _routing_bundle, routing_policy = choose_cascade_routing(ui)
        youtube_mode = {
            "relay": "relay", "direct": "ru", "blocked": "blocked",
        }[routing_policy["youtube"]]
        plans = central_cascade_plans(
            shared, node, chosen_relays, domain_keys, youtube_mode, transport, routing_policy,
        )
    except Cancelled:
        return
    except ValueError as error:
        ui.textbox("Создание каскада", f"🟡 {error}")
        return
    plan_text = "\n\n──────────\n\n".join(
        central_cascade_plan_text(plan) for plan in plans
    )
    if len(plans) > 1:
        plan_text += (
            "\n\n🟡 IPv4 и IPv6 создаются как единый комплект. Если один новый профиль "
            "не пройдёт проверку, мастер удалит второй новый профиль и вернёт состояние "
            "до запуска. Существующие подключения и каскады не изменяются."
        )
    if not ui.yesno(
        "План нового каскада" if len(plans) == 1 else "План двух независимых каскадов",
        plan_text,
        yes="Создать и проверить", no="Назад",
    ):
        return
    created: list[tuple[dict, dict]] = []
    try:
        for index, plan in enumerate(plans, start=1):
            payload = {key: plan[key] for key in (
                "relay_tag", "expected_egress", "cascade_id", "domain_key", "port",
                "remark", "youtube_mode", "routing_policy", "transport",
            )}
            result = node_job_command(
                "create", "--node", plan["node_id"], "--action", "cascade-reconcile",
                "--payload", json.dumps(payload, ensure_ascii=False),
            )
            job_id = str(result.get("id", ""))
            ui.status(
                "Создание каскада",
                f"Профиль {index} из {len(plans)} • задание {job_id} поставлено в очередь…",
            )
            wait_for_node_job(ui, job_id)
            created.append((plan, find_shared_cascade(plan["node_id"], plan["cascade_id"])))
    except Exception as error:
        rollback_errors = []
        for plan, _record in reversed(created):
            delete_payload = {key: plan[key] for key in (
                "cascade_id", "domain_key", "port", "remark", "youtube_mode", "transport",
            )}
            try:
                queued = node_job_command(
                    "create", "--node", plan["node_id"], "--action", "cascade-delete",
                    "--payload", json.dumps(delete_payload, ensure_ascii=False),
                )
                wait_for_node_job(ui, str(queued["id"]), title="Откат каскадов")
            except Exception as rollback_error:
                rollback_errors.append(str(rollback_error))
        detail = f"{error}"
        if rollback_errors:
            detail += "; ошибки отката: " + "; ".join(rollback_errors)
        raise RuntimeError(detail) from error
    if ui.yesno(
        "Каскад проверен" if len(created) == 1 else "IPv4- и IPv6-каскады проверены",
        "\n\n──────────\n\n".join(central_cascade_plan_text(plan) for plan, _ in created)
        + "\n\n🟢 Нода подтвердила маршруты и внешний IP каждого профиля.\n"
        "Опубликовать подключения в главной 3X-UI и перейти к выбору пользователей?",
        yes="Опубликовать", no="Оставить проверенным",
    ):
        for _plan, record in created:
            publish_cascade(ui, record, confirm=False)


def cascade_job_payload(record: dict) -> dict:
    return {
        "relay_tag": str(record.get("exit_relay_tag", "")),
        "expected_egress": list(record.get("expected_egress") or []),
        "cascade_id": str(record.get("local_id", "")),
        "domain_key": str(record.get("domain_key", "")),
        "port": int(record.get("port", 0) or 0),
        "remark": str(record.get("remark") or f"🔀 КАСКАД • {record.get('local_id', '')}"),
        "youtube_mode": str(record.get("youtube_mode", "relay")),
        "routing_policy": cascade_routing_policy(record),
        "transport": str(record.get("transport", "raw-reality")),
    }


def run_cascade_job(ui: UI, record: dict, action: str, extra: dict | None = None) -> dict:
    node_id = str(record.get("source_node_id", ""))
    payload = cascade_job_payload(record)
    if not payload["expected_egress"]:
        raise RuntimeError("у каскада отсутствует подтверждённый внешний IP")
    payload.update(extra or {})
    queued = node_job_command(
        "create", "--node", node_id, "--action", action,
        "--payload", json.dumps(payload, ensure_ascii=False),
    )
    ui.status(
        "Управление каскадом",
        ("Задание уже ожидало выполнения. " if queued.get("duplicate") else "Задание принято. ")
        + "Ожидаем подтверждение входной ноды…",
    )
    return wait_for_node_job(ui, str(queued["id"]), title="Управление каскадом")


def published_cascade_connection(record: dict) -> dict | None:
    wanted = str(record.get("entry_tag", ""))
    return next((
        item for item in connection_command("list")
        if str(item.get("tag", "")) == wanted
        or re.sub(r"^n[0-9]+-", "", str(item.get("tag", "")), count=1) == wanted
    ), None)


def manage_cascade_users(ui: UI, record: dict) -> None:
    connection = published_cascade_connection(record)
    if not connection:
        ui.textbox("Пользователи каскада", "🟡 Каскад ещё не опубликован в главной 3X-UI.")
        return
    inbound_id = int(connection["id"])
    users = [item for item in user_command("list") if item.get("managed")]
    while True:
        items = []
        for user in users:
            report = user_command("access-status", "--sub-id", str(user["sub_id"]))
            state = user_connection_state(report, inbound_id)
            items.append((
                str(user["sub_id"]),
                f"{user_connection_marker(state)} {user['name']}",
            ))
        try:
            selected = ui.menu(
                "Пользователи каскада",
                "Выберите пользователя для управления.\n"
                "🟢 включён  •  🔴 временно отключён  •  ⚪ не назначен",
                items, cancel="Назад к каскаду",
            )
        except Cancelled:
            return
        user = next(item for item in users if str(item["sub_id"]) == selected)
        manage_user_connection(ui, user, connection)


def shared_cascade_detail_menu(ui: UI, record: dict) -> None:
    while True:
        if SHARED_CASCADE_REGISTRY.exists():
            refreshed = next((
                item for item in (load(SHARED_CASCADE_REGISTRY).get("cascades") or [])
                if str(item.get("id", "")) == str(record.get("id", ""))
            ), None)
            if refreshed:
                record = refreshed
        nodes = node_registry_command("list").get("nodes", [])
        published = cascade_is_published(record, nodes)
        enabled = bool(record.get("enabled", True))
        options = [
            ("status", "🩺 Проверить работоспособность"),
            ("repair", "🛠 Исправить конфигурацию по сохранённому плану"),
            ("toggle", "⏸ Отключить каскад" if enabled else "▶ Включить каскад"),
            ("rename", "✏️ Изменить название"),
            ("routing", "🧭 Правила маршрутизации"),
        ]
        if str(record.get("address_family", "")) == "auto":
            options.insert(1, ("failover", "🔁 Проверить переключение IPv6 → IPv4"))
        if published:
            options.append(("users", "👥 Пользователи этого каскада"))
        elif record.get("status") == "healthy":
            options.append(("publish", "📤 Опубликовать в главной 3X-UI"))
        options.extend([
            ("backups", "💾 Резервные копии и откат"),
            ("delete", "🗑 Удалить этот каскад"),
        ])
        try:
            choice = ui.menu(
                "Центральное управление каскадом",
                shared_cascade_text(record) + (
                    "\n\nПубликация: 🟢 доступен в пользователях"
                    if published else "\n\nПубликация: ⚪ ещё не добавлен в главную 3X-UI"
                ),
                options, cancel="К списку каскадов",
            )
        except Cancelled:
            return
        if choice == "status":
            job = run_cascade_job(ui, record, "cascade-status")
            result = job.get("result") or {}
            external = (
                f"🟢 {result.get('egress_ip')}"
                if result.get("egress_ip") else "⚪ пропущена: каскад отключён"
            )
            ui.textbox(
                "Диагностика каскада",
                "\n".join([
                    "🟢 Конфигурация найдена" if result.get("present") else "🔴 Конфигурация не найдена",
                    "🟢 Каскад включён" if result.get("enabled") else "🔴 Каскад отключён",
                    f"Клиенты в 3X-UI: {result.get('clients', 0)}",
                    f"Клиенты в runtime Xray: {result.get('runtime_clients', 0)}",
                    f"Домен: {result.get('hostname') or '—'}",
                    f"Внешний выход: {external}",
                ]),
            )
        elif choice == "failover":
            if not enabled:
                ui.textbox(
                    "Проверка AUTO",
                    "🟡 Сначала включите каскад. Рабочая конфигурация при проверке не изменяется.",
                )
                continue
            if not ui.yesno(
                "Проверка AUTO",
                "Будет запущен отдельный временный Xray. Тест намеренно использует "
                "недоступный IPv6 и проверяет переход на настоящий IPv4 relay.\n\n"
                "Рабочий Xray, Nginx, подключения и подписки не изменяются.",
                yes="Проверить", no="Назад",
            ):
                continue
            job = run_cascade_job(ui, record, "cascade-failover-test")
            result = job.get("result") or {}
            ui.textbox(
                "Переключение AUTO",
                "\n".join([
                    "🟢 IPv6 → IPv4 подтверждено" if result.get("ok") else "🔴 Проверка не пройдена",
                    f"IPv4 relay: {result.get('fallback_ipv4') or '—'}",
                    f"Внешний выход: {result.get('egress_ip') or '—'}", "",
                    "Рабочая конфигурация не изменялась."
                    if not result.get("runtime_changed", True)
                    else "🟡 Требуется проверить состояние рабочей конфигурации.",
                ]),
            )
        elif choice == "repair":
            if not enabled:
                ui.textbox(
                    "Исправление конфигурации",
                    "🟡 Сначала включите каскад. Сквозная проверка отключённого профиля невозможна.",
                )
                continue
            if ui.yesno(
                "Исправить конфигурацию",
                shared_cascade_text(record) + "\n\nНа входной ноде будет создана резервная копия. "
                "Прямые подключения не изменяются; при ошибке выполняется откат.",
                yes="Проверить и исправить", no="Назад",
            ):
                job = run_cascade_job(ui, record, "cascade-reconcile")
                if published:
                    node_xui_sync_command(
                        "--registry-id", str(record["source_node_id"]),
                        "--extend-tag", str(record["entry_tag"]), "--apply",
                    )
                ui.textbox(
                    "Конфигурация исправна",
                    f"🟢 Каскад применён и проверен.\n"
                    f"Внешний IP: {(job.get('result') or {}).get('egress_ip', '—')}\n"
                    f"Резервная копия: {(job.get('result') or {}).get('backup', 'создана')}",
                )
        elif choice == "toggle":
            target = not enabled
            action = "Включить" if target else "Отключить"
            warning = (
                "Профиль временно перестанет подключаться у всех назначенных пользователей. "
                "Он не удаляется из подписок и может быть включён обратно."
                if not target else
                "После включения нода проверит маршруты и реальный внешний IP."
            )
            if not ui.yesno(
                f"{action} каскад", shared_cascade_text(record) + "\n\n" + warning,
                yes=action, no="Отмена",
            ):
                continue
            job = run_cascade_job(ui, record, "cascade-set-enabled", {"enabled": target})
            if published:
                node_xui_sync_command(
                    "--registry-id", str(record["source_node_id"]),
                    "--extend-tag", str(record["entry_tag"]), "--apply",
                )
            ui.textbox(
                "Состояние изменено",
                ("🟢 Каскад включён и проверен." if target else "🔴 Каскад отключён без удаления.")
                + f"\nРезервная копия: {(job.get('result') or {}).get('backup', 'создана')}",
            )
        elif choice == "rename":
            if not enabled:
                ui.textbox("Название каскада", "🟡 Для проверяемого изменения сначала включите каскад.")
                continue
            try:
                name = ui.input(
                    "Название каскада", "Название будет видно в панели и подписках:",
                    str(record.get("remark", "")),
                ).strip()
            except Cancelled:
                continue
            if not name or len(name) > 128:
                ui.textbox("Название каскада", "Введите название длиной от 1 до 128 символов.")
                continue
            changed = dict(record); changed["remark"] = name
            job = run_cascade_job(ui, changed, "cascade-reconcile")
            if published:
                node_xui_sync_command(
                    "--registry-id", str(record["source_node_id"]),
                    "--extend-tag", str(record["entry_tag"]), "--apply",
                )
            ui.textbox(
                "Название изменено",
                f"🟢 Новое название: {name}\n"
                f"Резервная копия: {(job.get('result') or {}).get('backup', 'создана')}",
            )
        elif choice == "routing":
            if not enabled:
                ui.textbox("Правила маршрутизации", "🟡 Для проверяемого изменения сначала включите каскад.")
                continue
            try:
                bundle, policy = choose_cascade_routing(ui, record)
            except Cancelled:
                continue
            if not ui.yesno(
                "Предварительный просмотр правил",
                f"Комплект: {bundle}\n\n{cascade_routing_summary(policy)}\n\n"
                "Перед изменением будет создана резервная копия. Xray проверит все четыре "
                "маршрута; при любой ошибке прежняя конфигурация восстановится автоматически.",
                yes="Применить и проверить", no="Назад",
            ):
                continue
            changed = dict(record)
            changed["routing_policy"] = policy
            changed["youtube_mode"] = {
                "relay": "relay", "direct": "ru", "blocked": "blocked",
            }[policy["youtube"]]
            job = run_cascade_job(ui, changed, "cascade-reconcile")
            ui.textbox(
                "Правила применены",
                "🟢 Все четыре маршрута применены и проверены.\n"
                f"Резервная копия: {(job.get('result') or {}).get('backup', 'создана')}",
            )
        elif choice == "users":
            published_record = published_cascade_connection(record)
            if not published_record:
                ui.textbox("Пользователи каскада", "🟡 Профиль ещё не синхронизирован с главной 3X-UI.")
            else:
                manage_cascade_users(ui, record)
        elif choice == "publish":
            publish_cascade(ui, record)
        elif choice == "backups":
            job = run_cascade_job(ui, record, "cascade-status")
            backups = (job.get("result") or {}).get("backups") or []
            if not backups:
                ui.textbox(
                    "Резервные копии каскада",
                    "Копий нового формата пока нет. Она появится перед следующим изменением каскада.",
                )
                continue
            by_name = {str(item["name"]): item for item in backups}
            try:
                selected = ui.menu(
                    "Резервные копии каскада",
                    "Выберите состояние, к которому нужно вернуться.",
                    [
                        (
                            name,
                            f"{'🟢' if item.get('enabled', True) else '🔴'} "
                            f"{time.strftime('%d.%m.%Y %H:%M', time.localtime(int(item.get('created_at', 0))))} • "
                            f"правила: {item.get('routing_policy') and '4 категории' or 'совместимые'}",
                        )
                        for name, item in by_name.items()
                    ], cancel="Назад",
                )
            except Cancelled:
                continue
            item = by_name[selected]
            if not ui.yesno(
                "Восстановить каскад",
                f"Будет восстановлено:\nНазвание: {item.get('remark') or '—'}\n"
                f"Маршрутизация:\n{cascade_routing_summary(cascade_routing_policy(item))}\n"
                f"Состояние: {'включён' if item.get('enabled', True) else 'отключён'}\n\n"
                "Перед восстановлением будет создана страховочная копия.",
                yes="Восстановить", no="Отмена",
            ):
                continue
            restored = run_cascade_job(
                ui, record, "cascade-restore", {"backup": selected},
            )
            if published:
                node_xui_sync_command(
                    "--registry-id", str(record["source_node_id"]),
                    "--extend-tag", str(record["entry_tag"]), "--apply",
                )
            ui.textbox(
                "Каскад восстановлен",
                f"🟢 Восстановлено состояние из {selected}.\n"
                f"Подтверждение ноды: {(restored.get('result') or {}).get('from', selected)}",
            )
        elif choice == "delete":
            delete_cascade_centrally(ui, record, published)
            return


def shared_cascades_menu(ui: UI) -> None:
    if not SHARED_CASCADE_REGISTRY.exists():
        ui.textbox(
            "Общий реестр каскадов",
            "🟡 Дополнительные ноды ещё не передали состояние каскадов.",
        )
        return
    registry = load(SHARED_CASCADE_REGISTRY)
    records = registry.get("cascades") or []
    if not records:
        ui.textbox("Общий реестр каскадов", "Каскады пока не зарегистрированы.")
        return
    by_id = {str(item["id"]): item for item in records if isinstance(item, dict) and item.get("id")}
    relay_countries = {
        str(item.get("tag", "")): str(item.get("country", ""))
        for item in (registry.get("available_relays") or []) if isinstance(item, dict)
    }
    node_countries = {
        str(item.get("id", "")): str(item.get("country", ""))
        for item in (node_registry_command("list").get("nodes") or []) if isinstance(item, dict)
    }
    transport_names = {
        "xhttp-tls": "XHTTP TLS", "ws-tls": "WebSocket TLS",
        "raw-reality": "RAW/REALITY", "grpc-tls": "gRPC TLS",
        "xhttp-reality": "XHTTP/REALITY",
    }
    while True:
        options = []
        for identifier, record in by_id.items():
            mark = (
                "🔴" if not record.get("enabled", True)
                else "🟢" if record.get("status") == "healthy" else "🟡"
            )
            family = str(record.get("address_family", "auto")).upper()
            source = country_flag(node_countries.get(str(record.get("source_node_id", "")), "RU"))
            target = country_flag(relay_countries.get(str(record.get("exit_relay_tag", "")), ""))
            transport = transport_names.get(
                str(record.get("transport", "")), str(record.get("transport", "—")),
            )
            options.append((identifier, (
                f"{mark} {source}→{target} {transport} • {family}"
            )))
        try:
            selected = ui.menu(
                "Управление каскадами",
                "🟢 работает  •  🔴 отключён  •  🟡 требует проверки",
                options, cancel="Назад",
            )
        except Cancelled:
            return
        shared_cascade_detail_menu(ui, by_id[selected])


def node_jobs_menu(ui: UI) -> None:
    jobs = node_job_command("list").get("jobs", [])
    if not jobs:
        ui.textbox("Задания дополнительных нод", "Очередь пока пуста.")
        return
    labels = {"queued": "🟡 ожидает", "dispatched": "🔵 выполняется", "completed": "🟢 выполнено", "failed": "🔴 ошибка"}
    lines = []
    for job in jobs[-20:][::-1]:
        lines.extend([
            f"{labels.get(str(job.get('status')), job.get('status'))} • {job.get('action')}",
            f"  {job.get('id')} → {job.get('target_node_id')}",
        ])
        result = job.get("result") or {}
        if result.get("error"):
            lines.append(f"  Ошибка: {result['error']}")
    ui.textbox("Задания дополнительных нод", "\n".join(lines))


def guard_node_job_state(jobs: list[dict], node_id: str, now: float | None = None) -> tuple[str, dict]:
    """Return a bounded, truthful state for the newest remote Guard observation."""
    now = time.time() if now is None else now
    matching = [item for item in jobs if item.get("action") == "guard-status"
                and item.get("target_node_id") == node_id]
    if not matching:
        return "не проверено", {}
    job = max(matching, key=lambda item: int(item.get("updated_at", 0)))
    status = str(job.get("status", ""))
    if status in {"queued", "dispatched"}:
        try:
            age = now - float(job.get('created_at', job.get('updated_at', 0)))
        except (TypeError, ValueError):
            return "нет времени запроса", {}
        if not -60 <= age <= 180:
            return "ответ не получен • повторите проверку", {}
        return "проверка выполняется", {}
    if status != "completed":
        return "ошибка проверки", {}
    result = job.get("result") or {}
    if not isinstance(result, dict):
        return "нет достоверного отчёта", {}
    try:
        generated = datetime.fromisoformat(str(result["generated_at"]).replace("Z", "+00:00"))
        age = (datetime.fromtimestamp(now, timezone.utc) - generated).total_seconds()
    except (KeyError, TypeError, ValueError):
        return "нет времени проверки", {}
    if generated.tzinfo is None or not -60 <= age <= 180:
        return "данные устарели", result
    return "данные свежие", result


def guard_node_details(node: dict, state: str, result: dict) -> str:
    lines = [f"Нода: {node.get('name') or node.get('id')}", f"Состояние: {state}"]
    if state != "данные свежие":
        lines.append("Текущее состояние защиты не подтверждено.")
        if result.get("generated_at"):
            lines.append(f"Последний отчёт: {journal_time(result['generated_at'])}")
        return "\n".join(lines)
    labels = {
        "configured": "настроено, сквозной тест не выполнен",
        "fresh": "данные собираются",
        "local-ok": "локально проверен",
        "recent": "проверен с другой ноды",
    }
    for title, key in (("SSH", "ssh"), ("Веб", "web"), ("Firewall", "firewall"),
                       ("Сбор событий", "collector"), ("Аудит", "audit"),
                       ("Внешняя проверка", "external")):
        value = str(result.get(key, "unknown"))
        lines.append(f"{title}: {labels.get(value, value if value != 'unknown' else 'неизвестно')}")
    lines.extend([
        f"Блокировки: {result['blocks'] if isinstance(result.get('blocks'), int) else 'неизвестно'}",
        f"SSH за сутки: {result.get('ssh_ips', '?')} IP",
        f"Веб за сутки: {result.get('web_ips', '?')} IP",
        f"Отчёт: {journal_time(result['generated_at'])}",
    ])
    if result.get('counts_scope') == 'retained-journal':
        lines.extend([
            f"Ошибки входа SSH: {result.get('ssh_events', '?')} записей",
            f"Вредоносные веб-запросы: {result.get('web_events', '?')}",
            f"Правил с блокировкой: {result.get('rules_block', '?')}",
            f"Правил только с записью событий: {result.get('rules_observe', '?')}",
            'Назначений банов за сутки: ' + (str(result['new_bans']) if result.get('new_bans') is not None else 'история неполная'),
            'Итоги по сохранённому журналу; непрерывность сбора не подтверждена.',
        ])
    if result.get("external_checked_at"):
        lines.append(f"Проверка портов: {journal_time(result['external_checked_at'])}")
    if result.get("external") == "recent":
        for check in result.get("external_checks") or []:
            label = {"reachable": "доступен", "refused": "отказ", "timeout": "нет ответа",
                     "error": "ошибка"}.get(check.get("state"), "неизвестно")
            if check.get("port") == 443 and check.get("tls") == "verified":
                label += ", TLS подтверждён"
            elif check.get("port") == 443 and check.get("tls") == "failed":
                label += ", TLS не прошёл"
            lines.append(f"TCP {check.get('port', '?')}: {label}")
    lines.append("Полная сквозная проверка защиты пока не подтверждена.")
    return "\n".join(lines)


def guard_node_summary(state: str, result: dict) -> str:
    if state != "данные свежие":
        return state
    if result.get("external") != "recent":
        return "данные свежие • порты не проверены"
    checks = {item.get("port"): item for item in result.get("external_checks") or []
              if isinstance(item, dict)}
    if 22 not in checks or 443 not in checks:
        return "данные свежие • нет деталей портов"
    if checks[22].get("state") != "reachable":
        return "внимание • SSH/22 недоступен извне"
    if checks[443].get("state") != "reachable" or checks[443].get("tls") != "verified":
        return "внимание • веб/443 или TLS не работает"
    return "данные свежие • порты и TLS доступны"


def guard_local_state() -> tuple[str, dict]:
    command = pathlib.Path("/usr/local/bin/dkbox-guard")
    if not command.is_file():
        return "Guard не установлен", {}
    try:
        process = subprocess.run([str(command), "security", "--summary"],
                                 capture_output=True, text=True, timeout=8, check=False)
        if process.returncode != 0:
            return "ошибка проверки", {}
        report = json.loads(process.stdout)
        if not isinstance(report, dict):
            return "ошибка проверки", {}
        blocks = report.get("blocks") or {}
        counts = report.get("counts") or {}
        external = report.get("external_reachability") or {}
        result = {
            "generated_at": str(report.get("generated_at", "")),
            "ssh": str((report.get("ssh") or {}).get("state", "unknown")),
            "web": str((report.get("web") or {}).get("state", "unknown")),
            "firewall": str((report.get("firewall") or {}).get("state", "unknown")),
            "collector": str((report.get("collector") or {}).get("state", "unknown")),
            "audit": str((report.get("audit") or {}).get("state", "unknown")),
            "external": str(external.get("state", "unknown")),
            "external_checked_at": str(external.get("checked_at", "")),
            "external_checks": [{"port": item["port"], "state": item["state"],
                                 "tls": item.get("tls", "not-tested")}
                                for item in external.get("checks", []) if isinstance(item, dict)
                                and item.get("port") in {22, 443}],
            "blocks": blocks.get("total") if blocks.get("complete") is True else None,
            "ssh_ips": counts.get("ssh", 0), "web_ips": counts.get("web", 0),
            "ssh_events": (report.get('activity') or {}).get('events', {}).get('ssh'),
            "web_events": (report.get('activity') or {}).get('events', {}).get('web'),
            "counts_scope": (report.get('activity') or {}).get('scope', 'unknown'),
            "rules_block": (report.get('rule_modes') or {}).get('block'),
            "rules_observe": (report.get('rule_modes') or {}).get('observe'),
            "new_bans": report.get('new_bans') if report.get('history_complete') else None,
        }
        return guard_node_job_state([{"action": "guard-status", "target_node_id": "primary",
                                      "status": "completed", "updated_at": int(time.time()),
                                      "result": result}], "primary")
    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired):
        return "ошибка проверки", {}


def guard_remote_page(ui: UI, node_id: str, section: str, page: int, hours: int, address: str = '') -> dict:
    payload = {'section': section, 'page': page, 'hours': hours}
    if address:
        payload['address'] = address
    if node_id == 'primary':
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/guard-remote-view.py'),
                                 '--section', section, '--page', str(page), '--hours', str(hours),
                                 '--address', address],
                                capture_output=True, text=True, timeout=35, check=False)
        if result.returncode:
            raise RuntimeError('Не удалось прочитать Guard главной ноды.')
        report = json.loads(result.stdout)
    else:
        job = node_job_command('create', '--node', node_id, '--action', 'guard-inspect',
                               '--payload', json.dumps(payload))
        done = wait_for_node_job(ui, job['id'], attempts=20, delay=1, title='Guard • запрос к ' + node_id)
        report = done.get('result') or {}
    if report.get('read_only') is not True or report.get('section') != section or not isinstance(report.get('items'), list):
        raise RuntimeError('Нода вернула неподходящий отчёт Guard. Проверьте обновление агента.')
    if section == 'release-plan':
        expected = ipaddress.ip_network(address + '/' + str(ipaddress.ip_address(address).max_prefixlen))
        if report.get('complete') is not True or ipaddress.ip_network(report.get('target', '')) != expected:
            raise RuntimeError('План не соответствует выбранной блокировке. Обновите данные.')
    return report


def guard_release_request(ui: UI, node_id: str, action: str, payload: dict) -> dict:
    if node_id == 'primary':
        response = subprocess.run([sys.executable, str(ROOT / 'scripts/guard-remote-release.py'),
                                   '--action', action, '--payload', json.dumps(payload)],
                                  capture_output=True, text=True, timeout=110, check=False)
        if response.returncode:
            raise RuntimeError('Guard не подтвердил операцию. Проверьте диагностику главной ноды.')
        report = json.loads(response.stdout)
    else:
        job = node_job_command('create', '--node', node_id, '--action', action,
                               '--payload', json.dumps(payload))
        done = wait_for_node_job(ui, job['id'], attempts=20, delay=1, title='Guard • ' + node_id)
        report = done.get('result') or {}
    if report.get('node_id') != node_id or report.get('address') != payload['address']:
        raise RuntimeError('Ответ не соответствует выбранной ноде или адресу')
    return report


def guard_confirm_remote_release(ui: UI, node: dict, report: dict, body: list[str]) -> bool:
    node_id = str(node['id'])
    address = str(ipaddress.ip_network(report['target']).network_address)
    request = {'node_id': node_id, 'address': address, 'plan_id': report.get('plan_id')}
    try:
        prepared = guard_release_request(ui, node_id, 'guard-release-prepare', request)
        if (prepared.get('status') != 'prepared' or prepared.get('plan_id') != request['plan_id']
                or not re.fullmatch(r'[0-9a-f]{32}', str(prepared.get('ticket', '')))):
            raise RuntimeError('Не удалось подготовить подтверждение; бан не изменён')
        text = '\n'.join(body) + '\n\nПодтверждение действует 5 минут. При изменении бана нужен новый план.'
        if not ui.yesno('Снять этот бан?', text, yes='Снять и проверить', no='Отмена'):
            return False
        result = guard_release_request(ui, node_id, 'guard-release-apply',
                                       {'node_id': node_id, 'address': address, 'ticket': prepared['ticket']})
        if result.get('status') != 'completed' or result.get('released') is not True:
            raise RuntimeError('Результат снятия не подтверждён')
        if result.get('replayed') or result.get('current_state_checked') is not True:
            message = 'Возвращён результат прежней операции. Текущее состояние нужно обновить.'
        else:
            message = 'Точный бан снят и проверен на ноде ' + str(node.get('name') or node_id) + '.'
        if result.get('remaining'):
            message += '\nОстались перекрывающие блокировки: ' + ', '.join(result['remaining'])
        ui.message('Результат', message + '\nНовая атака может вызвать новый бан.')
        return True
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        ui.message('Снятие не подтверждено', str(error) + '\nНе повторяйте снятие вслепую. '
                   'Запрос мог продолжиться в фоне; обновите блокировки и журнал решений.')
        return True  # Invalidate cached block state even on an uncertain result.


def guard_remote_block_card(ui: UI, node: dict, item: dict, lines: list[str]) -> bool:
    network = ipaddress.ip_network(item['title'])
    if network.prefixlen != network.max_prefixlen:
        ui.textbox('Блокировка сети', '\n'.join(lines) + '\nПлан для целой подсети пока недоступен.')
        return False
    while True:
        try:
            owners=item.get('web_owners') or []
            options=[('owner:'+r['id'],'🔓 Снять основание: '+guard_rule_name(r)) for r in owners] if owners else [('plan','Посмотреть план разблокировки')]
            choice=ui.menu('Блокировка • ' + item['title'], '\n'.join(lines),options,cancel='К блокировкам')
            if choice.startswith('owner:'):
                guard_remote_configure(ui,node,'web-release',{'address':str(network.network_address),'rule_id':choice.split(':',1)[1]})
                return True
            report = guard_remote_page(ui, str(node['id']), 'release-plan', 1, 24,
                                       str(network.network_address))
            body = ['Нода: ' + str(node.get('name') or node['id']),
                    'Проверено: ' + journal_time(report['generated_at'])]
            for row in report['items']:
                body.extend(field + ': ' + str(value) for field, value in row['fields'].items())
            try:
                if report.get('can_prepare') is True:
                    ui.menu('План разблокировки • Guard', '\n'.join(body),
                            [('prepare', 'Подготовить подтверждение снятия')], cancel='К блокировке')
                    if guard_confirm_remote_release(ui, node, report, body):
                        return True
                else:
                    ui.textbox('План разблокировки • Guard', '\n'.join(body))
            except Cancelled:
                continue
        except Cancelled:
            return False
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            ui.message('План недоступен', str(error))


def guard_remote_browse(ui: UI, node: dict, section: str) -> None:
    page, hours, cache = 1, 24, {}
    titles = {'events': 'События', 'blocks': 'Блокировки', 'rules': 'Правила', 'offenders': 'Локальный список', 'exceptions': 'Доверенные адреса'}
    while True:
        key = (page, hours)
        if key not in cache:
            cache[key] = guard_remote_page(ui, str(node['id']), section, page, hours)
        report = cache[key]
        items = report['items']
        choices = [(str(i), GUARD_RULE_NAMES.get(item['title'], item['title'])) for i, item in enumerate(items)]
        if report['page'] > 1: choices.append(('prev', 'Предыдущая страница'))
        if report['page'] < report['pages']: choices.append(('next', 'Следующая страница'))
        choices.append(('refresh', 'Обновить с выбранной ноды'))
        if section == 'events': choices.append(('period', 'Изменить период'))
        summary = f"Нода: {node.get('name') or node['id']}\nСтраница {report['page']} из {report['pages']} • записей: {report['total']}\n"
        summary += 'Получено: ' + journal_time(report['generated_at'])
        summary += ('\nСнятие бана — из карточки, после плана и подтверждения.' if section == 'blocks'
                    else '\nТолько просмотр; настройки не меняются.')
        if report.get('source_updated_at'):
            summary += '\nДанные источника: ' + journal_time(report['source_updated_at'])
        if not report.get('complete'):
            summary += '\nОтчёт неполный или ограничен сохранённой историей.'
        try:
            choice = ui.menu(titles[section] + ' • Guard', summary, choices, cancel='К выбранной ноде')
            if choice == 'refresh': cache.clear(); continue
            if choice == 'prev': page = report['page'] - 1; continue
            if choice == 'next': page = report['page'] + 1; continue
            if choice == 'period':
                try:
                    hours = int(ui.menu('Период событий', 'Подробные события могут храниться меньше выбранного периода.',
                                        [('1', 'Час'), ('24', 'Сутки'), ('168', '7 дней')], cancel='Назад'))
                except Cancelled:
                    continue
                page, cache = 1, {}; continue
            item = items[int(choice)]
            labels = {'block': 'блокировать', 'observe': 'наблюдать', 'off': 'выключено', 'enforce': 'применять',
                      'ssh': 'только SSH', 'web-only': 'только веб', 'web': 'веб', 'all-inbound': 'все входящие службы',
                      'unknown': 'неизвестно', 'failed': 'неудача', 'ok': 'успех'}
            lines = ['Нода: ' + str(node.get('name') or node['id'])]
            if section == 'rules':
                kind=item['fields'].get('Тип события') or item['title']
                lines += [guard_rule_description({'id':kind}), '']
            for field, value in item['fields'].items():
                if field == 'Тип события':
                    value=GUARD_RULE_NAMES.get(value,value)
                if field == 'Правила':
                    value = '; '.join(GUARD_RULE_NAMES.get(x.strip(), x.strip()) for x in value.split(','))
                lines.append(field + ': ' + labels.get(value, value))
            try:
                if section == 'blocks':
                    if guard_remote_block_card(ui, node, item, lines):
                        cache.clear()
                else:
                    ui.textbox(GUARD_RULE_NAMES.get(item['title'], item['title']), '\n'.join(lines))
            except Cancelled:
                continue
        except Cancelled:
            return


def guard_config_request(ui: UI, node_id: str, action: str, payload: dict) -> dict:
    if node_id == 'primary':
        response = subprocess.run([sys.executable, str(ROOT / 'scripts/guard-remote-config.py'),
            '--action', action, '--payload', json.dumps(payload)], capture_output=True, text=True, timeout=110)
        if response.returncode:
            raise RuntimeError(response.stderr.strip() or 'Настройка не подтверждена')
        result = json.loads(response.stdout)
    else:
        job = node_job_command('create', '--node', node_id, '--action', action, '--payload', json.dumps(payload))
        result = wait_for_node_job(ui, job['id'], attempts=100, delay=1,
                                  title='Настройка Guard • ' + node_id).get('result') or {}
    if result.get('node_id') != node_id:
        raise RuntimeError('Ответ пришёл не от выбранной ноды')
    return result


def guard_remote_configure(ui: UI, node: dict, kind: str, settings: dict) -> None:
    node_id = str(node['id'])
    preview = guard_config_request(ui, node_id, 'guard-config-prepare',
        {'node_id': node_id, 'kind': kind, 'settings': settings})
    if preview.get('status') != 'prepared' or preview.get('kind') != kind:
        raise RuntimeError('План изменения не подтверждён')
    text = '\n'.join(['Нода: ' + str(node.get('name') or node_id),
                       'Подтверждение действует 5 минут.', *preview.get('changes', []),
                       preview.get('note', ''), 'Применить именно этот план?'])
    if not ui.yesno('План изменения Guard', text):
        return
    try:
        result = guard_config_request(ui, node_id, 'guard-config-apply',
                                      {'node_id': node_id, 'ticket': preview['ticket']})
        if result.get('status') != 'completed' or not result.get('saved'):
            raise RuntimeError('Нет подтверждения сохранения')
        message = ('Настройки сохранены и проверены на выбранной ноде.' if not result.get('replayed')
                   else 'Получен результат прежней операции. Обновите состояние.')
        if kind == 'ban' and not result.get('replayed'):
            message = 'Бан подтверждён выбранной нодой.\nЗакрыт только ' + ('SSH' if settings['scope'] == 'ssh' else 'веб') + ' на ' + guard_duration_label(settings['seconds']) + '.\nVPN и подписки не заблокированы.'
        if kind == 'web-release' and not result.get('replayed'):
            message='Выбранное основание снято и проверено.\n'+('Другие веб-баны продолжают закрывать доступ.' if result.get('remaining_blocked') else 'Веб-баны этого исполнителя для адреса сняты.')
        if result.get('next_collection_cycle'):
            message += '\nНовые события будут оцениваться по ним со следующего цикла сбора.'
        ui.message('Результат • ' + str(node.get('name') or node_id), message)
    except (RuntimeError, ValueError, subprocess.TimeoutExpired):
        ui.message('Результат нужно проверить',
                   'Ответ не получен или изменение не подтверждено. Не повторяйте вслепую: обновите состояние ноды.')


def guard_manual_ban_inputs(ui):
    address = str(ipaddress.ip_address(ui.input('🚫 Ручной бан', 'Один IPv4 или IPv6. Доверенные адреса блокировать нельзя.')))
    scope = ui.menu('Что закрыть?', 'Блокировка только выбранной службы. VPN и подписки сохраняют доступ.',
                    [('ssh','🔐 Только SSH'),('web','🌐 Только веб')])
    seconds = int(ui.menu('Срок блокировки', 'Срок применяется только к этому IP.',
                          [('3600','Час'),('86400','Сутки'),('604800','7 дней'),('2592000','30 дней')]))
    reason = ui.input('Причина', 'Коротко опишите причину ручного бана:')
    return {'address':address,'scope':scope,'seconds':seconds,'reason':reason}


def guard_remote_settings_menu(ui: UI, node: dict) -> None:
    kind = ui.menu('Настройки • ' + str(node.get('name') or node['id']),
        'Изменяется только выбранная нода. Перед сохранением будет показан план.',
        [('ban', '🚫 Назначить ручной бан'), ('web-release', '🔓 Снять одно основание веб-бана'), ('exception', 'Добавить или убрать доверенный IP'), ('ssh', 'Общая SSH-защита'),
         ('web', 'Общая веб-защита'), ('rule-create', '➕ Создать своё правило'), ('rule', 'Отдельное правило Guard')], cancel='Назад')
    if kind == 'ban':
        settings = guard_manual_ban_inputs(ui)
    elif kind == 'web-release':
        address=str(ipaddress.ip_address(ui.input('Снятие веб-бана','Точный IPv4 или IPv6:')))
        report=guard_remote_page(ui,str(node['id']),'summary',1,24)['summary']
        rules=[r for r in report.get('configured_rules',[]) if r.get('scope')=='web' and r.get('duration_source')=='managed-web-rule']
        if not rules:
            ui.message('Недоступно','Независимые веб-баны этой нодой не подтверждены.')
            return
        selected=ui.menu('Основание бана','Нода проверит наличие выбранного основания и покажет, что останется.',
            [(r['id'],guard_rule_name(r)) for r in rules],cancel='Назад')
        settings={'address':address,'rule_id':selected}
    elif kind == 'exception':
        enabled = ui.menu('Доверенный IP', 'Действующие баны снимаются отдельно.',
                          [('yes', 'Добавить исключение'), ('no', 'Убрать исключение')], cancel='Назад') == 'yes'
        settings = {'address': ui.input('Адрес', 'Один IPv4 или IPv6:'), 'enabled': enabled}
    elif kind == 'rule-create':
        templates=[('ssh-usernames-fast','Быстрый перебор имён SSH'),
                   ('ssh-failures-day','Ошибки входа SSH'),
                   ('ssh-threat-day','Ошибки SSH + список угроз'),
                   ('web-slow-day','Вредоносные веб-запросы'),
                   ('web-threat-day','Вредоносные веб-запросы + список угроз'),
                   ('web-probe','Поиск служебных файлов')]
        template=ui.menu('➕ Новое правило • '+str(node.get('name') or node['id']),
                         'Выберите тип события. Правило сохранится выключенным.',templates,cancel='Назад')
        ui.textbox('Что учитывается',guard_rule_description({'id':template},detailed=True))
        name=ui.input('Название правила','До 64 символов:',dict(templates)[template]).strip()
        count=int(ui.input('Порог','Количество событий:', '3'))
        window=guard_duration_input(ui,'Период подсчёта',900,86400)
        settings={'create_template':template,'name':name,'events':count,'window_seconds':window}
    elif kind == 'rule':
        report = guard_remote_page(ui, str(node['id']), 'summary', 1, 24)['summary']
        rules = [r for r in report.get('configured_rules', [])
                 if r.get('executor') != 'fail2ban' and not r.get('retired')]
        if not rules:
            ui.message('Правила недоступны', 'Нода не вернула отдельные правила. Обновите её состояние.')
            return
        identifier = ui.menu('Правило выбранной ноды',
            'Показаны полученные настройки ноды. Перед сохранением они будут проверены повторно.',
            [(r['id'], guard_rule_row(r)) for r in rules], cancel='Назад')
        rule = next(r for r in rules if r['id'] == identifier)
        own_duration = rule.get('scope') == 'ssh' or rule.get('duration_source') == 'managed-web-rule'
        field = ui.menu('Что изменить', guard_rule_name(rule)+'\n'+guard_rule_description(rule),
            [('mode', 'Режим: '+{'block':'блокировка','observe':'наблюдение','off':'выключено'}.get(rule.get('mode'),'неизвестно')),
             ('events', 'Количество событий: '+str(rule.get('events'))),
             ('window_seconds', 'Период подсчёта: '+guard_duration_label(rule.get('window_seconds')))]
            + ([('seconds', 'Первый бан: '+guard_duration_label(rule.get('seconds'))),
                ('repeat_seconds', 'Повторы: '+(' → '.join(guard_duration_label(v) for v in rule.get('repeat_seconds', [])) or 'без усиления'))]
               if own_duration else []), cancel='Назад')
        if field == 'mode':
            value = ui.menu('Режим', ('Выключение снимает только баны этого правила при следующем сборе; другие основания сохраняются.' if own_duration else 'Уже назначенные веб-баны сохранятся до срока или отдельного снятия.'),
                            [('block', 'Блокировать'), ('observe', 'Наблюдать'), ('off', 'Выключить')], cancel='Назад')
        elif field == 'repeat_seconds':
            value = [int(x) * 86400 for x in ui.input('Повторы', 'Сроки в днях через пробел, например: 7 30').split()]
        else:
            factor = 60 if field == 'window_seconds' else 3600 if field == 'seconds' else 1
            value = int(ui.input('Значение', {'events': 'Количество событий:', 'window_seconds': 'Период в минутах:', 'seconds': 'Срок в часах:'}[field])) * factor
        settings = {'id': identifier, field: value}
    else:
        enabled = True if kind == 'ssh' else ui.menu('Веб-защита',
            'Выключение снимет действующие веб-баны.', [('yes', 'Включить'), ('no', 'Выключить')], cancel='Назад') == 'yes'
        settings = {'enabled': enabled,
            'attempts': int(ui.input('Порог', 'Количество ошибок или вредоносных запросов:')),
            'window': int(ui.input('Период', 'Период подсчёта в минутах:')) * 60,
            'duration': int(ui.input('Срок', 'Первый бан в часах:')) * 3600,
            'incremental': ui.menu('Повторы', 'Усиление по общим настройкам защиты.',
                [('yes', 'Усиливать повторные баны'), ('no', 'Одинаковый срок')], cancel='Назад') == 'yes'}
    guard_remote_configure(ui, node, kind, settings)


def guard_node_view_menu(ui: UI, node: dict, state: str, result: dict) -> None:
    summary = None
    hours = 24
    while True:
        try:
            # Recheck age on every redraw without issuing a network request.
            if result:
                state, result = guard_node_job_state([{
                    'action': 'guard-status', 'target_node_id': str(node['id']),
                    'status': 'completed', 'updated_at': 0, 'result': result,
                }], str(node['id']))
            if summary is None:
                summary = guard_remote_page(ui, str(node['id']), 'summary', 1, hours)['summary']
            current, _ = guard_node_job_state([{'action': 'guard-status', 'target_node_id': str(node['id']),
                'status': 'completed', 'updated_at': 0, 'result': summary}], str(node['id']))
            body = guard_home_summary(summary)
            if current != 'данные свежие':
                body = 'Сохранённый отчёт устарел. Выберите «Обновить».\n' + body
            choice = ui.menu('Guard • ' + str(node.get('name') or node['id']), body,
                [('refresh', 'Обновить сводку'), ('events', 'События SSH и веба'), ('blocks', 'Действующие блокировки'),
                 ('ban', '🚫 Назначить ручной бан'), ('rules', 'Настроенные правила'), ('exceptions', 'Доверенные адреса'),
                 ('settings', 'Изменить настройки этой ноды'), ('offenders', '📝 Локальный список нарушителей'),
                 ('period', 'Период статистики')], cancel='К списку нод')
            if choice == 'refresh':
                summary = None
            elif choice == 'period':
                hours = int(ui.menu('Период сводки ноды', 'Накопленные итоги хранятся 31 день.',
                    [('1','Час'),('24','Сутки'),('168','7 дней'),('720','30 дней')],cancel='Назад'))
                summary = None
            elif choice == 'ban':
                guard_remote_configure(ui, node, 'ban', guard_manual_ban_inputs(ui))
                summary = None
            elif choice == 'settings':
                try:
                    guard_remote_settings_menu(ui, node)
                except Cancelled:
                    pass
                summary = None
            else:
                guard_remote_browse(ui, node, choice)
        except Cancelled:
            return
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            ui.message('Не удалось получить отчёт', str(error))


def guard_nodes_menu(ui: UI) -> None:
    while True:
        nodes = [node for node in node_registry_command("list").get("nodes", [])
                 if node.get("id") != "primary" and node.get("enabled", True)]
        jobs = node_job_command("list").get("jobs", [])
        states = {str(node["id"]): guard_node_job_state(jobs, str(node["id"])) for node in nodes}
        states["primary"] = guard_local_state()
        options = [("refresh", "Проверить ноды сейчас"),
                   ("primary", f"Главная нода • {guard_node_summary(*states['primary'])}")]
        options.extend((str(node["id"]), f"{node.get('name') or node['id']} • "
                        f"{guard_node_summary(*states[str(node['id'])])}")
                       for node in nodes)
        try:
            choice = ui.menu("Guard • ноды", "Состояние главной и дополнительных нод.\n"
                             "Свежий отчёт не заменяет сквозную проверку защиты.",
                             options, cancel="Назад")
        except Cancelled:
            return
        if choice == "refresh":
            if not nodes:
                ui.message("Guard • ноды", "Зарегистрированных дополнительных нод пока нет.")
                continue
            pending = []
            try:
                for node in nodes:
                    job = node_job_command("create", "--node", str(node["id"]), "--action", "guard-status")
                    pending.append((str(node["id"]), str(job["id"])))
                for node_id, job_id in pending:
                    wait_for_node_job(ui, job_id, attempts=20, delay=1,
                                      title=f"Guard • {node_id}")
            except RuntimeError as error:
                ui.message("Проверка не завершена", str(error))
            continue
        node = ({"id": "primary", "name": "Главная нода"} if choice == "primary" else
                next(node for node in nodes if str(node["id"]) == choice))
        state, result = states[choice]
        guard_node_view_menu(ui, node, state, result)


def cascade_wizard_menu(ui: UI) -> None:
    catalog = cascade_command("--catalog").get("relays", [])
    if not catalog:
        ui.textbox(
            "Мастер каскадов",
            "🟡 Нет проверенных служебных relay.\n\n"
            "Сначала зарегистрируйте выходную ноду и выполните сквозную проверку relay. "
            "Непроверенный выход нельзя назначить пользовательскому каскаду.",
        )
        return
    options = []
    by_tag = {}
    for relay in catalog:
        family = {
            "ipv4": "IPv4", "ipv6": "IPv6", "auto": "IPv6 → IPv4 автоматически",
        }.get(str(relay.get("family", "")), "не определена")
        flag = country_flag(str(relay.get("country", "")))
        tag = str(relay["tag"])
        by_tag[tag] = relay
        options.append((tag, f"{flag} {relay.get('country') or relay.get('exit_id')} • {family} • проверен"))
    try:
        selected = ui.menu(
            "Создание каскада",
            "Показаны только relay, которые уже прошли реальную внешнюю проверку.",
            options, cancel="Назад",
        )
    except Cancelled:
        return
    relay = by_tag[selected]
    preview = cascade_plan_text(relay)
    if not ui.yesno(
        "План каскада", preview,
        yes="Создать и проверить", no="Назад",
    ):
        return
    arguments = ["--relay-tag", selected]
    for address in relay.get("expected_egress") or []:
        arguments.extend(["--expected-egress", str(address)])
    result = cascade_command(*arguments, "--apply")
    check = result.get("check") or {}
    ui.textbox(
        "Каскад создан",
        "\n".join([
            "🟢 Каскад применён и прошёл сквозную проверку.",
            f"Внешний IP: {check.get('egress_ip', 'подтверждён')}",
            f"Служебный выход: {selected}",
            f"Резервная копия: {result.get('backup', 'создана')}", "",
            "Прямые подключения не изменены.",
            "Публиковать каскад пользователям можно только после клиентской проверки.",
        ]),
    )


def nodes_menu(ui: UI) -> None:
    while True:
        registry = node_registry_command("list")
        options = [
            ("create-cascade", "➕ Создать новый каскад"),
            ("cascades", "🔀 Центральное управление каскадами"),
            ("guard-nodes", "🛡️ Guard • состояние дополнительных нод"),
            ("jobs", "📨 Задания дополнительных нод"),
            ("invite", "🔑 Создать одноразовый код подключения"),
            ("add", "➕ Зарегистрировать ноду вручную"),
        ]
        for record in registry.get("nodes", []):
            status = NODE_STATUS_LABELS.get(str(record.get("status")), str(record.get("status", "—")))
            enabled = "" if record.get("enabled", True) else " • отключена"
            options.append((str(record["id"]), (
                f"{country_flag(str(record.get('country', '')))} {record.get('name')} "
                f"• {record.get('role_label', record.get('role'))} • {status}{enabled}"
            )))
        try:
            choice = ui.menu(
                "Ноды и каскады",
                "Безопасный реестр главной ноды. Секреты подключений в этот список не входят.",
                options, cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "create-cascade":
            create_cascade_centrally(ui)
        elif choice == "cascades":
            shared_cascades_menu(ui)
        elif choice == "guard-nodes":
            guard_nodes_menu(ui)
        elif choice == "jobs":
            node_jobs_menu(ui)
        elif choice == "invite":
            create_node_invite_menu(ui)
        elif choice == "add":
            register_node_menu(ui)
        else:
            one_node_menu(ui, choice)


def human_size(value: int) -> str:
    size = float(value)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if size < 1024 or unit == "ТБ":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} ТБ"


def cleanup_settings_text(config: dict) -> str:
    return "\n".join([
        f"Полные копии: хранить {config['node_backups_keep']} шт., не дольше {config['node_backups_days']} дней",
        f"Операционные копии: {config['operation_backups_keep']} шт. в разделе, {config['operation_backups_days']} дней",
        f"Установочные снимки: {config['transactions_keep']} шт., {config['transactions_days']} дней",
        f"Системный журнал: {config['journal_days']} дней, максимум {config['journal_max_mb']} МБ",
        "Журнал установки: 4 ротации, не более 10 МБ на активный файл",
    ])


def storage_status_text(report: dict) -> str:
    storage = report.get("storage") or {}
    filesystem = storage.get("filesystem") or {}
    usage = storage.get("usage") or {}
    counts = storage.get("counts") or {}
    timer = storage.get("timer") or {}
    active = timer.get("active") == "active"
    enabled = timer.get("enabled") == "enabled"
    last = report.get("last_run") or {}
    return "\n".join([
        "💽 Диск сервера", "",
        f"Всего: {human_size(int(filesystem.get('total_bytes', 0)))}",
        f"Занято: {human_size(int(filesystem.get('used_bytes', 0)))} "
        f"({filesystem.get('used_percent', 0)}%)",
        f"Свободно: {human_size(int(filesystem.get('free_bytes', 0)))}", "",
        "📦 Использование DKBOX",
        f"Резервные копии: {human_size(int(usage.get('backups_bytes', 0)))} "
        f"({counts.get('full_backups', 0)} полных, {counts.get('operation_backups', 0)} служебных)",
        f"Установочные снимки: {human_size(int(usage.get('transactions_bytes', 0)))} "
        f"({counts.get('transactions', 0)})",
        f"Системный журнал: {human_size(int(usage.get('journal_bytes', 0)))}",
        f"Журнал установки: {human_size(int(usage.get('install_log_bytes', 0)))}", "",
        "⏱ Автоочистка",
        f"Таймер: {'🟢 включён и работает' if active and enabled else '🔴 требует проверки'}",
        f"Следующий запуск: {timer.get('next_run') or 'не определён'}",
        f"Последний запуск: {last.get('completed_at', 'ещё не выполнялся')}",
        f"Освобождено в последний раз: {human_size(int(last.get('reclaimed_bytes', 0)))}",
    ])


def cleanup_plan_text(plan: dict) -> str:
    candidates = plan.get("candidates") or []
    lines = [
        cleanup_settings_text(plan["settings"]), "",
        f"Будет удалено: {plan.get('files', 0)}",
        f"Освободится приблизительно: {human_size(int(plan.get('reclaim_bytes', 0)))}",
        f"Свежих полных копий останется минимум: {plan.get('newest_full_backups_preserved', 1)}",
        "Неизвестные файлы и каталоги: не затрагиваются",
    ]
    if candidates:
        lines.extend(["", "К удалению:"])
        lines.extend(
            f"  • {pathlib.Path(str(item['path'])).name} — {human_size(int(item['size_bytes']))} ({item['reason']})"
            for item in candidates[:20]
        )
        if len(candidates) > 20:
            lines.append(f"  • …ещё {len(candidates) - 20}")
    return "\n".join(lines)


def cleanup_preset_menu(ui: UI) -> None:
    choice = ui.menu(
        "Сроки хранения",
        "Выберите готовый безопасный комплект. Новая политика начнёт действовать со следующего запуска.",
        [
            ("balanced", "✅ Обычный — 4 полных копии, журналы 14 дней"),
            ("careful", "💾 Бережный — 6 полных копий, журналы 30 дней"),
            ("compact", "🧹 Компактный — 3 полных копии, журналы 7 дней"),
        ], cancel="Назад",
    )
    presets = {
        "balanced": (4, 30, 20, 14, 2, 7, 14, 200),
        "careful": (6, 60, 30, 30, 3, 14, 30, 300),
        "compact": (3, 14, 10, 7, 1, 3, 7, 100),
    }
    values = presets[choice]
    keys = (
        "node-backups-keep", "node-backups-days", "operation-backups-keep",
        "operation-backups-days", "transactions-keep", "transactions-days",
        "journal-days", "journal-max-mb",
    )
    arguments = [part for pair in zip((f"--{key}" for key in keys), map(str, values)) for part in pair]
    preview = dict(zip((key.replace("-", "_") for key in keys), values))
    if not ui.yesno(
        "Сохранить сроки хранения", cleanup_settings_text(preview), yes="Сохранить", no="Назад",
    ):
        return
    result = storage_cleanup_command("configure", *arguments)
    ui.textbox("Автоочистка настроена", "🟢 Настройки сохранены.\n\n" + cleanup_settings_text(result["settings"]))


def storage_cleanup_menu(ui: UI) -> None:
    while True:
        report = storage_cleanup_command("status")
        last = report.get("last_run") or {}
        description = cleanup_settings_text(report["settings"])
        description += "\n\nПоследний запуск: " + str(last.get("completed_at", "ещё не выполнялся"))
        if last:
            description += f"\nОсвобождено: {human_size(int(last.get('reclaimed_bytes', 0)))}"
        try:
            choice = ui.menu(
                "Хранилище и автоочистка", description,
                [
                    ("status", "📊 Состояние диска и автоочистки"),
                    ("run", "🧹 Показать план и очистить сейчас"),
                    ("policy", "⚙ Изменить сроки хранения"),
                ], cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "status":
            ui.textbox("Состояние хранилища", storage_status_text(report))
            continue
        if choice == "policy":
            cleanup_preset_menu(ui)
            continue
        plan = storage_cleanup_command("plan")
        preview = cleanup_plan_text(plan)
        if not plan.get("candidates"):
            ui.textbox(
                "Очистка не требуется",
                preview + "\n\nСистемный журнал и logrotate будут обслужены ежедневным таймером.",
            )
            continue
        warning = (
            "🚨 УКАЗАННЫЕ СТАРЫЕ КОПИИ БУДУТ УДАЛЕНЫ!\n\n" + preview
            + "\n\nСвежие полные копии сохраняются. Для запуска введите точно: ОЧИСТИТЬ"
        )
        if ui.input("Подтверждение очистки", warning, danger=True) != "ОЧИСТИТЬ":
            ui.message("Очистка отменена", "Файлы не изменены.")
            continue
        result = storage_cleanup_command(
            "apply", "--confirm-sha256", str(plan["confirm_sha256"]),
        )
        ui.textbox(
            "Очистка завершена",
            f"🟢 Удалено: {result.get('removed_count', 0)}\n"
            f"Освобождено: {human_size(int(result.get('reclaimed_bytes', 0)))}\n\n"
            "Неизвестные файлы не затрагивались.",
        )


def create_backup(ui: UI) -> None:
    if not ui.yesno(
        "Резервная копия",
        "Сохранить базу 3X-UI, сертификаты, Nginx, Lampac, TorrServer, закрытые данные установщика и правила клиентов?",
        yes="Создать", no="Отмена",
    ):
        return
    role = load(STATE).get("role", "unknown") if STATE.exists() else "unknown"
    result = subprocess.run(
        ["bash", str(ROOT / "scripts/backup-node.sh"), str(role), "/root/dkbox-backups"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip())
    archive_line = next((line for line in result.stdout.splitlines() if line.startswith("Создан секретный архив: ")), "")
    archive = archive_line.removeprefix("Создан секретный архив: ").strip()
    if not archive:
        raise RuntimeError("сценарий не сообщил путь резервной копии")
    verify = subprocess.run(
        ["bash", str(ROOT / "scripts/verify-backup.sh"), archive],
        capture_output=True, text=True, check=False,
    )
    if verify.returncode != 0:
        raise RuntimeError("архив создан, но не прошёл проверку:\n" + (verify.stderr or verify.stdout))
    size = pathlib.Path(archive).stat().st_size
    instruction = pathlib.Path(archive).with_name(
        pathlib.Path(archive).name.removesuffix(".tar.gz") + ".restore.txt"
    )
    if not instruction.is_file():
        raise RuntimeError("архив создан, но пошаговая инструкция восстановления отсутствует")
    ui.textbox("Резервная копия готова", "\n".join([
        "🟢 Архив создан и проверен.", "",
        f"Файл: {archive}", f"Размер: {size / 1024 / 1024:.1f} МБ",
        f"SHA256: {archive}.sha256",
        f"Инструкция: {instruction}", "",
        "Скопируйте на компьютер все три файла: архив, SHA256 и инструкцию.",
    ]))


def backup_summary_text(item: dict) -> str:
    size = int(item.get("size_bytes", 0)) / 1024 / 1024
    created = str(item.get("created_at", "—"))
    components = item.get("components", [])
    lines = [
        f"Архив: {item.get('name', pathlib.Path(str(item.get('archive', '—'))).name)}",
        f"Создан: {created}",
        f"Роль ноды: {item.get('node_role', '—')}",
        f"Сервер: {item.get('hostname', '—')}",
        f"Размер: {size:.1f} МБ",
        f"Файлов и каталогов: {item.get('file_count', '—')}",
        f"SHA-256: {item.get('sha256', '—')}",
        "",
        "Содержимое:",
        *(f"  ✅ {name}" for name in components),
    ]
    if item.get("xui_inbounds") is not None:
        lines.extend(["", f"Подключений в базе 3X-UI: {item['xui_inbounds']}"])
    if item.get("error"):
        lines.extend(["", f"🔴 Ошибка: {item['error']}"])
    return "\n".join(lines)


def restore_backup(ui: UI, item: dict) -> None:
    archive = str(item["archive"])
    plan = backup_command("restore", "--archive", archive)
    warning = (
        "🚨 ВНИМАНИЕ: состояние главной ноды будет заменено!\n\n"
        + backup_summary_text(plan)
        + "\n\nПеред изменением будет создана и проверена страховочная копия. "
        "При ошибке она восстановится автоматически. Активные соединения "
        "кратковременно прервутся.\n\n"
        "Чтобы продолжить, введите точно: ВОССТАНОВИТЬ"
    )
    if ui.input("Восстановление главной ноды", warning, danger=True) != "ВОССТАНОВИТЬ":
        ui.message("Восстановление отменено", "Текущее состояние ноды не изменено.")
        return
    role = load(STATE).get("role", "unknown") if STATE.exists() else "unknown"
    ui.status(
        "♻️ Восстановление главной ноды",
        "🟢 ВАЖНО • ВОССТАНОВЛЕНИЕ ВЫПОЛНЯЕТСЯ\n\n"
        "1/5 • проверка архива и контрольной суммы\n"
        "2/5 • создание страховочной копии\n"
        "3/5 • восстановление файлов и базы 3X-UI\n"
        "4/5 • запуск и проверка служб\n"
        "5/5 • локальная и внешняя диагностика\n\n"
        "🟡 Сервер работает — не закрывайте терминал!\n"
        "Операция может занять несколько минут.",
    )
    result = backup_command(
        "restore", "--archive", archive, "--role", str(role),
        "--confirm-sha256", str(plan["sha256"]), "--apply",
    )
    ui.textbox("Восстановление завершено", "\n".join([
        "🟢 Архив восстановлен и полностью проверен.", "",
        "✅ База 3X-UI и Nginx согласованы",
        "✅ Локальная проверка пройдена",
        "✅ Внешняя проверка пройдена",
        "✅ Подписка, правила и сервисы отвечают", "",
        f"Архив: {result['archive']}",
        f"Страховочная копия: {result['safety_backup']}",
        "", "Нода готова к использованию.",
    ]))


def saved_backups_menu(ui: UI) -> None:
    while True:
        report = backup_command("list")
        backups = report.get("backups", [])
        if not backups:
            ui.message("Сохранённые копии", "В /root/dkbox-backups пока нет архивов DKBOX.")
            return
        options = []
        for item in backups:
            marker = "🔴" if item.get("error") else "💾"
            created = str(item.get("created_at", "")) or "дата внутри архива"
            size = int(item.get("size_bytes", 0)) / 1024 / 1024
            options.append((str(item["archive"]), f"{marker} {created} • {size:.1f} МБ • {item['name']}"))
        try:
            selected = ui.menu(
                "Сохранённые резервные копии",
                "Выберите архив. Перед восстановлением он обязательно будет проверен.",
                options, cancel="Назад",
            )
        except Cancelled:
            return
        item = next(value for value in backups if value["archive"] == selected)
        while True:
            try:
                action = ui.menu(
                    "Резервная копия",
                    f"{item['name']}\nВыберите действие:",
                    [
                        ("inspect", "📋 Показать содержимое без восстановления"),
                        ("verify", "🩺 Полностью проверить архив"),
                    ],
                    cancel="К списку",
                )
            except Cancelled:
                break
            if action == "inspect":
                ui.textbox("Содержимое резервной копии", backup_summary_text(backup_command(
                    "inspect", "--archive", selected,
                )))
            elif action == "verify":
                verified = backup_command("verify", "--archive", selected)
                ui.textbox(
                    "Архив исправен",
                    "🟢 SHA-256, структура и база 3X-UI успешно проверены.\n\n"
                    + backup_summary_text(verified),
                )


def restore_current_node(ui: UI) -> None:
    backups = [item for item in backup_command("list").get("backups", []) if not item.get("error")]
    if not backups:
        ui.message(
            "Архив не найден",
            "В /root/dkbox-backups нет исправной резервной копии. "
            "Создайте новую копию или загрузите архив вместе с файлом .sha256.",
        )
        return
    try:
        selected = ui.menu(
            "Восстановление текущей VPS",
            "Будет заменено состояние именно этой ноды. Перед применением создаётся "
            "страховочная копия, а при ошибке выполняется автоматический откат.",
            [
                (
                    str(item["archive"]),
                    f"💾 {item.get('created_at', '')} • "
                    f"{int(item.get('size_bytes', 0)) / 1024 / 1024:.1f} МБ • {item['name']}",
                )
                for item in backups
            ],
            cancel="Назад",
        )
    except Cancelled:
        return
    item = next(value for value in backups if value["archive"] == selected)
    restore_backup(ui, item)


def replacement_plan_text(plan: dict) -> str:
    lines = [
        f"♻️ Восстановление: {plan.get('role_label', 'нода')} на новой VPS", "",
        f"Старый адрес: {plan['old_server_ip']}",
        f"Новый адрес: {plan['new_server_ip']}",
        f"Страна новой ноды: {plan['node_country']}", "",
        "Этапы:",
        *(f"  {index}. {name}" for index, name in enumerate(plan.get("stages", []), 1)),
        "", "После локальной проверки потребуется переключить DNS:",
        *(f"  {item['type']}  {item['name']} → {item['value']}" for item in plan.get("dns_records", [])),
        "", "✅ Старая нода не изменяется и остаётся доступной для отката.",
    ]
    if plan.get("peer_nodes_must_be_updated"):
        lines.extend(["", "⚠️ " + str(plan.get("peer_update_note", ""))])
    return "\n".join(lines)


def restore_on_new_node(ui: UI) -> None:
    backups = [item for item in backup_command("list").get("backups", []) if not item.get("error")]
    if not backups:
        ui.message(
            "Архив не найден",
            "Загрузите архив и файл .sha256 в /root/dkbox-backups, затем повторите операцию.",
        )
        return
    selected = ui.menu(
        "Архив прежней ноды",
        "Выберите проверяемую копию, которую нужно перенести:",
        [(str(item["archive"]), f"💾 {item.get('created_at', '')} • {item['name']}") for item in backups],
        cancel="Назад",
    )
    detected_ip = public_ip()
    new_ip = ui.input(
        "Новая VPS",
        "Публичный IPv4 новой VPS. Он должен отличаться от адреса в архиве.",
        detected_ip,
    )
    detected_country = detect_country()
    country = ui.input(
        "Страна новой ноды",
        "Двухбуквенный код страны, например FI, DE или NL.",
        detected_country or "FI",
    )
    plan = recovery_command(
        "plan", "--archive", selected, "--new-ip", new_ip, "--country", country,
    )
    warning = (
        "🚨 НА ЭТОЙ VPS БУДУТ УСТАНОВЛЕНЫ И ВОССТАНОВЛЕНЫ СЛУЖБЫ!\n\n"
        + replacement_plan_text(plan)
        + "\n\nНе запускайте операцию на действующей старой ноде. "
        "Чтобы начать, введите точно: РАЗВЕРНУТЬ"
    )
    if ui.input("Подтверждение новой ноды", warning, danger=True) != "РАЗВЕРНУТЬ":
        ui.message("Операция отменена", "На сервере ничего не изменено.")
        return
    ui.message(
        "Развёртывание новой ноды",
        "Установка может занять 10–20 минут. Не закрывайте SSH до появления результата.",
    )
    result = recovery_command(
        "apply", "--archive", selected, "--new-ip", new_ip, "--country", country,
        "--confirm-hostname", socket.gethostname(),
    )
    ui.textbox(
        "Локальное восстановление ноды завершено",
        replacement_plan_text(result)
        + "\n\n🟡 Теперь переключите указанные DNS-записи на новый адрес. "
        "Старую ноду пока не выключайте. После обновления DNS выберите "
        "«Подтвердить перенос после переключения DNS».",
    )


def recovery_modes_menu(ui: UI) -> None:
    """Keep rollback-in-place and replacement-node recovery visibly separate."""
    while True:
        try:
            choice = ui.menu(
                "♻️ Восстановление",
                "Выберите, где должна быть восстановлена резервная копия.",
                [
                    (
                        "current",
                        "🔄 Восстановить на этой VPS",
                    ),
                    (
                        "replacement",
                        "🆕 Развернуть на новой VPS",
                    ),
                ],
                cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "current":
            restore_current_node(ui)
        else:
            restore_on_new_node(ui)


def confirm_new_node_dns(ui: UI) -> None:
    state = load(STATE)
    additional = state.get("role") != "primary"
    details = (
        "Все домены уже направлены на новый адрес? Сейчас будут выполнены внешние "
        "проверки сайта, панели, подписки, авторизации и подключений."
    )
    if additional:
        details += (
            "\n\nТакже подтвердите, что на связанных нодах каскады уже переключены "
            "со старого IP на новый."
        )
    if not ui.yesno(
        "Подтверждение переноса",
        details,
        yes="Проверить", no="Назад",
    ):
        return
    arguments = ["confirm", "--confirm-hostname", socket.gethostname()]
    if additional:
        arguments.append("--confirm-peers-updated")
    result = recovery_command(*arguments)
    ui.textbox(
        "Перенос подтверждён",
        "🟢 DNS и внешние службы новой ноды проверены.\n\n"
        f"Старый адрес: {result['migration']['old_server_ip']}\n"
        f"Новый адрес: {result['migration']['new_server_ip']}\n\n"
        "Старую ноду рекомендуется оставить доступной на время наблюдения.",
    )


def backups_menu(ui: UI) -> None:
    while True:
        pending_migration = False
        if STATE.exists():
            pending_migration = (load(STATE).get("migration") or {}).get("status") == "awaiting-dns-switch"
        items = [
            ("create", "➕ Создать и проверить новую копию"),
            ("saved", "📂 Просмотреть и проверить сохранённые копии"),
            ("restore", "♻️ Восстановить из копии"),
        ]
        if pending_migration:
            items.append(("confirm-replacement", "🌐 Подтвердить перенос после переключения DNS"))
        try:
            choice = ui.menu(
                "Резервные копии и восстановление",
                "Архивы содержат секреты. Не добавляйте их в Git и храните зашифрованно.",
                items,
                cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "create":
            create_backup(ui)
        elif choice == "saved":
            saved_backups_menu(ui)
        elif choice == "restore":
            recovery_modes_menu(ui)
        else:
            confirm_new_node_dns(ui)


def run_maintenance(ui: UI, key: str) -> None:
    actions = {
        "nginx": (
            "Nginx", "Проверить конфигурацию и мягко перезагрузить Nginx?",
            [["nginx", "-t"], ["systemctl", "reload", "nginx"]],
        ),
        "xray": (
            "3X-UI / Xray", "Перезапустить 3X-UI и Xray? Активные соединения кратковременно прервутся.",
            [["systemctl", "restart", "x-ui"]],
        ),
        "lampac": (
            "Lampac", "Перезапустить Lampac и адаптер подписок?",
            [["systemctl", "restart", "lampac"],
             ["systemctl", "restart", "happ-sub-adapter"]],
        ),
        "geodata": (
            "Геобазы", "Скачать и проверить актуальные geoip.dat и geosite.dat прямо сейчас?",
            [["systemctl", "start", "dkbox-geo-update.service"]],
        ),
    }
    title, question, commands = actions[key]
    if not ui.yesno(f"Обслуживание • {title}", question, yes="Выполнить", no="Отмена"):
        return
    output = []
    for command in commands:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        output.append("$ " + " ".join(command))
        output.append((result.stdout + result.stderr).strip() or "Готово")
        if result.returncode != 0:
            ui.textbox(f"Ошибка • {title}", "\n".join(output))
            return
        if command[:2] == ["systemctl", "restart"]:
            service = command[-1]
            for _ in range(45):
                if service_is_active(service):
                    break
                time.sleep(1)
            else:
                output.append(f"Служба {service} не перешла в active за 45 секунд.")
                ui.textbox(f"Ошибка • {title}", "\n".join(output))
                return
    output.append("")
    output.append("Состояние после операции:")
    if key == "xray":
        output.append(f"3X-UI / Xray: {service_state('x-ui')}")
    elif key == "lampac":
        for service in ("lampac", "happ-sub-adapter"):
            output.append(f"{service}: {service_state(service)}")
    elif key == "nginx":
        output.append(f"Nginx: {service_state('nginx')}")
    else:
        output.append("Геобазы обновлены и проверены службой systemd.")
    ui.textbox(f"Готово • {title}", "\n".join(output))


def maintenance_menu(ui: UI) -> None:
    while True:
        try:
            choice = ui.menu("Обслуживание", "Выберите безопасную операцию:", [
                ("nginx", "🌐 Проверить и перезагрузить Nginx"),
                ("xray", "🛡️ Перезапустить 3X-UI / Xray"),
                ("lampac", "🎬 Перезапустить Lampac и адаптеры"),
                ("geodata", "🗺 Обновить геобазы сейчас"),
            ], cancel="Назад")
        except Cancelled:
            return
        run_maintenance(ui, choice)


def cleanup_delay_label(seconds: int, enabled: bool = True) -> str:
    if not enabled or seconds == 0:
        return "не удалять автоматически"
    labels = {
        1800: "30 минут", 7200: "2 часа", 21600: "6 часов", 86400: "1 сутки",
        2592000: "1 месяц", 7776000: "3 месяца", 15552000: "6 месяцев",
        31104000: "12 месяцев",
    }
    return labels.get(seconds, f"{seconds} секунд")


def lampac_torrserver_status_text(report: dict) -> str:
    service = "🟢 [ВКЛ]" if report.get("service") else "🔴 [СБОЙ]"
    guard = "🟢 [ВКЛ]" if report.get("guard") else "🔴 [ВЫКЛ]"
    return "\n".join([
        "СОСТОЯНИЕ",
        f"Служба Lampac / TorrServer: {service}",
        f"Защита настроек: {guard}", "",
        "ТЕКУЩИЕ НАСТРОЙКИ",
        f"Размер кеша: {report.get('cache_mb', 0)} МБ",
        f"Тайм-аут отключения: {report.get('disconnect_seconds', 0)} сек.", "",
        "Настройки меняет только администратор DKBOX.",
        "Пользователи могут добавлять и смотреть видео.",
    ])


def configure_lampac_modules(ui: UI, report: dict) -> str:
    modules = report.get("modules", [])
    current = {item["key"] for item in modules if item.get("enabled")}
    try:
        selected = ui.checklist(
            "Модули Lampac",
            "Отметьте модули, которые должны работать.\n"
            "Базовые компоненты интерфейса и авторизации защищены от отключения.",
            [
                (item["key"], f"{item['label']} — {item['description']}", bool(item.get("enabled")))
                for item in modules
            ],
            cancel="Назад",
        )
    except Cancelled:
        return ""
    if selected == current:
        return "ℹ️ Набор модулей не изменён."
    labels = {item["key"]: item["label"] for item in modules}
    enabled = [labels[key] for key in selected - current]
    disabled = [labels[key] for key in current - selected]
    lines = []
    if enabled:
        lines.extend(["Будут включены:", *(f"  • {item}" for item in enabled), ""])
    if disabled:
        lines.extend(["Будут отключены:", *(f"  • {item}" for item in disabled), ""])
    if "transcoding" in selected:
        lines.extend(["⚠ Транскодирование может сильно нагружать процессор.", ""])
    if "timecode" in selected and "sync" not in selected:
        lines.extend([
            "ℹ️ Для таймкодов требуется модуль синхронизации.",
            "Он будет включён автоматически.", "",
        ])
    lines.extend([
        "Перед изменением будет создана резервная копия.",
        "При ошибке прежняя конфигурация восстановится автоматически.",
    ])
    if not ui.yesno("Применить модули Lampac", "\n".join(lines), yes="Применить", no="Отмена"):
        return ""
    ui.status("Модули Lampac", "Lampac перезапускается и проверяет выбранные модули…")
    result = lampac_module_command("apply", "--enabled", ",".join(sorted(selected)))
    active = [item["label"] for item in result.get("modules", []) if item.get("enabled")]
    details = " • ".join(active) if active else "нет дополнительных модулей"
    dependency = ""
    if result.get("auto_enabled"):
        dependency = " Автоматически добавлены зависимости: " + ", ".join(
            labels.get(key, key) for key in result["auto_enabled"]
        ) + "."
    return f"🟢 Изменения применены. Активно: {details}.{dependency}"


def lampac_modules_status_text(report: dict, compact: bool = False) -> str:
    modules = report.get("modules", [])
    active = sum(bool(item.get("enabled")) for item in modules)
    if compact:
        lines = [
            ("🟢 Lampac" if report.get("service") else "🔴 Lampac")
            + f" • модулей {active}/{len(modules)}", "",
        ]
    else:
        lines = [
            "Lampac: " + ("🟢 РАБОТАЕТ" if report.get("service") else "🔴 НЕ РАБОТАЕТ"),
            f"Активно модулей: {active} из {len(modules)}", "",
        ]
    short_labels = {
        "online": "🌐 Онлайн-просмотр",
        "adult": "🔞 Взрослый раздел", "torrserver": "📺 TorrServer",
        "catalog": "🗂 Каталог", "dlna": "📡 DLNA", "jacred": "🔎 JacRed",
        "sync": "🔄 Синхронизация", "timecode": "🕒 Таймкоды",
        "tracks": "🎧 Дорожки", "transcoding": "🎞 Транскодирование",
        "weblog": "📝 WebLog",
    }
    for item in modules:
        enabled = bool(item.get("enabled"))
        running = bool(item.get("running", enabled))
        healthy = bool(item.get("healthy", running == enabled))
        if compact:
            if enabled and healthy:
                state = "🟢 [ВКЛ]"
            elif not enabled and healthy:
                state = "⚪ [ВЫКЛ]"
            elif enabled:
                state = "🔴 [СБОЙ]"
            else:
                state = "🟡 [НЕ ВЫКЛ]"
            label = short_labels.get(str(item.get("key")), str(item.get("label", "модуль")))
        else:
            if enabled and healthy:
                state = "🟢 РАБОТАЕТ"
            elif not enabled and healthy:
                state = "⚪ ОТКЛЮЧЁН"
            elif enabled:
                state = "🔴 ОШИБКА ЗАПУСКА"
            else:
                state = "🟡 ЕЩЁ РАБОТАЕТ"
            label = str(item["label"])
        lines.append(f"{state} • {label}")
    return "\n".join(lines)


def lampac_modules_menu(ui: UI) -> None:
    notice = ""
    while True:
        report = lampac_module_command("status")
        try:
            choice = ui.menu(
                "Модули Lampac",
                # Numbered/plain mode is commonly displayed through a tmux
                # pane whose reported width is wider than the actually visible
                # MobaXterm/Termius viewport. Keep every status on one line.
                "\n".join(filter(None, [notice, lampac_modules_status_text(report, compact=ui.plain)])),
                [
                    ("configure", "🧩 Включить или отключить модули"),
                    ("restart", "🔄 Перезапустить Lampac и применить модули"),
                    ("refresh", "📊 Обновить состояние"),
                ],
                cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "refresh":
            notice = ""
            continue
        if choice == "configure":
            notice = configure_lampac_modules(ui, report)
            continue
        if ui.yesno(
            "Перезапустить Lampac",
            "Текущие просмотры кратковременно прервутся.\n\n"
            "После запуска менеджер проверит службу и активные модули.",
            yes="Перезапустить", no="Отмена",
        ):
            ui.status("Перезапуск Lampac", "Подождите: Lampac запускается и проверяет модули…")
            result = lampac_module_command("restart")
            ui.message(
                "Модули Lampac",
                "🟢 Lampac перезапущен, настроенные модули загружены."
                if result.get("service") else "🔴 Lampac не подтвердил готовность.",
            )


def lampac_auth_menu(ui: UI) -> None:
    while True:
        report = lampac_auth_command("status")
        enabled = bool(report.get("enabled"))
        mode = "🟢 вход по кодам" if enabled else "🔓 открытый доступ"
        try:
            choice = ui.menu("Авторизация Lampac", "\n".join([
                f"Текущий режим: {mode}",
                f"Сохранено пользователей и кодов: {report.get('users', 0)}", "",
                "При смене режима коды не удаляются.",
            ]), [
                ("mode", "🔐 Изменить режим доступа"),
                ("users", "👥 Пользователи и коды"),
                ("refresh", "📊 Обновить состояние"),
            ], cancel="Назад")
        except Cancelled:
            return
        if choice == "refresh":
            continue
        if choice == "users":
            users_menu(ui)
            continue
        target = not enabled
        if target:
            text = (
                "Включить вход по кодам?\n\n"
                "Существующие пользователи и коды снова начнут применяться."
            )
            yes = "Включить"
        else:
            active = []
            modules = report.get("modules", {})
            if modules.get("online"):
                active.append("• 🌐 онлайн-просмотр")
            if modules.get("adult"):
                active.append("• 🔞 раздел для взрослых")
            if modules.get("torrserver"):
                active.append("• 📺 встроенный TorrServer")
            warning = "\n".join(active) if active else "• дополнительные защищённые модули не включены"
            text = "\n".join([
                "🚨 ВНИМАНИЕ: Lampac станет доступен всем без кода!", "",
                "Сейчас активны:", warning, "",
                "Любой посетитель сможет пользоваться открытыми разделами.",
                "Административные настройки TorrServer останутся защищены root-меню DKBOX.", "",
                "Вы понимаете риск и хотите открыть доступ?",
            ])
            yes = "Да, открыть"
        if not ui.yesno("Изменить авторизацию", text, yes=yes, no="Отмена"):
            continue
        result = lampac_auth_command("set", "--enabled", "yes" if target else "no")
        ui.textbox("Авторизация обновлена", "\n".join([
            "🟢 Lampac успешно перезапущен.",
            "Новый режим: " + ("вход по кодам" if result.get("enabled") else "открытый доступ"),
            f"Пользователи и коды сохранены: {result.get('users', 0)}", "",
            f"Резервная копия: {result.get('backup', 'создана')}",
        ]))


def lampac_torrserver_menu(ui: UI) -> None:
    while True:
        report = lampac_torrserver_command("status")
        try:
            choice = ui.menu("Встроенный TorrServer Lampac", lampac_torrserver_status_text(report), [
                ("cache", f"🧠 Кеш: {report.get('cache_mb', 0)} МБ — изменить"),
                ("restart", "🔄 Перезапустить Lampac и встроенный TorrServer"),
                ("refresh", "📊 Обновить состояние"),
            ], cancel="Назад")
        except Cancelled:
            return
        if choice == "refresh":
            continue
        if choice == "cache":
            value = ui.input(
                "Кеш встроенного TorrServer",
                "Введите размер кеша в мегабайтах (32–65536).\n"
                "Перед изменением будет создана резервная копия:",
                str(report.get("cache_mb", 64)),
            )
            if not value.isdigit() or not 32 <= int(value) <= 65536:
                ui.message("Некорректный размер", "Введите целое число от 32 до 65536 МБ.")
                continue
            if ui.yesno(
                "Изменить кеш", f"Установить кеш {value} МБ?\nLampac кратковременно перезапустится.",
                yes="Применить", no="Отмена",
            ):
                result = lampac_torrserver_command("set-cache", "--mb", value)
                ui.textbox("Кеш обновлён", "\n".join([
                    f"Новый размер: {result['cache_mb']} МБ",
                    "Lampac и встроенный TorrServer перезапущены.", "",
                    f"Резервная копия: {result['backup']}",
                ]))
        elif choice == "restart":
            if ui.yesno(
                "Перезапуск Lampac", "Текущие просмотры кратковременно прервутся.",
                yes="Перезапустить", no="Отмена",
            ):
                result = lampac_torrserver_command("restart")
                ui.message(
                    "Встроенный TorrServer",
                    "🟢 Lampac и встроенный TorrServer успешно перезапущены."
                    if result["service"] else "🔴 Lampac не запущен.",
                )


def lampac_menu(ui: UI) -> None:
    while True:
        try:
            choice = ui.menu(
                "📺 Lampac",
                "Модули, авторизация и встроенный TorrServer собраны в одном разделе.",
                [
                    ("modules", "🧩 Модули Lampac"),
                    ("auth", "🔐 Авторизация Lampac"),
                    ("torrserver", "📺 Встроенный TorrServer Lampac"),
                ],
                cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "modules":
            lampac_modules_menu(ui)
        elif choice == "auth":
            lampac_auth_menu(ui)
        else:
            lampac_torrserver_menu(ui)


def torrserver_status_text(report: dict) -> str:
    service = "🟢 [ВКЛ]" if report.get("service") else "🔴 [СБОЙ]"
    guard = "🟢 [ВКЛ]" if report.get("guard") else "🔴 [ВЫКЛ]"
    cleanup = "🟢 [ВКЛ]" if report.get("cleanup_timer") else "⚪ [ВЫКЛ]"
    return "\n".join([
        "СОСТОЯНИЕ",
        f"TorrServer: {service}",
        f"Защита настроек: {guard}",
        f"Автоочистка: {cleanup}", "",
        "ТЕКУЩИЕ НАСТРОЙКИ",
        f"Размер кеша: {report.get('cache_mb', 0)} МБ",
        f"Тайм-аут отключения: {report.get('disconnect_seconds', 0)} сек.",
        "Срок хранения после просмотра: " + cleanup_delay_label(
            int(report.get("cleanup_delay", 0)), bool(report.get("cleanup_timer"))
        ),
        f"Сейчас ожидают истечения срока: {report.get('tracked_inactive', 0)}", "",
        "Активные просмотры автоочистка не удаляет.",
    ])


def torrserver_cleanup_menu(ui: UI, current: int, enabled: bool) -> None:
    choices = [
        ("1800", "30 минут"), ("7200", "2 часа"), ("21600", "6 часов"),
        ("86400", "1 сутки"), ("2592000", "1 месяц (30 суток)"),
        ("7776000", "3 месяца"), ("15552000", "6 месяцев"),
        ("31104000", "12 месяцев"), ("0", "Не удалять автоматически"),
    ]
    decorated = []
    for key, label in choices:
        selected = (enabled and key.isdigit() and int(key) == current) or (not enabled and key == "0")
        decorated.append((key, ("✅ " if selected else "   ") + label))
    try:
        choice = ui.menu(
            "Срок хранения торрентов",
            "Отсчёт начинается только после завершения просмотра и отключения раздачи.",
            decorated, cancel="Назад",
        )
    except Cancelled:
        return
    seconds = int(choice)
    label = cleanup_delay_label(seconds, seconds != 0)
    if ui.yesno(
        "Изменить автоочистку",
        f"Новый срок: {label}\n\nАктивный просмотр затронут не будет.",
        yes="Применить", no="Отмена",
    ):
        result = torrserver_command("set-cleanup", "--seconds", str(seconds))
        ui.message(
            "Автоочистка обновлена",
            "Новый срок: " + cleanup_delay_label(
                int(result.get("cleanup_delay", 0)), bool(result.get("cleanup_timer"))
            ),
        )


def torrserver_menu(ui: UI) -> None:
    while True:
        report = torrserver_command("status")
        try:
            cleanup_label = cleanup_delay_label(
                int(report.get("cleanup_delay", 0)), bool(report.get("cleanup_timer"))
            )
            cleanup_state = "🟢 [ВКЛ]" if report.get("cleanup_timer") else "⚪ [ВЫКЛ]"
            choice = ui.menu("Отдельный TorrServer", torrserver_status_text(report), [
                ("cache", f"🧠 Кеш: {report.get('cache_mb', 0)} МБ — изменить"),
                ("cleanup", f"🧹 Автоочистка: {cleanup_state} • {cleanup_label}"),
                ("cleanup-now", f"🗑 Очистить просроченные • {report.get('tracked_inactive', 0)}"),
                ("restart", "🔄 Перезапустить TorrServer"),
                ("refresh", "📊 Обновить состояние"),
            ], cancel="Назад")
        except Cancelled:
            return
        if choice == "refresh":
            continue
        if choice == "cleanup":
            torrserver_cleanup_menu(
                ui, int(report.get("cleanup_delay", 7200)), bool(report.get("cleanup_timer"))
            )
        elif choice == "cache":
            value = ui.input(
                "Размер кеша",
                "Введите размер кеша в мегабайтах (32–65536).\n"
                "После сохранения TorrServer будет автоматически перезапущен:",
                str(report.get("cache_mb", 64)),
            )
            if not value.isdigit() or not 32 <= int(value) <= 65536:
                ui.message("Некорректный размер", "Введите целое число от 32 до 65536 МБ.")
                continue
            if ui.yesno(
                "Изменить кеш",
                f"Установить кеш {value} МБ и перезапустить TorrServer?",
                yes="Применить", no="Отмена",
            ):
                result = torrserver_command("set-cache", "--mb", value)
                ui.textbox("Кеш обновлён", "\n".join([
                    f"Новый размер: {result['cache_mb']} МБ",
                    "TorrServer перезапущен.", "", f"Резервная копия: {result['backup']}",
                ]))
        elif choice == "cleanup-now":
            result = torrserver_command("cleanup-now")
            ui.message(
                "Проверка завершена",
                f"Ожидают истечения срока: {result.get('tracked_inactive', 0)}.\n"
                "Активные и ещё не просроченные записи не удалялись.",
            )
        elif choice == "restart":
            if ui.yesno(
                "Перезапуск TorrServer", "Текущие просмотры кратковременно прервутся.",
                yes="Перезапустить", no="Отмена",
            ):
                result = torrserver_command("restart")
                ui.message("TorrServer", "🟢 TorrServer успешно перезапущен." if result["service"] else "🔴 Служба не запущена.")


def run_health(ui: UI) -> None:
    if not STATE.exists() or not SECRETS.exists():
        ui.message("Проверка", "Нода ещё не установлена.")
        return
    result = subprocess.run(
        [sys.executable, str(DIAGNOSTICS_MANAGER),
         "--state", str(STATE), "--secrets", str(SECRETS)],
        capture_output=True, text=True, check=False,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        ui.textbox("Ошибка проверки", result.stderr or result.stdout or "Нет результата")
        return
    status = report.get("status")
    headline = {
        "healthy": "🟢 Нода полностью исправна",
        "warning": "🟡 Нода работает, но есть предупреждения",
        "failed": "🔴 Обнаружены ошибки",
    }.get(str(status), "🔴 Результат диагностики неизвестен")
    summary = report.get("summary") or {}
    lines = [
        headline,
        f"Успешно: {summary.get('ok', 0)}   Предупреждений: {summary.get('warning', 0)}   "
        f"Ошибок: {summary.get('error', 0)}",
        f"Проверено: {report.get('checked_at', '—')}", "",
    ]
    markers = {"ok": "🟢", "warning": "🟡", "error": "🔴"}
    current_group = None
    for check in report.get("checks", []):
        group = str(check.get("group", "Прочее"))
        if group != current_group:
            if current_group is not None:
                lines.append("")
            lines.append(group.upper())
            current_group = group
        lines.append(
            f"  {markers.get(str(check.get('status')), '⚪')} {check.get('name', '—')}: "
            f"{check.get('message', '—')}"
        )
    ui.textbox("Полная проверка ноды", "\n".join(lines))


def run_security(ui: UI) -> None:
    if not STATE.exists():
        ui.message("Проверка безопасности", "Нода ещё не установлена.")
        return
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/security-baseline.py"), "--state", str(STATE)],
        capture_output=True, text=True, check=False,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        ui.textbox("Ошибка проверки", result.stderr or result.stdout or "Нет результата")
        return
    firewall = report.get("firewall", {})
    listeners = report.get("listeners", {})
    lines = [
        "🟢 Защита ноды соответствует политике" if report.get("ok") else "🔴 Защита ноды не прошла проверку",
        "",
        f"{'✓' if report.get('bbr', {}).get('ok') else '✗'} BBR: {report.get('bbr', {}).get('value', '—')}",
        f"{'✓' if report.get('qdisc', {}).get('ok') else '✗'} Очередь пакетов: {report.get('qdisc', {}).get('value', '—')}",
        f"{'✓' if firewall.get('active') else '✗'} UFW включён",
        f"{'✓' if firewall.get('default_deny_incoming') else '✗'} Входящие запрещены по умолчанию",
        "",
        "Разрешены из интернета правилами firewall: "
        + (", ".join(firewall.get("expected_rules", [])) or "нет"),
        "Фактически доступны из интернета TCP: "
        + (", ".join(map(str, listeners.get("internet_tcp", []))) or "нет"),
        "Фактически доступны из интернета UDP: "
        + (", ".join(map(str, listeners.get("internet_udp", []))) or "нет"),
    ]
    if listeners.get("guarded_tcp") or listeners.get("guarded_udp"):
        guarded = [f"TCP/{port}" for port in listeners.get("guarded_tcp", [])]
        guarded += [f"UDP/{port}" for port in listeners.get("guarded_udp", [])]
        lines.extend([
            "",
            "Слушают сетевой интерфейс, но ЗАКРЫТЫ firewall:",
            "  " + ", ".join(guarded),
        ])
    problems = (
        firewall.get("missing_rules", []) + firewall.get("unexpected_rules", [])
        + [f"TCP/{port}" for port in listeners.get("unexpected_tcp", [])]
        + [f"UDP/{port}" for port in listeners.get("unexpected_udp", [])]
    )
    if problems:
        lines.extend(["", "Требуют исправления:", *[f"  ✗ {item}" for item in problems]])
    ui.textbox("🔐 Проверка безопасности ноды", "\n".join(lines))


def valid_nonempty(ui: UI, title: str, text: str, default: str = "") -> str:
    while True:
        value = ui.input(title, text, default).strip()
        if value:
            return value
        ui.message("Нужно значение", "Поле не может быть пустым.")


INSTALL_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$", re.I,
)
INSTALL_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def normalize_install_domain(value: str) -> str:
    """Validate a user-entered hostname before any installation changes."""
    source = value.strip().lower().rstrip(".")
    if not source:
        raise ValueError("домен не может быть пустым")
    if "://" in source or any(character in source for character in "/:@"):
        raise ValueError("укажите только домен без https://, пути и порта")
    try:
        normalized = source.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("домен содержит недопустимые символы") from error
    if not INSTALL_DOMAIN_RE.fullmatch(normalized):
        raise ValueError("домен записан неверно; пример: panel.example.com")
    return normalized


def normalize_install_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as error:
        raise ValueError("введите корректный публичный IPv4 или IPv6") from error


def normalize_install_email(value: str) -> str:
    normalized = value.strip().lower()
    if not INSTALL_EMAIL_RE.fullmatch(normalized):
        raise ValueError("введите корректный email, например admin@example.com")
    return normalized


def normalize_install_owner(value: str) -> str:
    normalized = " ".join(value.strip().split())
    if not 1 <= len(normalized) <= 64:
        raise ValueError("имя владельца должно содержать от 1 до 64 символов")
    if any(ord(character) < 32 or character in "\\/" for character in normalized):
        raise ValueError("имя владельца не должно содержать управляющие символы, / или \\")
    return normalized


def public_dns_records(domain: str) -> set[str]:
    """Resolve A and AAAA through independent public DNS-over-HTTPS services."""
    providers = (
        ("https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json"}),
        ("https://dns.google/resolve", {}),
    )
    last_error: Exception | None = None
    for endpoint, headers in providers:
        try:
            records: set[str] = set()
            for query_type, answer_type in (("A", 1), ("AAAA", 28)):
                query = urllib.parse.urlencode({"name": domain, "type": query_type})
                request = urllib.request.Request(endpoint + "?" + query, headers=headers)
                with urllib.request.urlopen(request, timeout=8) as response:
                    payload = json.loads(response.read(262144).decode("utf-8"))
                for answer in payload.get("Answer", []) or []:
                    if int(answer.get("type", 0)) != answer_type:
                        continue
                    try:
                        records.add(str(ipaddress.ip_address(str(answer.get("data", "")))))
                    except ValueError:
                        continue
            return records
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
            last_error = error
    raise OSError(f"публичный DNS временно не ответил: {last_error}")


def install_input_problem(config: dict, *, check_dns: bool = False) -> dict | None:
    """Return one actionable problem and the exact wizard field that owns it."""
    try:
        expected_ip = normalize_install_ip(str(config.get("server_ip", "")))
    except ValueError as error:
        return {"field": "ip", "title": "IP сервера", "message": str(error)}
    try:
        normalize_install_email(str(config.get("acme_email", "")))
    except ValueError as error:
        return {"field": "email", "title": "Email сертификатов", "message": str(error)}
    domains = config.get("domains") or {}
    seen: dict[str, str] = {}
    for key, raw_domain in domains.items():
        try:
            domain = normalize_install_domain(str(raw_domain))
        except ValueError as error:
            return {"field": f"domain:{key}", "title": "Домен", "message": str(error)}
        if domain in seen:
            return {
                "field": f"domain:{key}", "title": "Домены повторяются",
                "message": (
                    f"{domain} уже используется для другого сервиса. "
                    "Каждому сервису и REALITY-подключению нужен отдельный домен."
                ),
            }
        seen[domain] = str(key)
        if not check_dns:
            continue
        try:
            addresses = public_dns_records(domain)
        except OSError as error:
            return {
                "field": f"domain:{key}", "title": "Публичный DNS недоступен",
                "message": (
                    f"Не удалось проверить {domain} через независимый публичный DNS. "
                    "Проверьте интернет-соединение и повторите проверку."
                ), "technical": str(error), "retry_only": True,
            }
        if expected_ip not in addresses:
            actual = ", ".join(sorted(addresses)) if addresses else "запись пока не найдена"
            return {
                "field": f"domain:{key}", "title": "DNS настроен неверно",
                "message": (
                    f"Домен: {domain}\n"
                    f"Должен указывать на: {expected_ip}\n"
                    f"Публичный DNS сейчас возвращает: {actual}\n\n"
                    "Исправьте имя домена в мастере либо A/AAAA-запись у DNS-провайдера. "
                    "После изменения DNS можно выбрать повторную проверку."
                ),
            }
    return None


def log_install_problem(problem: dict) -> None:
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a", encoding="utf-8") as handle:
            handle.write(
                f"[wizard-validation] {problem.get('title')}: {problem.get('message')}"
                f"; technical={problem.get('technical', 'нет')}\n"
            )
        os.chmod(LOG, 0o600)
    except OSError:
        pass


def install_problem_action(ui: UI, problem: dict) -> str:
    log_install_problem(problem)
    items = []
    if not problem.get("retry_only"):
        items.append(("fix", "✏️ Да, исправить значение сейчас"))
    items.append(("retry", "🔄 Уже исправлено снаружи • проверить повторно"))
    try:
        return ui.menu(
            str(problem.get("title", "Проверка не пройдена")),
            str(problem.get("message", "Значение не прошло проверку.")),
            items, cancel="Назад без изменений",
        )
    except Cancelled:
        return "back"


def install_domain_spec(role: str, standalone_torrserver: bool | None = None) -> list[tuple[str, str]]:
    if standalone_torrserver is None:
        standalone_torrserver = role == "primary"
    if role == "primary":
        result = [
            ("primary", "Домен Lampac"), ("panel", "Домен панели 3X-UI"),
            ("subscription", "Домен подписок"),
            ("xhttp_relay", "Домен XHTTP TLS межсерверного подключения"),
            ("xhttp_reality_relay", "Домен XHTTP/REALITY межсерверного подключения"),
            ("reality_direct", "Домен REALITY прямого подключения"),
            ("reality_relay", "Домен REALITY каскада"),
        ]
        if standalone_torrserver:
            result.insert(3, ("torrserver", "Домен отдельного TorrServer"))
        return result
    result = [
        ("camouflage", "Домен сайта-заглушки"), ("panel", "Домен панели ноды"),
        ("xhttp_relay", "Домен XHTTP TLS межсерверного подключения"),
        ("xhttp_reality_relay", "Домен XHTTP/REALITY межсерверного подключения"),
        ("reality_direct", "Домен REALITY прямого подключения"),
        ("reality_relay", "Домен REALITY межсерверного подключения"),
        ("reality_primary", "Первый домен REALITY пользовательского каскада"),
        ("reality_secondary", "Второй домен REALITY пользовательского каскада"),
    ]
    if standalone_torrserver:
        result.insert(2, ("torrserver", "Домен отдельного TorrServer"))
    return result


def automatic_domains(role: str, base: str, standalone_torrserver: bool | None = None) -> dict[str, str]:
    if standalone_torrserver is None:
        standalone_torrserver = role == "primary"
    if role == "primary":
        result = {
            "primary": base, "panel": f"panel.{base}", "subscription": f"sub.{base}",
            "xhttp_relay": f"stream.{base}",
            "xhttp_reality_relay": f"media.{base}",
            "reality_direct": f"play.{base}",
            "reality_relay": f"watch.{base}",
        }
        if standalone_torrserver:
            result["torrserver"] = f"ts.{base}"
        return result
    result = {
        "camouflage": base, "panel": f"panel.{base}",
        "xhttp_relay": f"stream.{base}",
        "xhttp_reality_relay": f"catalog.{base}",
        "reality_direct": f"play.{base}", "reality_relay": f"player.{base}",
        "reality_primary": f"watch.{base}",
        "reality_secondary": f"media.{base}",
    }
    if standalone_torrserver:
        result["torrserver"] = f"ts.{base}"
    return result


def install_config(ui: UI, *, verify_external: bool = False) -> tuple[dict, str, int]:
    values = {
        "role": "primary", "ip": public_ip(), "owner": "owner", "clients": "1",
        "base": "", "email": "", "country": detect_country(),
        "domain_mode": "manual", "domains": {}, "provider_mode": "none", "provider_id": "",
        "camouflage": "wildlife", "torrserver": "yes", "oxidns": "no",
        "lampac_torrserver": "yes", "lampac_adult": "no",
        "mtproto": "yes", "mtproto_domain": "",
        "ru_direct_mode": "ru_youtube",
    }
    stage = 0
    while True:
        stages = ["role"]
        if values["role"] != "primary":
            stages.append("camouflage")
        stages.extend(["country", "ip", "owner", "clients"])
        if values["role"] == "entry":
            stages.append("ru_direct_mode")
        lampac_selected = values["role"] == "primary" or values["camouflage"] in ("lampac", "lampac-open")
        standalone_selected = lampac_selected and values["torrserver"] == "yes"
        if values["role"] == "primary":
            stages.append("torrserver")
        elif lampac_selected:
            stages.extend(["lampac_torrserver", "lampac_adult", "torrserver"])
        stages.append("oxidns")
        stages.append("domain_mode")
        if values["domain_mode"] == "automatic":
            stages.append("base")
        else:
            stages.extend(
                f"domain:{key}" for key, _ in install_domain_spec(
                    values["role"], standalone_selected
                )
            )
            if values["oxidns"] == "yes":
                stages.append("domain:dns")
        stages.append("email")
        if values["role"] == "primary":
            stages.append("provider_mode")
            if values["provider_mode"] == "existing":
                stages.append("provider_id")
            stages.append("mtproto")
            if values["mtproto"] == "yes":
                stages.append("mtproto_domain")
        stages.append("confirm")
        stage = min(stage, len(stages) - 1)
        current = stages[stage]
        try:
            if current == "role":
                node_type = ui.menu(
                    "Тип установки",
                    "Главная нода управляет пользователями и подписками. Дополнительная "
                    "нода универсальна: на ней можно создавать прямые подключения, "
                    "входы, выходы и каскады IPv4/IPv6.", [
                    ("primary", "⭐ Главная нода"),
                    ("additional", "🔌 Универсальная дополнительная нода"),
                ], cancel="Отмена")
                if node_type == "primary":
                    values["role"] = "primary"
                else:
                    values["role"] = ui.menu(
                        "Стартовая настройка дополнительной ноды",
                        "Это только начальный комплект настроек, а не постоянная роль. "
                        "Позже назначение ноды можно расширить или изменить через DKBOX.", [
                        ("entry", "🇷🇺 Подготовить RU-вход"),
                        ("exit", "🌍 Подготовить транзит / выход"),
                        ("direct", "⚙️ Без специализации • настроить позже"),
                    ], cancel="Назад")
            elif current == "camouflage":
                values["camouflage"] = ui.menu(
                    "Внешний вид дополнительной ноды",
                    "Что должно открываться по домену этой ноды?", [
                    ("wildlife", "🌲 Полноценный сайт «Лесной атлас»"),
                    ("lampac", "🔐 Lampac со штатной авторизацией по кодам"),
                    ("lampac-open", "🎬 Открытый Lampac без авторизации"),
                    ], cancel="Назад",
                )
            elif current == "country":
                value = valid_nonempty(
                    ui, "Страна ноды",
                    "Код страны определён автоматически. Проверьте или исправьте (FI, DE, NL, RU):",
                    values["country"],
                ).upper()
                if not re.fullmatch(r"[A-Z]{2}", value):
                    ui.message("Некорректная страна", "Введите две латинские буквы, например FI.")
                    continue
                values["country"] = value
            elif current == "ip":
                value = valid_nonempty(ui, "Адрес сервера", "Публичный IP этого VPS:", values["ip"])
                try:
                    values["ip"] = normalize_install_ip(value)
                except ValueError as error:
                    ui.message("Некорректный IP", str(error))
                    continue
            elif current == "owner":
                value = valid_nonempty(
                    ui, "Владелец", "Имя первого пользователя и администратора:", values["owner"]
                )
                try:
                    values["owner"] = normalize_install_owner(value)
                except ValueError as error:
                    ui.message("Некорректное имя", str(error))
                    continue
            elif current == "clients":
                value = valid_nonempty(ui, "Пользователи", "Сколько пользователей создать сразу?", values["clients"])
                if not value.isdigit() or not 1 <= int(value) <= 100:
                    ui.message("Некорректное значение", "Количество пользователей должно быть от 1 до 100.")
                    continue
                values["clients"] = value
            elif current == "ru_direct_mode":
                values["ru_direct_mode"] = ui.menu(
                    "Прямые подключения RU-ноды",
                    "Какой трафик разрешить в прямых подключениях этой российской ноды?", [
                        (
                            "ru_youtube",
                            "🇷🇺 RU + YouTube • остальное блокировать",
                        ),
                        (
                            "ru_only",
                            "🇷🇺 Только RU • остальное блокировать",
                        ),
                    ], cancel="Назад",
                )
            elif current == "lampac_torrserver":
                selected = ui.menu(
                    "Встроенный TorrServer Lampac",
                    "Включить просмотр торрентов непосредственно внутри Lampac?", [
                    ("yes", "○ Да • включить встроенный TorrServer"),
                    ("no", "○ Нет • оставить модуль выключенным"),
                    ], cancel="Назад",
                )
                if selected == "yes" and values["camouflage"] == "lampac-open":
                    if not ui.yesno(
                        "🚨 Открытый доступ к TorrServer",
                        "Lampac работает без авторизации. Встроенный TorrServer также будет доступен "
                        "без пользовательского кода. Продолжить осознанно?",
                        yes="Да, включить", no="Нет",
                    ):
                        continue
                values["lampac_torrserver"] = selected
            elif current == "lampac_adult":
                selected = ui.menu(
                    "Раздел для взрослых",
                    "Включить взрослый раздел Lampac при установке? Его можно изменить позже.", [
                    ("no", "○ Нет • безопасный вариант"),
                    ("yes", "○ Да • включить раздел"),
                    ], cancel="Назад",
                )
                if selected == "yes" and values["camouflage"] == "lampac-open":
                    if not ui.yesno(
                        "🚨 Открытый взрослый раздел",
                        "Lampac работает без авторизации. Раздел для взрослых будет доступен всем, "
                        "кто знает домен. Продолжить осознанно?",
                        yes="Да, включить", no="Нет",
                    ):
                        continue
                values["lampac_adult"] = selected
            elif current == "torrserver":
                values["torrserver"] = ui.menu(
                    "Отдельный TorrServer",
                    "Это отдельный сервис со своим доменом и штатным логином/паролем.\n"
                    "Он не зависит от встроенного модуля Lampac. Установить?", [
                    ("yes", "○ Да • отдельный TorrServer"),
                    ("no", "○ Нет • не устанавливать отдельный сервис"),
                    ], cancel="Назад",
                )
            elif current == "oxidns":
                values["oxidns"] = ui.menu(
                    "Собственный DNS-сервер",
                    "Разместить закрытый DoH на этой ноде? DNS системы, Xray и клиентов не переключаются.", [
                    ("no", "○ Нет • оставить DNS как есть"),
                    ("yes", "○ Да • установить DoH с отдельным доменом"),
                    ], cancel="Назад",
                )
            elif current == "domain_mode":
                values["domain_mode"] = ui.menu(
                    "Домены ноды", "Как задать домены сервисов и подключений?", [
                    ("manual", "✍ Ввести домены отдельно"),
                    ("automatic", "⚡ Создать поддомены автоматически"),
                    ], cancel="Назад",
                )
            elif current == "base":
                value = valid_nonempty(
                    ui, "Основной домен", "Введите основной домен без https://:", values["base"]
                )
                try:
                    values["base"] = normalize_install_domain(value)
                except ValueError as error:
                    ui.message("Некорректный домен", str(error))
                    continue
                if not values["email"]:
                    values["email"] = f"admin@{values['base']}"
            elif current.startswith("domain:"):
                key = current.split(":", 1)[1]
                label = dict(install_domain_spec(
                    values["role"], values["torrserver"] == "yes"
                ))[key]
                default = str(values["domains"].get(key, ""))
                if not default and values["domains"]:
                    first = next(iter(values["domains"].values()))
                    prefixes = {
                        "panel": "panel", "subscription": "sub", "torrserver": "ts", "dns": "dns",
                        "xhttp_relay": "stream",
                        "xhttp_reality_relay": "catalog",
                        "reality_direct": "play", "reality_relay": "player",
                        "reality_primary": "watch", "reality_secondary": "media",
                    }
                    if values["role"] == "primary":
                        prefixes.update({"xhttp_reality_relay": "media", "reality_relay": "watch"})
                    if key in prefixes:
                        default = f"{prefixes[key]}.{first}"
                value = valid_nonempty(ui, label, "Введите полное доменное имя без https://:", default)
                try:
                    value = normalize_install_domain(value)
                except ValueError as error:
                    ui.message("Некорректный домен", str(error))
                    continue
                duplicate = next((
                    other_key for other_key, other_value in values["domains"].items()
                    if other_key != key and str(other_value).lower().rstrip(".") == value
                ), None)
                if duplicate:
                    ui.message(
                        "Домен уже используется",
                        "Каждому сервису и REALITY-подключению нужен отдельный домен.",
                    )
                    continue
                values["domains"][key] = value
                if not values["email"] and key in ("primary", "camouflage"):
                    values["email"] = f"admin@{values['domains'][key]}"
            elif current == "email":
                value = valid_nonempty(
                    ui, "Сертификаты", "Email для уведомлений о сертификатах:", values["email"]
                )
                try:
                    values["email"] = normalize_install_email(value)
                except ValueError as error:
                    ui.message("Некорректный email", str(error))
                    continue
            elif current == "provider_mode":
                values["provider_mode"] = ui.menu(
                    "Happ Provider ID",
                    "Есть зарегистрированный Provider ID, привязанный к домену подписки?", [
                    ("none", "○ Без Provider ID"),
                    ("existing", "○ Использовать Provider ID Happ"),
                    ], cancel="Назад",
                )
            elif current == "provider_id":
                value = valid_nonempty(
                    ui, "Happ Provider ID", "Введите восьмизначный Provider ID:", values["provider_id"]
                )
                if not re.fullmatch(r"[A-Za-z0-9]{8}", value):
                    ui.message("Некорректный Provider ID", "Нужно ровно 8 латинских букв или цифр.")
                    continue
                values["provider_id"] = value
            elif current == "mtproto":
                values["mtproto"] = ui.menu(
                    "Telegram MTProto",
                    "Установить личный прокси Telegram на главной ноде?", [
                    ("yes", "○ Установить MTProto сейчас"),
                    ("no", "○ Установить позже"),
                    ], cancel="Назад",
                )
            elif current == "mtproto_domain":
                base_domain = values["base"] if values["domain_mode"] == "automatic" else str(
                    values["domains"].get("primary", "")
                )
                default = values["mtproto_domain"] or (f"tg.{base_domain}" if base_domain else "")
                value = valid_nonempty(
                    ui, "Домен MTProto",
                    "Отдельная DNS A-запись должна указывать на этот VPS:", default,
                )
                try:
                    values["mtproto_domain"] = normalize_install_domain(value)
                except ValueError as error:
                    ui.message("Некорректный домен", str(error))
                    continue
            elif current == "confirm":
                role, base = values["role"], values["base"]
                domains = (
                    automatic_domains(role, base, standalone_selected)
                    if values["domain_mode"] == "automatic" else dict(values["domains"])
                )
                if values["oxidns"] == "yes" and values["domain_mode"] == "automatic":
                    domains["dns"] = f"dns.{base}"
                if role == "primary" and values["mtproto"] == "yes":
                    domains["mtproto"] = values["mtproto_domain"]
                if role == "primary":
                    camouflage = "lampac"
                    routing = {
                        "happ_provider_id": values["provider_id"]
                        if values["provider_mode"] == "existing" else ""
                    }
                else:
                    camouflage = values["camouflage"]
                    routing = None
                config = {
                    "schema_version": 1, "mode": "fresh", "role": role, "server_ip": values["ip"],
                    "node_country": values["country"],
                    "camouflage": camouflage, "acme_email": values["email"], "domains": domains,
                    "initial_setup": {
                        "owner": values["owner"], "client_count": int(values["clients"]),
                    },
                    "client_routing": routing, "cascade_youtube_mode": "relay" if role == "entry" else None,
                    "ru_direct_mode": values["ru_direct_mode"] if role == "entry" else None,
                    "features": {
                        "mtproto": role == "primary" and values["mtproto"] == "yes",
                        "torrserver": standalone_selected,
                        "lampac_torrserver": role == "primary" or (
                            lampac_selected and values["lampac_torrserver"] == "yes"
                        ),
                        "oxidns": values["oxidns"] == "yes",
                    },
                    "lampac_auth_enabled": role == "primary" or camouflage == "lampac",
                    "lampac_modules": {
                        "online": True,
                        "adult": role == "primary" or (
                            lampac_selected and values["lampac_adult"] == "yes"
                        ),
                        "torrserver": role == "primary" or (
                            lampac_selected and values["lampac_torrserver"] == "yes"
                        ),
                    } if lampac_selected else {},
                }
                problem = install_input_problem(config)
                if problem:
                    action = install_problem_action(ui, problem)
                    if action == "fix":
                        target = str(problem["field"])
                        if target.startswith("domain:") and values["domain_mode"] == "automatic":
                            target = "base"
                        if target in stages:
                            stage = stages.index(target)
                        continue
                    if action == "retry":
                        continue
                    stage = max(0, stage - 1)
                    continue
                role_labels = {
                    "primary": "⭐ главная нода",
                    "entry": "🔌 универсальная дополнительная нода",
                    "exit": "🔌 универсальная дополнительная нода",
                    "direct": "🔌 универсальная дополнительная нода",
                }
                preset_labels = {
                    "entry": "🇷🇺 RU-вход",
                    "exit": "🌍 транзит / выход",
                    "direct": "⚙️ без специализации",
                }
                dns_purposes = {
                    "primary": "Lampac",
                    "camouflage": "сайт или Lampac",
                    "panel": "панель 3X-UI",
                    "subscription": "подписки пользователей",
                    "torrserver": "отдельный TorrServer",
                    "reality_direct": "прямое REALITY-подключение",
                    "reality_relay": "межсерверное REALITY-подключение",
                    "reality_primary": "REALITY-каскад к главной ноде",
                    "reality_secondary": "второй REALITY-каскад",
                    "mtproto": "Telegram MTProto",
                    "dns": "собственный закрытый DoH",
                }
                summary = [
                    "ПАРАМЕТРЫ НОДЫ",
                    f"Роль: {role_labels.get(role, role)}",
                    f"Локация: {country_flag(values['country'])} {values['country']}",
                    f"IP: {values['ip']}", f"Владелец: {values['owner']}",
                    f"Пользователей: {values['clients']}",
                    "Собственный DNS: " + ("установить" if values["oxidns"] == "yes" else "не устанавливать"),
                ]
                if role != "primary":
                    summary.insert(2, "Маскировка: " + (
                        "открытый Lampac" if camouflage == "lampac-open" else
                        "Lampac по кодам" if camouflage == "lampac" else "многостраничный сайт"
                    ))
                    summary.insert(3, f"Стартовая настройка: {preset_labels[role]}")
                    if lampac_selected:
                        summary.extend([
                            "",
                            "LAMPAC И TORRSERVER",
                            "Авторизация Lampac: " + (
                                "личные коды" if camouflage == "lampac" else "открытый доступ"
                            ),
                            "Онлайн-просмотр: включить",
                            "Встроенный TorrServer Lampac: " + (
                                "включить" if values["lampac_torrserver"] == "yes" else "выключить"
                            ),
                            "Раздел для взрослых: " + (
                                "включить" if values["lampac_adult"] == "yes" else "выключить"
                            ),
                            "Отдельный TorrServer: " + (
                                "установить" if values["torrserver"] == "yes" else "не устанавливать"
                            ),
                        ])
                if role == "entry":
                    summary.insert(3, "Прямые RU-подключения: " + (
                        "RU + YouTube" if values["ru_direct_mode"] == "ru_youtube" else "только RU"
                    ))
                if role == "primary":
                    summary.extend([
                        "",
                        "СЕРВИСЫ И ЗАЩИТА",
                        "Подключения:",
                        "  ◦ XHTTP TLS",
                        "  ◦ WebSocket TLS",
                        "  ◦ RAW/REALITY Vision",
                        "  ◦ gRPC TLS",
                        "  ◦ XHTTP/REALITY",
                        "Lampac: установить, вход пользователей по личному коду",
                        "Встроенный TorrServer Lampac: установить",
                        "Отдельный TorrServer: " + (
                            "установить" if values["torrserver"] == "yes" else "не устанавливать"
                        ),
                        "Telegram MTProto: " + (
                            "установить" if values["mtproto"] == "yes" else "установить позже"
                        ),
                        "Happ Provider ID: " + (
                            values["provider_id"] if values["provider_mode"] == "existing"
                            else "не используется; список приложений всё равно войдёт в подписку"
                        ),
                        "Маршрутизация: собственные и RU-ресурсы через подключение провайдера",
                    ])
                summary.extend([
                    "",
                    "DNS — ЧТО НУЖНО СДЕЛАТЬ ДО УСТАНОВКИ",
                    "1. Откройте управление DNS у регистратора домена или в Cloudflare.",
                    "2. Для каждого имени из списка ниже проверьте, существует ли уже такая запись.",
                    f"3. Если записи нет — создайте новую запись типа A со значением {values['ip']}.",
                    "4. Если запись уже ведёт на этот IP — ничего с ней делать не нужно.",
                    f"5. Если запись ведёт на другой IP — измените её значение на {values['ip']}.",
                    "6. Не удаляйте почтовые и другие записи, которых нет в этом списке.",
                    "",
                    "Если используется Cloudflare, для каждой записи выберите DNS only — серое облако.",
                    "Proxy — оранжевое облако — во время получения сертификатов использовать нельзя.",
                    "",
                    "Ниже указаны полные имена записей. Тип каждой записи — A.",
                    "",
                ])
                for number, (key, domain) in enumerate(domains.items(), 1):
                    summary.extend([
                        f"ЗАПИСЬ {number} ИЗ {len(domains)}",
                        f"  Сервис: {dns_purposes.get(key, key)}",
                        "  Тип: A",
                        f"  Имя: {domain}",
                        f"  Значение: {values['ip']}",
                        "",
                    ])
                summary.extend([
                    "ВАЖНО ПРО СУЩЕСТВУЮЩИЕ ЗАПИСИ",
                    "Запись с тем же именем и правильным IP оставьте как есть.",
                    "Запись с тем же именем, но другим IP, измените на адрес этого VPS.",
                    "AAAA с тем же именем временно удалите только тогда, когда она ведёт на другой сервер.",
                    "Остальные DNS-записи домена не трогайте.",
                    "",
                    "Установка сама настроит Nginx, сертификаты, firewall, BBR, резервное копирование и откат.",
                    "Обычно это занимает 10–25 минут. Терминал во время установки не закрывайте.",
                    "После создания или проверки всех записей нажмите «Установить».",
                ])
                if ui.yesno("Проверка параметров", "\n".join(summary), yes="Установить", no="Назад"):
                    if verify_external:
                        problem = install_input_problem(config, check_dns=True)
                        if problem:
                            action = install_problem_action(ui, problem)
                            if action == "fix":
                                target = str(problem["field"])
                                if target.startswith("domain:") and values["domain_mode"] == "automatic":
                                    target = "base"
                                if target in stages:
                                    stage = stages.index(target)
                                continue
                            if action == "retry":
                                continue
                            stage = max(0, stage - 1)
                            continue
                    return config, values["owner"], int(values["clients"])
                stage -= 1
                continue
            stage += 1
        except Cancelled:
            if stage == 0:
                raise
            stage -= 1


def invalidate_install_stages(first_stage: str) -> None:
    """Reset only stages affected by an edited saved answer."""
    if not PIPELINE.exists():
        return
    try:
        journal = load(PIPELINE)
    except (OSError, ValueError, json.JSONDecodeError):
        return
    names = [str(item.get("name", "")) for item in journal.get("stages", [])]
    if first_stage not in names:
        return
    start = names.index(first_stage)
    for record in journal["stages"][start:]:
        record["status"] = "pending"
        for key in ("started_at", "completed_at", "failed_at", "error"):
            record.pop(key, None)
    journal["status"] = "planned"
    journal.pop("completed_at", None)
    atomic_json(PIPELINE, journal)


def save_repaired_install_state(state: dict, *, restart_from: str = "") -> None:
    atomic_json(STATE, state)
    request = RUNTIME / "request.json"
    if request.exists():
        atomic_json(request, state)
    if restart_from:
        invalidate_install_stages(restart_from)


def repair_saved_domain(ui: UI, state: dict, preferred_key: str = "") -> bool:
    domains = state.get("domains") or {}
    if not domains:
        ui.message("Домены не найдены", "В сохранённом плане нет доменов для исправления.")
        return False
    try:
        key = preferred_key if preferred_key in domains else ui.menu(
            "Какой домен исправить",
            "Выберите сервис. Остальные ответы и завершённые этапы сохранятся.",
            [(str(item), f"{item}: {value}") for item, value in domains.items()],
            cancel="Назад",
        )
    except Cancelled:
        return False
    while True:
        try:
            value = ui.input(
                "Исправление домена", "Введите полное доменное имя без https://:",
                str(domains[key]),
            )
        except Cancelled:
            return False
        try:
            normalized = normalize_install_domain(value)
        except ValueError as error:
            ui.message("Некорректный домен", str(error))
            continue
        if normalized in {
            str(item).lower().rstrip(".") for other, item in domains.items() if other != key
        }:
            ui.message("Домен уже используется", "Выберите отдельное имя для этого сервиса.")
            continue
        state["domains"][key] = normalized
        save_repaired_install_state(state, restart_from="certificate")
        return True


def verify_saved_install_inputs(ui: UI, state: dict) -> bool:
    """Keep the operator in a repair/retry loop instead of failing into a traceback."""
    while True:
        problem = install_input_problem(state, check_dns=True)
        if not problem:
            return True
        action = install_problem_action(ui, problem)
        if action == "back":
            return False
        if action == "retry":
            continue
        field = str(problem.get("field", ""))
        if field.startswith("domain:"):
            if not repair_saved_domain(ui, state, field.split(":", 1)[1]):
                return False
            continue
        if field == "ip":
            try:
                value = ui.input("IP сервера", "Введите корректный публичный IPv4 или IPv6:", str(state.get("server_ip", "")))
                state["server_ip"] = normalize_install_ip(value)
            except Cancelled:
                return False
            except ValueError as error:
                ui.message("Некорректный IP", str(error))
                continue
            save_repaired_install_state(state, restart_from="preflight")
            continue
        if field == "email":
            try:
                value = ui.input("Email сертификатов", "Введите корректный контактный email:", str(state.get("acme_email", "")))
                state["acme_email"] = normalize_install_email(value)
            except Cancelled:
                return False
            except ValueError as error:
                ui.message("Некорректный email", str(error))
                continue
            save_repaired_install_state(state, restart_from="certificate")


def repair_failed_install_inputs(ui: UI, state: dict, failed_stage: str) -> bool:
    """Repair a detected field or let the operator choose the saved domain."""
    problem = install_input_problem(state, check_dns=True)
    if problem:
        return verify_saved_install_inputs(ui, state)
    preferred = "mtproto" if failed_stage == "mtproto" else ""
    if not repair_saved_domain(ui, state, preferred):
        return False
    return verify_saved_install_inputs(ui, state)


def failed_install_stage() -> tuple[str, str, str]:
    if not PIPELINE.exists():
        return "", "неизвестный этап", ""
    try:
        journal = load(PIPELINE)
    except (OSError, ValueError, json.JSONDecodeError):
        return "", "неизвестный этап", ""
    record = next((item for item in journal.get("stages", []) if item.get("status") == "failed"), None)
    if not record:
        return "", "неизвестный этап", ""
    name = str(record.get("name", ""))
    error = record.get("error") or {}
    return (
        name,
        INSTALL_STAGE_LABELS.get(name, name or "неизвестный этап"),
        str(error.get("summary", "")).strip(),
    )


def install_failure_problem(stage: str, label: str, summary: str = "") -> dict:
    """Translate an internal stage failure into a short operator instruction."""
    repairs = {
        "preflight": (
            "Сервер не прошёл проверку перед установкой.",
            "Проверьте доступ в интернет, свободное место и запуск DKBOX от root. "
            "После исправления нажмите «Проверить повторно».",
        ),
        "snapshot": (
            "Не удалось создать страховочную копию.",
            "Освободите место на диске и повторите проверку. Без рабочей копии "
            "установка специально не продолжается.",
        ),
        "base-packages": (
            "Системные пакеты не установились.",
            "Обычно это временная недоступность репозитория или занятый APT. "
            "Подождите минуту и нажмите «Проверить повторно».",
        ),
        "3x-ui": (
            "3X-UI или Xray не установился либо не запустился.",
            "Проверьте интернет и свободное место, затем повторите этап. "
            "Уже завершённые этапы выполняться заново не будут.",
        ),
        "lampac": (
            "Lampac не установился или не запустился.",
            "Повторите этап. Если ошибка сохранится, откройте журнал установки — "
            "остальная нода не будет ошибочно объявлена готовой.",
        ),
        "wildlife-site": (
            "Сайт маскировки не установился или не открылся.",
            "Проверьте DNS домена и повторите этап.",
        ),
        "certificate": (
            "Не удалось подтвердить домен или получить сертификат.",
            "Проверьте A-запись: домен должен указывать на IP этой VPS. В Cloudflare "
            "нужен режим DNS only — серое облако. Затем повторите проверку.",
        ),
        "secrets": (
            "Не удалось безопасно создать закрытые данные.",
            "Освободите место на диске и повторите этап. Неполные данные не используются.",
        ),
        "configure": (
            "Одна из служб не приняла новую конфигурацию.",
            "Нажмите «Проверить повторно»: мастер заново проверит конфигурацию, "
            "а при повторной ошибке сохранит прежний рабочий вариант.",
        ),
        "connections": (
            "Не удалось создать и проверить все пять подключений.",
            "Повторите этап. Пользователям не будут выданы неполные или непроверенные ссылки.",
        ),
        "mtproto": (
            "Telegram MTProto не прошёл настройку.",
            "Проверьте A-запись его домена и доступность порта 443, затем повторите этап.",
        ),
        "node-enrollment": (
            "Служба регистрации дополнительных нод не запустилась.",
            "Повторите этап. Уже созданные подключения и пользователи не изменятся.",
        ),
        "security-baseline": (
            "Проверка firewall, BBR или публичных портов не пройдена.",
            "Повторите этап. Мастер сам применит безопасные настройки и снова их проверит.",
        ),
        "guard-observe": (
            "Guard не установился в режиме наблюдения.",
            "Повторите этап. Правила включатся после проверки подключений и служб.",
        ),
        "guard-activate": (
            "Правила Guard не включены: проверка безопасности не пройдена.",
            "Исправьте указанную причину и повторите этап. Работающая защита не будет заменена без проверки.",
        ),
        "tunnel-check": (
            "Не все пять подключений передают реальный трафик.",
            "Проверьте DNS доменов и повторите тест. Нода станет готовой только после результата 5 из 5.",
        ),
        "health-check": (
            "Итоговая диагностика нашла неисправную службу.",
            "Нажмите «Проверить повторно». Нода не будет подтверждена, пока проверка не станет зелёной.",
        ),
    }
    reason, action = repairs.get(stage, (
        f"Этап «{label}» не завершился.",
        "Исправьте указанную причину и нажмите «Проверить повторно».",
    ))
    return {
        "title": "Установка остановлена — данные сохранены",
        "reason": reason,
        "action": action,
        "can_edit": stage in {"preflight", "wildlife-site", "certificate", "mtproto", "tunnel-check"},
        "summary": summary,
    }


def install_failure_text(problem: dict) -> str:
    lines = [
        "❌ ЧТО ПРОИЗОШЛО",
        str(problem["reason"]),
        "",
        "🛠 ЧТО СДЕЛАТЬ",
        str(problem["action"]),
        "",
        "🛡️ ЧТО СОХРАНЕНО",
        "Готовые этапы сохранены. Вся установка сначала не начнётся.",
        "Защитный откат остаётся включён.",
    ]
    if problem.get("summary"):
        lines.extend(["", "Короткая причина:", str(problem["summary"])])
    lines.extend([
        "",
        "Подробный технический журнал нужен только если повторная проверка снова не пройдёт:",
        str(LOG),
    ])
    return "\n".join(lines)


def short_install_error(output: str) -> str:
    """Return the useful child-process reason without traceback noise."""
    lines = [line.strip() for line in str(output or "").splitlines() if line.strip()]
    useful = [
        line for line in lines
        if line.startswith("Ошибка:")
        and "returned non-zero exit status" not in line
        and "Command '[" not in line
    ]
    if not useful:
        return ""
    return useful[-1].removeprefix("Ошибка:").strip()[:500]


def external_confirmation_problem(output: str) -> dict:
    detail = short_install_error(output)
    lowered = str(output or "").lower()
    if "dns" in lowered or "resolve" in lowered or "разрешает" in lowered:
        action = (
            "Проверьте A-запись указанного домена и режим DNS only в Cloudflare. "
            "После обновления DNS нажмите «Проверить повторно»."
        )
    elif "nginx" in lowered or "sni" in lowered:
        action = "Повторите проверку. Мастер заново проверит маршруты Nginx и сохранит рабочую конфигурацию."
    elif "профил" in lowered or "туннел" in lowered or "xray" in lowered:
        action = "Повторите проверку пяти подключений. Подписка не будет подтверждена, пока не работают все 5 из 5."
    else:
        action = "Исправьте указанную причину и нажмите «Проверить повторно»."
    return {
        "title": "Финальная проверка остановлена",
        "reason": detail or "Одна из внешних проверок ноды не пройдена.",
        "action": action,
        "summary": "",
    }


def run_install(ui: UI, *, resume: bool = False) -> None:
    if os.geteuid() != 0:
        ui.message("Недостаточно прав", "Запустите менеджер через sudo.")
        return
    if resume:
        if not STATE.exists():
            ui.message("Продолжение", "Не найден сохранённый план установки.")
            return
        saved_state = load(STATE)
        if not verify_saved_install_inputs(ui, saved_state):
            return
        if SECRETS.exists():
            owner = load(SECRETS)["lampac"]["clients"][0]["name"]
            clients = len(load(SECRETS)["lampac"]["clients"])
        else:
            setup = saved_state.get("initial_setup") or {}
            owner = str(setup.get("owner") or valid_nonempty(ui, "Владелец", "Имя владельца:"))
            clients = int(setup.get("client_count") or 1)
        command = [str(ROOT / "dkbox"), "resume", "--state", str(STATE), "--apply",
                   "--owner", owner, "--client-count", str(clients),
                   "--confirm-hostname", socket.gethostname()]
    else:
        config, owner, clients = install_config(ui, verify_external=True)
        request = RUNTIME / "request.json"
        atomic_json(request, config)
        command = [str(ROOT / "dkbox"), "install", "--mode", "fresh", "--config", str(request),
                   "--non-interactive", "--apply", "--owner", owner,
                   "--client-count", str(clients), "--confirm-hostname", socket.gethostname()]
    while True:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a", encoding="utf-8") as log:
            os.chmod(LOG, 0o600)
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, text=True)
            planned = load(STATE if STATE.exists() else request)
            stages = 12 + int(bool(planned.get("features", {}).get("mtproto")))
            role_label = "главной ноды" if planned.get("role") == "primary" else "дополнительной ноды"
            code = ui.gauge(f"Установка {role_label}", process, stages)
        if code == 0:
            break
        failed_name, failed_label, failed_summary = failed_install_stage()
        problem = install_failure_problem(failed_name, failed_label, failed_summary)
        items = [("retry", "🔄 Проверить повторно и продолжить")]
        if problem["can_edit"]:
            items.insert(0, ("fix", "✏️ Исправить домен в сохранённом плане"))
        try:
            action = ui.menu(
                str(problem["title"]), install_failure_text(problem),
                items, cancel="Вернуться в главное меню",
            )
        except Cancelled:
            return
        if action == "fix":
            state = load(STATE)
            if not repair_failed_install_inputs(ui, state, failed_name):
                continue
        command = [str(ROOT / "dkbox"), "resume", "--state", str(STATE), "--apply",
                   "--owner", owner, "--client-count", str(clients),
                   "--confirm-hostname", socket.gethostname()]
    while True:
        confirm = subprocess.run(
            [str(ROOT / "dkbox"), "confirm-install", "--confirm-hostname", socket.gethostname()],
            capture_output=True, text=True, check=False,
        )
        if confirm.returncode == 0:
            break
        with LOG.open("a", encoding="utf-8") as log:
            log.write("\n[external-confirmation]\n" + (confirm.stderr or confirm.stdout) + "\n")
        problem = external_confirmation_problem((confirm.stderr or "") + "\n" + (confirm.stdout or ""))
        try:
            action = ui.menu(
                str(problem["title"]), "\n".join([
                    "❌ ЧТО ПРОИЗОШЛО", str(problem["reason"]), "",
                    "🛠 ЧТО СДЕЛАТЬ", str(problem["action"]), "",
                    "🛡️ ЧТО СОХРАНЕНО",
                    "Установленные службы и настройки сохранены.",
                    "Повторная проверка не переустанавливает ноду.",
                    "Защитный откат остаётся включён.",
                ]),
                [("retry", "🔄 Проверить повторно и завершить")],
                cancel="Вернуться в главное меню",
            )
        except Cancelled:
            return
        if action == "retry":
            continue
    completed_state = load(STATE)
    node_label = "Главная нода" if completed_state.get("role") == "primary" else "Дополнительная нода"
    ui.message(
        "Установка завершена",
        f"🟢 {node_label} установлена и прошла внешнюю проверку.\n\n"
        "Откройте «Данные доступа» в главном меню.",
    )


def fresh_start_help_text() -> str:
    return "\n".join([
        "=== Что подготовить перед установкой ===",
        "",
        "1. Чистую VPS с Ubuntu 22.04 или 24.04 и доступом root.",
        "2. Публичный IPv4-адрес сервера.",
        "3. Домен и доступ к его DNS-записям у регистратора или в Cloudflare.",
        "4. Имена доменов и поддоменов мастер запросит отдельно.",
        "5. Если используется Cloudflare, на время получения сертификатов нужен режим DNS only.",
        "6. Для восстановления заранее загрузите архив и его файл .sha256 в /root/dkbox-backups.",
        "",
        "Установка обычно занимает 10–25 минут. Сервер продолжает работать во время долгих этапов — не закрывайте терминал.",
        "Перед изменением системы мастер покажет итоговый план и запросит подтверждение.",
    ])


def main_menu_items() -> list[tuple[str, str]]:
    """Show only actions that make sense for the current installation state."""
    status = pipeline_status()
    if not STATE.exists():
        return [
            ("install", "🚀 Установить новую ноду"),
            ("restore-new", "♻️ Восстановить ноду из резервной копии"),
            ("prepare", "ℹ️ Что подготовить перед установкой"),
            ("exit", "🚪 Выход"),
        ]
    if status != "confirmed":
        return [
            ("resume", "▶ Продолжить остановленную установку"),
            ("install-status", "📋 Посмотреть состояние и причину остановки"),
            ("restore", "♻️ Восстановить ноду из резервной копии"),
            ("exit", "🚪 Выход"),
        ]

    items = [("connections", "🔌 Подключения VLESS")]
    current_state = load(STATE)
    if current_state.get("role") == "primary":
        items.extend([
            ("nodes", "🌍 Ноды и каскады"),
            ("users", "👥 Пользователи и подписки"),
            ("mtproto", "✈️ Telegram MTProto"),
        ])
    else:
        items.append(("enroll", "🔗 Подключить к главной ноде"))
        items.append(("cascades", "🔀 Каскады этой дополнительной ноды"))
    # Lampac is a camouflage/service choice, not a primary-node-only feature.
    # Additional entry/exit/direct nodes may run the same Lampac stack and must
    # expose its module, authorization and embedded TorrServer controls.
    if (
        current_state.get("role") == "primary"
        or current_state.get("camouflage") in {"lampac", "lampac-open"}
    ):
        items.append(("lampac", "📺 Lampac"))
    if current_state.get("domains", {}).get("torrserver"):
        items.append(("torrserver", "🎬 Отдельный TorrServer"))
    items.append(("routing", "🧭 Правила маршрутизации этой ноды"))
    items.append(("dns", "🌐 DNS • состояние и проверки"))
    if GUARD_COMMAND.is_file():
        items.append(("guard", "🛡️ DKBOX Guard"))
    items.extend([
        ("status", "📊 Состояние главной ноды"),
        ("health", "🩺 Выполнить полную проверку"),
        ("security", "🔐 Проверка безопасности ноды"),
        ("access", "🔐 Показать данные доступа"),
        ("backup", "💾 Резервные копии и восстановление"),
        ("storage", "🧹 Хранилище и автоочистка"),
        ("maintenance", "🛠 Обслуживание служб"),
        ("updates", "⬆ Обновления Xray и 3X-UI"),
        ("log", "📋 Журнал установки"),
        ("exit", "🚪 Выход"),
    ])
    return items


def update_xray(ui: UI) -> None:
    if not ui.yesno(
        "Обновление Xray",
        "Будет загружена официальная последняя версия, проверена контрольная сумма и создана резервная копия. При ошибке прежнее ядро восстановится автоматически.",
        yes="Обновить", no="Отмена",
    ):
        return
    result = subprocess.run(
        [str(ROOT / "dkbox"), "xray-update", "--version", "latest", "--apply"],
        capture_output=True, text=True, check=False,
    )
    ui.textbox("Обновление Xray", result.stdout + ("\n" + result.stderr if result.stderr else ""))


def updates_menu(ui: UI) -> None:
    while True:
        try:
            choice = ui.menu(
                "⬆ Безопасные обновления",
                "Используются только стабильные официальные выпуски. Перед заменой создаётся копия; при ошибке выполняется откат.",
                [
                    ("xray", "⚙ Обновить ядро Xray"),
                    ("panel", "🖥 Обновить 3X-UI"),
                ],
                cancel="Назад",
            )
        except Cancelled:
            return
        if choice == "xray":
            update_xray(ui)
            continue
        plan = subprocess.run(
            [str(ROOT / "dkbox"), "panel-update", "--version", "latest"],
            capture_output=True, text=True, check=False,
        )
        details = plan.stdout + ("\n" + plan.stderr if plan.stderr else "")
        if plan.returncode != 0:
            ui.textbox("Обновление 3X-UI", details)
            continue
        if "Обновление не требуется" in details:
            ui.textbox("Обновление 3X-UI", details)
            continue
        if not ui.yesno(
            "Обновление 3X-UI", details + "\n\nКратковременно остановить панель и применить обновление?",
            yes="Обновить", no="Отмена",
        ):
            continue
        result = subprocess.run(
            [str(ROOT / "dkbox"), "panel-update", "--version", "latest", "--apply"],
            capture_output=True, text=True, check=False,
        )
        ui.textbox("Обновление 3X-UI", result.stdout + ("\n" + result.stderr if result.stderr else ""))


def main() -> int:
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("Цветное меню требует интерактивный терминал")
    ui = UI()
    if sys.argv[1:] == ["--guard-standalone"]:
        while True:
            try:
                guard_menu(ui)
            except MainMenu:
                continue
            return 0
    if sys.argv[1:] == ["--guard"]:
        try:
            guard_menu(ui)
        except MainMenu:
            pass
    if len(sys.argv) > 1 and sys.argv[1:] != ["--guard"]:
        raise ValueError("Неизвестный параметр меню")
    while True:
        title, subtitle = node_header()
        items = main_menu_items()
        try:
            choice = ui.menu(title, subtitle, items)
        except MainMenu:
            continue
        except Cancelled:
            return 0
        try:
            if choice == "install":
                run_install(ui)
            elif choice == "resume":
                run_install(ui, resume=True)
            elif choice == "restore-new":
                restore_on_new_node(ui)
            elif choice == "restore":
                recovery_modes_menu(ui)
            elif choice == "prepare":
                ui.textbox("Подготовка к установке", fresh_start_help_text())
            elif choice == "install-status":
                ui.textbox("Состояние установки", installation_journal_text())
            elif choice == "status":
                ui.textbox("Состояние ноды", status_text())
            elif choice == "users":
                users_menu(ui)
            elif choice == "connections":
                connections_menu(ui)
            elif choice == "nodes":
                nodes_menu(ui)
            elif choice == "cascades":
                cascade_wizard_menu(ui)
            elif choice == "enroll":
                connect_to_primary_menu(ui)
            elif choice == "mtproto":
                mtproto_menu(ui)
            elif choice == "lampac":
                lampac_menu(ui)
            elif choice == "torrserver":
                torrserver_menu(ui)
            elif choice == "routing":
                routing_rules_menu(ui)
            elif choice == "dns":
                dns_menu(ui)
            elif choice == "guard":
                guard_menu(ui)
            elif choice == "backup":
                backups_menu(ui)
            elif choice == "storage":
                storage_cleanup_menu(ui)
            elif choice == "maintenance":
                maintenance_menu(ui)
            elif choice == "health":
                run_health(ui)
            elif choice == "security":
                run_security(ui)
            elif choice == "access":
                ui.textbox("Данные доступа", access_text())
            elif choice == "updates":
                updates_menu(ui)
            elif choice == "log":
                ui.textbox("Журнал установки", installation_journal_text())
            elif choice == "exit":
                return 0
        except (Cancelled, MainMenu):
            continue
        except (
            OSError, ValueError, RuntimeError, TypeError, KeyError,
            json.JSONDecodeError, subprocess.SubprocessError,
        ) as error:
            ui.message("Ошибка", str(error))


def entrypoint() -> int:
    # Windows PowerShell can start Python with a legacy code page even though
    # the SSH terminal itself understands UTF-8.  Configure both streams here
    # so Russian text and symbols render consistently instead of crashing or
    # turning into mojibake.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    try:
        return main()
    except KeyboardInterrupt:
        print("\nВыход из DKBOX Manager.", file=sys.stderr)
        return 0
    except (
        OSError, ValueError, RuntimeError, TypeError, KeyError,
        json.JSONDecodeError, subprocess.SubprocessError,
    ) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(entrypoint())
