"""Standalone update menu, available before the first full runtime update."""
import os
import runtime_update_menu


class Console:
    def title(self, text, **kwargs):
        print('\n' + '─' * 40 + '\n' + text + '\n' + '─' * 40)

    def print(self, text):
        print(text)

    def menu(self, text):
        print(text)

    def prompt(self, text='Пункт: '):
        value = input(text).strip()
        return '0' if value.lower() in ('m', 'м') else value


if __name__ == '__main__':
    if os.geteuid() != 0:
        raise SystemExit('Откройте меню из root SSH-сессии.')
    os.umask(0o077)
    try:
        runtime_update_menu.view(Console())
    except (EOFError, KeyboardInterrupt):
        print('\nМеню закрыто. Независимое восстановление продолжает работать.')
