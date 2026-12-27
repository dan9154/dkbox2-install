"""Standalone update menu, available before the first full runtime update."""
import os
import sys
import runtime_update_menu


class Console:
    def title(self, text, **kwargs):
        print('\n' + '─' * 40 + '\n' + text + '\n' + '─' * 40)

    def print(self, text):
        print(text)

    def menu(self, text):
        print(text)

    def select_items(self, title, items):
        self.title(title)
        for index, item in enumerate(items, 1):
            self.print(f"{index}. {item['label']}")
        while True:
            answer = self.prompt('Номер операции · 0 назад: ')
            if answer == '0':
                return None
            if answer.isdecimal() and len(answer)<=len(str(len(items))) and 1<=int(answer)<=len(items):
                return items[int(answer)-1]['id']
            self.print('Выберите номер из списка.')

    def prompt(self, text='Пункт: '):
        value = input(text).strip()
        return '0' if value.lower() in ('m', 'м') else value


if __name__ == '__main__':
    if os.geteuid() != 0:
        raise SystemExit('Откройте меню из root SSH-сессии.')
    os.umask(0o077)
    try:
        package = sys.argv[2] if len(sys.argv)==3 and sys.argv[1]=='--verified-package' else None
        runtime_update_menu.view(Console(), package=package)
    except (EOFError, KeyboardInterrupt):
        print('\nМеню закрыто. Независимое восстановление продолжает работать.')
