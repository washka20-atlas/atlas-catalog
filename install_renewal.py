"""Установка или снятие пользовательского LaunchAgent автопродления Atlas."""
import argparse
import importlib
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys

import nacl
import publish
import renew


def launchctl(*args):
    subprocess.run(['/bin/launchctl', *args], check=True, timeout=30)


def agent(root):
    log = str(root / 'renew.log')
    return dict(Label=renew.LABEL, RunAtLoad=True, WorkingDirectory=str(root),
                ProgramArguments=[str(root / 'venv/bin/python'), '-E', '-s', '-B', str(root / 'renew.py'), '--apply'],
                StartCalendarInterval=[dict(Hour=h, Minute=15) for h in (8, 14, 20)],
                StandardOutPath=log, StandardErrorPath=log, Umask=0o077)


def install_program(root):
    """Переносим проверенные модули из Python издателя без pip и зависимости от Documents."""
    source = Path(__file__).resolve().parent
    if (source / 'requirements.txt').read_text().strip() != 'PyNaCl==' + nacl.__version__:
        raise ValueError('Установите нужную версию PyNaCl из requirements.txt.')
    version = f'python{sys.version_info.major}.{sys.version_info.minor}'
    python = Path(sys.base_prefix) / 'bin' / version
    if str(python.resolve()).startswith(('/private/tmp/', '/tmp/', '/private/var/folders/')):
        raise ValueError('Для запуска из launchd нужен постоянный Python.')
    subprocess.run([python, '-I', '-B', '-m', 'venv', '--without-pip', root / 'venv'], check=True, timeout=60)
    site = root / 'venv/lib' / version / 'site-packages'
    for name in ('nacl', 'cffi', 'pycparser'):
        module = importlib.import_module(name)
        shutil.copytree(Path(module.__file__).parent, site / name, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    shutil.copy2(importlib.import_module('_cffi_backend').__file__, site)
    for name in ('renew.py', 'publish.py', 'project.py'):
        renew.atomic_write(root / name, (source / name).read_bytes())
    subprocess.run([*agent(root)['ProgramArguments'][:-1], '--help'], check=True, cwd=root,
                   stdout=subprocess.DEVNULL, timeout=30)


def verify_previous(root, state, docs):
    path = root / 'state.json'
    if not path.exists():
        return
    renew.private(path)
    old = publish.fixture_cards(path)
    if 'pending' in old or any(old[k] != state[k] for k in ('catalog', 'plugin', 'release')):
        raise ValueError('Нужно завершить начатое продление и сохранить доверенные ключи и релиз.')
    if old['sequence'] > state['sequence'] or (
            old['sequence'] == state['sequence'] and old['approval'] != state['approval']):
        raise ValueError('Откат или замена выпуска с прежним номером запрещены.')
    previous, _ = renew.verified_release(root / f"release-{old['sequence']}", old)
    if (old['approval'] != renew.approval(previous)
            or not set(previous['index.json']['revoked']) <= set(docs['index.json']['revoked'])):
        raise ValueError('Изменился локальный выпуск или потеряны отзывы.')


def install(args, root, plist, domain):
    renew.private(root.parent, directory=True)
    gh = shutil.which('gh')
    if not gh or not Path(gh).is_absolute():
        raise ValueError('Требуется установленный gh.')
    state = dict(catalog=args.catalog_public_key.lower(), plugin=args.plugin_public_key.lower(), gh=gh)
    docs, files = renew.verified_release(args.release, state)
    state.update(sequence=docs['index.json']['sequence'], approval=renew.approval(docs))
    renew.check_access(state)
    renew.check_remote(state, files)
    if root.exists():
        renew.private(root, directory=True)
        verify_previous(root, state, docs)
    if not args.apply:
        print(renew.summary(docs, 'checked'))
        return
    if plist.exists() or plist.is_symlink():
        raise ValueError('Перед переустановкой снимите задачу через --remove --apply.')
    renew.signer(root, state)
    root.mkdir(exist_ok=True, mode=0o700)
    (root / 'renew.lock').touch(mode=0o600, exist_ok=True)
    with (root / 'renew.lock').open('rb') as lock:
        renew.fcntl.flock(lock, renew.fcntl.LOCK_EX | renew.fcntl.LOCK_NB)
        verify_previous(root, state, docs)
        release = root / f"release-{state['sequence']}"
        if not release.exists():
            renew.save_release(release, files)
        elif renew.verified_release(release, state)[1] != files:
            raise ValueError('Сохранённый выпуск отличается от устанавливаемого.')
        install_program(root)
        renew.atomic_write(root / 'state.json', publish.encoded(state))
        (root / 'renew.log').touch(mode=0o600, exist_ok=True)
        plist.parent.mkdir(mode=0o700, exist_ok=True)
        renew.atomic_write(plist, plistlib.dumps(agent(root)))
    try:
        launchctl('bootstrap', domain, str(plist))
    except (OSError, subprocess.SubprocessError):
        plist.unlink()
        raise
    print(renew.summary(docs, 'installed'))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', type=Path)
    parser.add_argument('--catalog-public-key')
    parser.add_argument('--plugin-public-key')
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--remove', action='store_true')
    args = parser.parse_args(argv)
    os.umask(0o077)
    root = renew.root_path()
    plist = Path.home() / 'Library/LaunchAgents' / (renew.LABEL + '.plist')
    domain = f'gui/{os.getuid()}'
    if args.remove:
        renew.private(plist)
        if plistlib.loads(plist.read_bytes()) != agent(root):
            raise ValueError('Параметры LaunchAgent изменены. Проверьте файл вручную.')
        if args.apply:
            launchctl('bootout', domain, str(plist))
            plist.unlink()
        print('Задача снята.' if args.apply else 'Задача найдена.')
    elif args.release and args.catalog_public_key and args.plugin_public_key:
        install(args, root, plist, domain)
    else:
        parser.error('Нужны --release, --catalog-public-key и --plugin-public-key.')


if __name__ == '__main__':
    try:
        main()
    except renew.ERRORS as error:
        raise SystemExit('Установка остановлена. ' + str(error))
