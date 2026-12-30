"""Проверяет пакеты или создаёт локальный выпуск. Не изменяет GitHub и не публикует файлы."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from project import SERVICES, public_cards, read_project, valid_version

MAX_BYTES = 4 * 1024 * 1024
MAX_INDEX_BYTES = 1024 * 1024
DAY = 86400
MODULES = {'atlas.selection': ('selection', 'selection.read'), 'atlas.artifacts': ('document', 'document.read'),
           'atlas.canvas': ('canvas', 'canvas.control'), 'atlas.library': ('library', 'library.read')}
MODULES.update({'atlas.' + key: ('service', key + '.use') for key in SERVICES})
MANIFEST = {'id', 'name', 'version', 'api', 'dataVersion', 'permissions', 'dependencies', 'commands', 'panel'}
IDENTIFIER = re.compile(r'[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+')


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def unique(entries):
    obj = dict(entries)
    if len(obj) != len(entries):
        raise ValueError('Повтор поля JSON.')
    return obj


def fixture_cards(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def label(value, limit):
    return (isinstance(value, str) and value.strip() and not re.search(r'[\x00-\x1f\x7f-\x9f]', value)
            and len(value.encode('utf-16-le')) <= 2 * limit)


def package(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Нужен обычный файл пакета.')
    with path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('Пакет больше 4 МиБ.')
    data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    if not isinstance(data, dict) or set(data) != {'manifest', 'js', 'css'}:
        raise ValueError('Неверный формат пакета.')
    for code in (data['css'], data['js']):
        if not isinstance(code, str) or re.search(r'[\ud800-\udfff]', code):
            raise ValueError('JS и CSS должны быть строками Unicode.')
    m = data['manifest']
    if (not isinstance(m, dict) or set(m) != MANIFEST or not isinstance(m['id'], str)
            or m['id'] not in MODULES or not valid_version(m['version']) or not label(m['name'], 80)):
        raise ValueError('Неверный манифест.')
    panel, permission = MODULES[m['id']]
    if m['panel'] != panel or m['permissions'] != [permission]:
        raise ValueError('Не утверждены права плагина.')
    if panel == 'service':
        if data['js'] or data['css'] or m['dependencies'] != [] or m['commands'] != []:
            raise ValueError('Служба не может содержать код, стили, команды или зависимости.')
    elif not data['js'].strip():
        raise ValueError('Отсутствует код панели.')
    if any(type(m[field]) is not int or m[field] != 1 for field in ('api', 'dataVersion')):
        raise ValueError('Несовместимая версия API или данных.')
    deps = m['dependencies']
    if (not isinstance(deps, list) or len(deps) > 32 or not all(isinstance(d, str) for d in deps)
            or len(deps) != len(set(deps)) or not set(deps) <= MODULES.keys() - {m['id']}):
        raise ValueError('Неверные зависимости.')
    commands = m['commands']
    if not isinstance(commands, list) or len(commands) > 64:
        raise ValueError('Неверный список команд.')
    for c in commands:
        if (not isinstance(c, dict) or set(c) != {'id', 'title'} or not isinstance(c['id'], str)
                or len(c['id']) > 100 or not IDENTIFIER.fullmatch(c['id']) or not label(c['title'], 100)):
            raise ValueError('Неверная команда.')
    if m['id'] in ('atlas.artifacts','atlas.canvas','atlas.library'):
        if deps or [c['id'] for c in commands] != [m['id']+'.open']:
            raise ValueError('Неверные команды или зависимости плагина.')
    elif any(MODULES[dep][0] == 'service' for dep in deps):
        raise ValueError('Панель не может подключать службы.')
    elif any(c['id'] == key + '.open' for c in commands for key in MODULES if key != 'atlas.selection'):
        raise ValueError('Команда зарезервирована за другим плагином.')
    return m, raw


def build(cards, paths, sequence, revoked=()):
    if type(sequence) is not int or not 0 < sequence < 2**63:
        raise ValueError('Номер выпуска должен быть положительным целым числом.')
    if any(not re.fullmatch('[a-f0-9]{64}', value) for value in revoked):
        raise ValueError('Ожидается SHA-256 отозванного пакета.')
    selected = public_cards(cards)
    packages, assets, commands = {}, {}, set()
    for path in paths:
        try:
            manifest, raw = package(path)
        except ValueError as error:
            raise ValueError(f'{path.name}: {error}') from error
        key = manifest['id']
        if key in packages:
            raise ValueError('Повтор ID пакета: ' + key)
        if key not in selected:
            raise ValueError('Пакету нужна одна разрешённая карточка: ' + key)
        digest = sha256(raw).hexdigest()
        if digest in revoked:
            raise ValueError('Пакет отозван.')
        for command in manifest['commands']:
            if command['id'] in commands:
                raise ValueError('Повтор команды плагина: ' + command['id'])
            commands.add(command['id'])
        packages[key] = dict(manifest=manifest, channel=selected[key]['channel'], size=len(raw),
                             sha256=digest, minApp='0.5.0')
        assets[digest + '.atlasplugin'] = raw
    for p in packages.values():
        for dep in p['manifest']['dependencies']:
            if dep not in packages:
                raise ValueError(f"Отсутствует зависимость {p['manifest']['id']}: {dep}")
            if p['channel'] == 'stable' and packages[dep]['channel'] != 'stable':
                raise ValueError('Стабильный пакет зависит от бета-версии.')
    expires = (int(time.time()) // DAY + 7) * DAY
    index = dict(schema=1, sequence=sequence, expires=expires,
                 packages=[packages[k] for k in sorted(packages)], revoked=sorted(set(revoked)))
    if len(encoded(index)) > MAX_INDEX_BYTES:
        raise ValueError('Индекс больше 1 МиБ.')
    plans = dict(schema=1, sequence=sequence, expires=expires,
                 plans=[selected[k] for k in sorted(selected.keys() - packages.keys())])
    return index, plans, assets


def write_release(candidate, output, catalog_key, plugin_key):
    """Выкладываем набор целиком, только в новое место. Последний рабочий каталог не трогаем."""
    if catalog_key.verify_key == plugin_key.verify_key:
        raise ValueError('Для каталога и пакета требуются разные ключи.')
    if output.exists() or output.is_symlink():
        raise ValueError('Укажите новую папку выпуска.')
    index, plans, assets = candidate
    output.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)
        for name, raw in {**assets, 'index.json': encoded(index), 'plans.json': encoded(plans)}.items():
            key = plugin_key if name in assets else catalog_key
            (stage / name).write_bytes(raw)
            (stage / (name + '.sig')).write_bytes(key.sign(raw).signature)
        stage.rename(output)


def secret(path):
    if path is None:
        raise ValueError('Не указаны оба ключа издателя.')
    mode = path.lstat()
    if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o077 or mode.st_size != 32:
        raise ValueError('Ключ должен быть обычным файлом владельца из 32 байт с правами 0600.')
    return SigningKey(path.read_bytes())


def previous_revocations(directory, sequence, public_key):
    if not directory or not public_key or not re.fullmatch('[a-fA-F0-9]{64}',public_key):
        raise ValueError('Нужны --previous и открытый ключ --catalog-public-key из 64 шестнадцатеричных символов.')
    with (directory/'index.json').open('rb') as stream:
        raw = stream.read(MAX_INDEX_BYTES + 1)
    with (directory/'index.json.sig').open('rb') as stream:
        signature = stream.read(65)
    if len(raw) > MAX_INDEX_BYTES or len(signature) != 64:
        raise ValueError('Неверный размер предыдущего индекса или его подписи.')
    try:
        VerifyKey(bytes.fromhex(public_key)).verify(raw, signature)
    except BadSignatureError as error:
        raise ValueError('Не подтверждена подпись предыдущего индекса.') from error
    index = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    if (set(index) != {'schema','sequence','packages','revoked','expires'}
            or type(index['schema']) is not int or index['schema'] != 1
            or type(index['sequence']) is not int or index['sequence'] != sequence - 1
            or not isinstance(index['revoked'], list) or not isinstance(index['packages'], list)
            or type(index['expires']) is not int):
        raise ValueError('Нужен подписанный индекс выпуска с номером на единицу меньше.')
    # Revocations survive expiry of the package listing.
    return index['revoked']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--sequence', type=int)
    mode.add_argument('--check', type=Path, nargs='+', metavar='FILE', help='Проверить пакеты локально без подписи и GitHub.')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--package', action='append', type=Path, default=[])
    parser.add_argument('--revoke', action='append', default=[])
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--catalog-public-key')
    parser.add_argument('--fixture', type=Path)
    parser.add_argument('--test-keys', action='store_true')
    parser.add_argument('--approve')
    parser.add_argument('--plugin-key', type=Path)
    parser.add_argument('--catalog-key', type=Path)
    args = parser.parse_args()
    if args.check:
        if any((args.output, args.package, args.revoke, args.previous, args.catalog_public_key, args.fixture,
                args.test_keys, args.approve, args.plugin_key, args.catalog_key)):
            parser.error('--check принимает только файлы пакетов.')
        cards = fixture_cards(Path(__file__).parent / 'fixtures/project.json')
        index, _, _ = build(cards, args.check, 1)
        print(json.dumps({'packages': [
            dict(id=p['manifest']['id'], version=p['manifest']['version'], size=p['size'], sha256=p['sha256'])
            for p in index['packages']]}))
        return
    if bool(args.fixture) != args.test_keys or (args.fixture and (args.plugin_key or args.catalog_key or args.approve)):
        parser.error('Для фикстуры разрешены только --test-keys без ключей издателя.')
    if not args.test_keys and args.sequence > 1:
        args.revoke.extend(previous_revocations(args.previous, args.sequence, args.catalog_public_key))
    elif args.previous or args.catalog_public_key:
        parser.error('Первый выпуск и фикстура не используют предыдущий каталог.')
    cards = fixture_cards(args.fixture) if args.fixture else read_project()
    candidate = build(cards, args.package, args.sequence, args.revoke)
    digest = sha256(encoded(candidate[:2])).hexdigest()
    if not args.test_keys and not args.approve:
        print(json.dumps(dict(index=candidate[0], plans=candidate[1], approve=digest), ensure_ascii=False, indent=2))
        return
    if not args.output:
        parser.error('Укажите папку выпуска в --output.')
    if args.test_keys:
        catalog_key, plugin_key = SigningKey.generate(), SigningKey.generate()
    else:
        if args.approve != digest:
            parser.error('Состав выпуска изменился. Проверьте его повторно.')
        catalog_key, plugin_key = secret(args.catalog_key), secret(args.plugin_key)
        if args.catalog_public_key and bytes(catalog_key.verify_key) != bytes.fromhex(args.catalog_public_key):
            raise ValueError('Закрытый ключ издателя не соответствует открытому ключу каталога.')
    write_release(candidate, args.output, catalog_key, plugin_key)
    print(json.dumps(dict(catalogKey=bytes(catalog_key.verify_key).hex(), pluginKey=bytes(plugin_key.verify_key).hex())))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise SystemExit('Выпуск не создан. ' + str(error))
