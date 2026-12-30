"""Проверка или продление одобренного каталога plugins-v1 на Mac издателя."""
import argparse
from datetime import datetime, timezone
import fcntl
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
from nacl.signing import VerifyKey

import publish
from project import REPO, REPOSITORIES

LABEL = 'com.washka20.atlas.catalog-renewal'
TAG = 'plugins-v1'
API = 'repos/' + REPO + '/releases'
ORDER = ('plans.json', 'plans.json.sig', 'index.json', 'index.json.sig')
THRESHOLD = 3 * publish.DAY
TTL = 7 * publish.DAY


def root_path():
    return Path.home() / 'Library/Application Support/Atlas Publisher/renewal'


def private(path, directory=False):
    mode = path.lstat()
    expected = (stat.S_IFDIR | 0o700) if directory else (stat.S_IFREG | 0o600)
    if mode.st_uid != os.getuid() or mode.st_mode != expected:
        raise ValueError(f'Проверьте владельца и права {path.name}, требуется {oct(stat.S_IMODE(expected))}.')


def signer(root, state):
    path = root.parent / 'catalog.key'
    private(path)
    key = publish.secret(path)
    if bytes(key.verify_key).hex() != state['catalog']:
        raise ValueError('Ключ издателя не соответствует доверенному ключу каталога.')
    return key


def atomic_write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp.write(data)
        temp.flush()
        os.fsync(temp.fileno())
    os.replace(temp.name, path)


def save_release(path, files):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        for name, raw in files.items():
            (Path(tmp) / name).write_bytes(raw)
        Path(tmp).rename(path)


def bounded(path, limit):
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > limit:
        raise ValueError('Недопустимый файл выпуска.')
    with path.open('rb') as stream:
        return stream.read(limit + 1)


def verified_release(path, state):
    if path.is_symlink() or state['catalog'] == state['plugin']:
        raise ValueError('Проверьте папку выпуска и разные доверенные ключи.')
    keys = [VerifyKey(bytes.fromhex(state[name])) for name in ('catalog', 'plugin')]
    files, docs = {}, {}
    for name in ('index.json', 'plans.json'):
        raw = files[name] = bounded(path / name, publish.MAX_INDEX_BYTES)
        signature = files[name + '.sig'] = bounded(path / (name + '.sig'), 64)
        keys[0].verify(raw, signature)
        docs[name] = json.loads(raw, object_pairs_hook=publish.unique)
    index, plans = docs.values()
    expiry = index['expires']
    if type(expiry) is not int or expiry <= 0:
        raise ValueError('Некорректный срок выпуска.')
    paths, cards = [], []
    for package in index['packages']:
        digest = package['sha256']
        if not re.fullmatch('[a-f0-9]{64}', digest):
            raise ValueError('Недопустимый SHA-256 пакета.')
        paths.append(path / (digest + '.atlasplugin'))
        cards.append(dict(id=package['manifest']['id'], channel=package['channel'], targetVersion=package['minApp']))
    cards.extend(plans['plans'])
    # Воспроизводим проверку издателя только по одобренным данным, без чтения Project.
    cards = [dict(card, kind='Plugin', visibility='Public', repository=REPOSITORIES[card['id']]) for card in cards]
    rebuilt = publish.build(cards, paths, index['sequence'], index['revoked'])
    for name, doc in zip(docs, rebuilt):
        if publish.encoded(dict(doc, expires=expiry)) != files[name]:
            raise ValueError('Состав или формат выпуска отличается от утверждённого издателем.')
    for name, raw in rebuilt[2].items():
        signature = files[name + '.sig'] = bounded(path / (name + '.sig'), 64)
        keys[1].verify(raw, signature)
        files[name] = raw
    return docs, files


def approval(docs):
    return sha256(publish.encoded(list(docs.values()))).hexdigest()


class GitHubError(Exception):
    """Сетевой сбой или недоступная авторизация gh."""


def gh(state, *args):
    env = dict(HOME=str(Path.home()), PATH='/usr/bin:/bin:/usr/sbin:/sbin',
               GH_PROMPT_DISABLED='1', GH_NO_UPDATE_NOTIFIER='1', GH_HOST='github.com')
    try:
        result = subprocess.run([state['gh'], *args], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=90)
    except subprocess.TimeoutExpired as error:
        raise GitHubError('Истекло время ожидания GitHub.') from error
    if result.returncode:
        raise GitHubError(f'Ошибка gh {args[0]} ({result.returncode}). Проверьте сеть и вход в github.com.')
    return result.stdout


def github_id(value):
    if type(value) is not int or value <= 0:
        raise ValueError('Некорректный идентификатор GitHub.')
    return value


def check_access(state):
    repo = json.loads(gh(state, 'api', 'repos/' + REPO))
    if repo.get('full_name') != REPO or repo['private'] is not False or repo['permissions']['push'] is not True:
        raise ValueError(f'Требуется доступ gh на запись в публичный {REPO}.')


def listing(state):
    release = json.loads(gh(state, 'api', API + '/tags/' + TAG))
    release_id = github_id(release['id'])
    if (release['tag_name'] != TAG or release['draft'] is not False or release.get('immutable')
            or release_id != state.setdefault('release', release_id)):
        raise ValueError('Релиз plugins-v1 изменился или недоступен для продления.')
    pages = json.loads(gh(state, 'api', f'{API}/{release_id}/assets?per_page=100', '--paginate', '--slurp'))
    assets = {}
    for page in pages:
        for asset in page:
            name = asset['name']
            if name in assets:
                raise ValueError('Повтор файла в релизе.')
            github_id(asset['id'])
            assets[name] = asset
    return assets


def download(state, asset):
    return gh(state, 'api', f"{API}/assets/{asset['id']}", '-H', 'Accept: application/octet-stream')


def matches(state, asset, raw, read):
    if asset['state'] != 'uploaded' or asset['size'] != len(raw):
        return False
    if asset.get('digest') and asset['digest'] != 'sha256:' + sha256(raw).hexdigest():
        return False
    if read or not asset.get('digest'):
        return download(state, asset) == raw
    return True


def check_remote(state, current, target=None, read=True):
    """При сбое допустим ровно один разрыв на записанном шаге замены."""
    assets = listing(state)
    pending = state.get('pending')
    if any(n.endswith(('.atlasplugin', '.atlasplugin.sig')) and n not in current for n in assets):
        raise ValueError('На GitHub появился посторонний пакет.')
    for name, raw in current.items():
        asset = assets.get(name)
        if pending and target and name in ORDER:
            pos = ORDER.index(name)
            if pos == pending['step'] and asset is None:
                continue
            if pos < pending['step'] or (pos == pending['step'] and asset['id'] != pending['ids'][name]):
                raw = target[name]
            elif asset and asset['id'] != pending['ids'][name]:
                raise ValueError('Файл GitHub заменён другим издателем.')
        if not asset or not matches(state, asset, raw, read and name in ORDER):
            raise ValueError('Файл GitHub отсутствует или не совпадает с проверенным выпуском: ' + name)
    return assets


def publish_pending(root, state, files, target_path, target):
    pending = state['pending']
    for pos in range(pending['step'], len(ORDER)):
        name = ORDER[pos]
        asset = check_remote(state, files, target, read=False).get(name)
        if asset and asset['id'] == pending['ids'][name]:
            # Удаляем только проверенный ID. --clobber мог бы затронуть чужую замену.
            gh(state, 'api', f"{API}/assets/{asset['id']}", '--method', 'DELETE')
            asset = None
        if not asset:
            gh(state, 'release', 'upload', TAG, '--repo', 'github.com/' + REPO, str(target_path / name))
        pending['step'] = pos + 1
        atomic_write(root / 'state.json', publish.encoded(state))
    check_remote(state, files, target)


def summary(docs, result):
    index = docs['index.json']
    expiry = datetime.fromtimestamp(index['expires'], timezone.utc).isoformat()
    return dict(result=result, sequence=index['sequence'], expires=expiry, packages=len(index['packages']),
                checkedAt=datetime.now(timezone.utc).isoformat(timespec='seconds'))


def new_release(root, state, files, docs, key):
    pending = state['pending']
    if (type(pending['step']) is not int or not 0 <= pending['step'] <= len(ORDER)
            or type(pending['expires']) is not int or pending['expires'] <= docs['index.json']['expires']
            or set(pending['ids']) != set(ORDER)):
        raise ValueError('Нарушена целостность журнала продления.')
    sequence = state['sequence'] + 1
    path = root / f'release-{sequence}'
    next_docs = {n: dict(doc, sequence=sequence, expires=pending['expires']) for n, doc in docs.items()}
    if not path.exists():
        if pending['step'] != 0:
            raise ValueError('Потеряны файлы незавершённого выпуска.')
        if not key:
            check_remote(state, files)
            return None
        output = files.copy()
        for name, doc in next_docs.items():
            output[name] = publish.encoded(doc)
            output[name + '.sig'] = key.sign(output[name]).signature
        save_release(path, output)
    saved_docs, target = verified_release(path, state)
    if approval(saved_docs) != approval(next_docs):
        raise ValueError('Изменились файлы незавершённого выпуска.')
    return path, next_docs, target


def process(root, state, apply, force):
    sequence = state['sequence']
    if type(sequence) is not int or sequence <= 0 or 'release' not in state:
        raise ValueError('Нарушена целостность журнала продления.')
    docs, files = verified_release(root / f'release-{sequence}', state)
    if docs['index.json']['sequence'] != sequence or state['approval'] != approval(docs):
        raise ValueError('Локальный выпуск изменился или откатился.')
    check_access(state)
    now = int(time.time())
    resuming = 'pending' in state
    if not resuming:
        assets = check_remote(state, files)
        expires = docs['index.json']['expires']
        new_expiry = now + TTL if force else (now // publish.DAY) * publish.DAY + TTL
        if (not force and expires - now > THRESHOLD) or new_expiry <= expires:
            return summary(docs, 'current')
        if not apply:
            return summary(docs, 'expired' if expires <= now else 'due')
        if sequence + 1 >= 2**63:
            raise ValueError('Исчерпаны номера выпусков.')
        key = signer(root, state)
        state['pending'] = dict(expires=new_expiry, step=0, ids={n: assets[n]['id'] for n in ORDER})
        atomic_write(root / 'state.json', publish.encoded(state))
    else:
        key = signer(root, state) if apply else None
    candidate = new_release(root, state, files, docs, key)
    if candidate is None:
        return summary(docs, 'pending')
    path, next_docs, target = candidate
    if resuming:
        check_remote(state, files, target)
    if not apply:
        return summary(docs, 'pending')
    publish_pending(root, state, files, path, target)
    del state['pending']
    state.update(sequence=sequence + 1, approval=approval(next_docs))
    atomic_write(root / 'state.json', publish.encoded(state))
    return summary(next_docs, 'renewed')


def run(root, apply=False, force=False):
    private(root.parent, directory=True)
    private(root, directory=True)
    private(root / 'state.json')
    with (root / 'renew.lock').open('rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = publish.fixture_cards(root / 'state.json')
        expired_retry = state.get('pending', {}).get('expires', float('inf')) <= time.time()
        result = process(root, state, apply, force)
        if apply and expired_retry:
            return process(root, state, apply, False)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='разрешить публикацию')
    parser.add_argument('--force', action='store_true', help='разовое продление до наступления срока')
    parser.add_argument('--status', action='store_true', help='проверить также последнюю фоновую попытку')
    args = parser.parse_args(argv)
    if args.status and (args.apply or args.force):
        parser.error('--status используется отдельно.')
    os.umask(0o077)
    for delay in ([0, 5, 20] if args.apply else [0]):
        if delay:
            time.sleep(delay)
        try:
            result = run(root_path(), args.apply, args.force)
            break
        except GitHubError:
            if not args.apply or delay == 20:
                raise
    if args.status:
        check = subprocess.run(['/bin/launchctl', 'print', f'gui/{os.getuid()}/{LABEL}'],
                               capture_output=True, timeout=10)
        code = re.search(rb'last exit code = ([-0-9]+)', check.stdout)
        result['loaded'] = check.returncode == 0
        result['lastExit'] = int(code[1]) if code else None
    print(json.dumps(result, ensure_ascii=False))
    if args.status and (not result['loaded'] or result['lastExit'] != 0 or result['result'] in ('expired', 'pending')):
        raise SystemExit(1)


ERRORS = (OSError, ValueError, TypeError, KeyError, BadSignatureError, GitHubError, subprocess.SubprocessError)


if __name__ == '__main__':
    try:
        main()
    except ERRORS as error:
        raise SystemExit('Продление остановлено. ' + str(error))
