"""Изолированное продление по настоящим форматам издателя и GitHub CLI."""
import contextlib
import io
import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from nacl.signing import SigningKey

import install_renewal
import publish
import renew


class Remote:
    def __init__(self, path):
        self.files = {p.name: p.read_bytes() for p in path.iterdir()}
        self.files['core-0.6.runtime'] = b'other release asset'
        self.ids = {name: i for i, name in enumerate(self.files, 100)}
        self.writes = []
        self.failure = None
        self.release_id = 123
        self.repo = 'washka20-atlas/atlas'

    def request(self, args, **kwargs):
        assert Path(args[0]).name == 'gh'
        assert kwargs['env']['GH_PROMPT_DISABLED'] == '1'
        assert 'GH_TOKEN' not in kwargs['env'] and 'GITHUB_TOKEN' not in kwargs['env']
        assert '--clobber' not in args
        if args[1] == 'api':
            endpoint = args[2]
            if endpoint == 'repos/washka20-atlas/atlas':
                return self.response(dict(full_name=self.repo, permissions=dict(push=True), private=False))
            assert endpoint.startswith('repos/washka20-atlas/atlas/releases/')
            if endpoint.endswith('/tags/plugins-v1'):
                return self.response(dict(tag_name='plugins-v1', draft=False, immutable=False, id=self.release_id))
            if endpoint.endswith('/assets?per_page=100'):
                assets = [dict(id=self.ids[name], state='uploaded', name=name, size=len(raw),
                               digest='sha256:' + publish.sha256(raw).hexdigest())
                          for name, raw in self.files.items()]
                return self.response([assets[:4], assets[4:]])
            name = next(n for n, i in self.ids.items() if i == int(endpoint.rsplit('/', 1)[1]))
            if 'DELETE' not in args:
                assert 'Accept: application/octet-stream' in args
                return self.response(self.files[name])
            del self.files[name]
            del self.ids[name]
            self.writes.append(('DELETE', name))
        else:
            assert args[1:4] == ['release', 'upload', 'plugins-v1']
            assert 'github.com/washka20-atlas/atlas' in args
            path = Path(args[-1])
            assert path.name not in self.files
            self.files[path.name] = path.read_bytes()
            self.ids[path.name] = 1000 + len(self.writes)
            self.writes.append(('UPLOAD', path.name))
        if self.failure == len(self.writes):
            return subprocess.CompletedProcess(args, 1, b'GH_SECRET', b'GH_SECRET')
        return self.response(b'')

    @staticmethod
    def response(data):
        return subprocess.CompletedProcess([], 0, data if isinstance(data, bytes) else publish.encoded(data), b'')


class Renewal(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name)
        self.root = home / 'Library/Application Support/Atlas Publisher/renewal'
        self.root.parent.mkdir(parents=True, mode=0o700)
        self.key = self.root.parent / 'catalog.key'
        self.catalog, self.plugin = SigningKey.generate(), SigningKey.generate()
        self.key.write_bytes(bytes(self.catalog))
        self.key.chmod(0o600)
        self.release = home / 'release'
        package = home / 'test.atlasplugin'
        manifest = dict(id='atlas.team', name='Команда', version='0.1.0', panel='service',
                        permissions=['team.use'], commands=[], dependencies=[], api=1, dataVersion=1)
        package.write_bytes(publish.encoded(dict(manifest=manifest, js='', css='')))
        cards = publish.fixture_cards(Path('fixtures/project.json'))
        self.now = 20000 * publish.DAY + 256
        with patch('publish.time.time', return_value=self.now):
            candidate = publish.build(cards, [package], 1, ['a' * 64])
        publish.write_release(candidate, self.release, self.catalog, self.plugin)
        self.github = Remote(self.release)
        self.old = self.github.files.copy()
        self.patch('subprocess.run', side_effect=self.github.request)
        self.patch('pathlib.Path.home', return_value=home)
        self.patch('shutil.which', return_value='/opt/homebrew/bin/gh')
        self.patch('time.time', return_value=self.now)
        self.install_args = ['--release', str(self.release), '--catalog-public-key', bytes(self.catalog.verify_key).hex(),
                             '--plugin-public-key', bytes(self.plugin.verify_key).hex()]

    def patch(self, name, **options):
        context = patch(name, **options)
        self.addCleanup(context.stop)
        return context.start()

    def install(self):
        with patch('install_renewal.install_program'), patch('install_renewal.launchctl'), \
                contextlib.redirect_stdout(io.StringIO()):
            install_renewal.main([*self.install_args, '--apply'])

    def run_renew(self, *args):
        return renew.run(self.root, apply='--apply' in args, force='--force' in args)

    def test_from_approved_release_to_same_packages_and_plans(self):
        install_renewal.main(self.install_args)
        self.assertFalse(self.root.exists())
        self.install()
        state = (self.root / 'state.json').read_bytes()
        self.run_renew('--force')
        self.run_renew('--apply')
        self.assertEqual(self.github.writes, [])
        self.assertEqual((self.root / 'state.json').read_bytes(), state)
        self.run_renew('--apply', '--force')
        self.assertEqual([name for op, name in self.github.writes if op == 'UPLOAD'], list(renew.ORDER))
        for name, raw in self.old.items():
            if name not in renew.ORDER:
                self.assertEqual(self.github.files[name], raw)
            elif name.endswith('.json'):
                new = self.github.files[name]
                self.catalog.verify_key.verify(new, self.github.files[name + '.sig'])
                self.assertEqual(json.loads(new), dict(json.loads(raw), sequence=2, expires=self.now + 7 * publish.DAY))
                self.assertEqual((self.root / 'release-2' / name).read_bytes(), new)
        self.run_renew('--apply')
        self.assertEqual(len(self.github.writes), 8)
        self.assertEqual(publish.previous_revocations(self.root / 'release-2', 3, bytes(self.catalog.verify_key).hex()),
                         ['a' * 64])

    def test_interruption_after_every_delete_or_upload_is_resumable(self):
        for step in range(1, 9):
            with self.subTest(step=step):
                self.github.failure = step
                self.install()
                with self.assertRaises(renew.GitHubError) as error:
                    self.run_renew('--apply', '--force')
                self.assertNotIn('GH_SECRET', str(error.exception))
                self.assertEqual(self.run_renew()['result'], 'pending')
                self.assertEqual(len(self.github.writes), step)
                self.assertEqual(self.run_renew('--apply')['sequence'], 2)
                self.assertEqual(len(self.github.writes), 8)
                self.assertEqual(self.run_renew()['result'], 'current')
                self.root.rename(self.root.with_name('run-' + str(step)))
                (Path.home() / 'Library/LaunchAgents' / (renew.LABEL + '.plist')).unlink()
                self.github.__init__(self.release)

    def test_no_new_plugins_missing_assets_or_rollback(self):
        self.install()
        for name in ['index.json', 'plans.json', 'index.json.sig', 'plans.json.sig',
                     next(n for n in self.old if n.endswith('.atlasplugin')),
                     next(n for n in self.old if n.endswith('.atlasplugin.sig'))]:
            for raw in [None, self.old[name][:-1] + bytes([self.old[name][-1] ^ 1])]:
                with self.subTest(name=name, missing=raw is None):
                    if raw is None:
                        del self.github.files[name]
                    else:
                        self.github.files[name] = raw
                    with self.assertRaises(ValueError):
                        self.run_renew('--apply', '--force')
                    self.github.files[name] = self.old[name]
        extra = 'b' * 64 + '.atlasplugin'
        self.github.files[extra] = b'new plugin'
        self.github.ids[extra] = 900
        with self.assertRaises(ValueError):
            self.run_renew('--apply', '--force')
        del self.github.files[extra]
        for name, changes in [('index.json', dict(revoked=[])), ('plans.json', dict(plans=[])),
                              ('index.json', dict(extra='unknown')), ('index.json', dict(sequence=2))]:
            raw = publish.encoded(dict(json.loads(self.old[name]), **changes))
            self.github.files[name] = raw
            self.github.files[name + '.sig'] = self.catalog.sign(raw).signature
            with self.assertRaises(ValueError):
                self.run_renew('--apply', '--force')
            self.github.files = self.old.copy()
        self.assertEqual(self.github.writes, [])
        self.run_renew('--apply', '--force')
        self.github.files = self.old.copy()
        with self.assertRaises(ValueError):
            self.run_renew('--apply', '--force')
        with self.assertRaisesRegex(ValueError, 'Откат'):
            install_renewal.main(self.install_args)
        self.assertEqual(len(self.github.writes), 8)

    def test_stop_if_repository_redirects_to_another_owner(self):
        self.install()
        self.github.repo = 'other/atlas'
        with self.assertRaisesRegex(ValueError, 'washka20-atlas/atlas'):
            self.run_renew('--apply', '--force')
        self.assertEqual(self.github.writes, [])

    def test_stop_if_second_asset_or_release_changes_during_retry(self):
        self.install()
        self.github.failure = 1
        with self.assertRaises(renew.GitHubError):
            self.run_renew('--apply', '--force')
        self.github.release_id += 1
        with self.assertRaises(ValueError):
            self.run_renew('--apply')
        self.github.release_id -= 1
        del self.github.files['index.json.sig']
        with self.assertRaises(ValueError):
            self.run_renew('--apply')
        self.github.files['index.json.sig'] = self.old['index.json.sig']
        self.github.files['plans.json'] = b'conflict'
        self.github.ids['plans.json'] = 9999
        with self.assertRaises(ValueError):
            self.run_renew('--apply')
        self.assertEqual(len(self.github.writes), 1)

    def test_expired_interrupted_update_does_not_leave_expired_catalog(self):
        self.install()
        self.github.failure = 7
        with self.assertRaises(renew.GitHubError):
            self.run_renew('--apply', '--force')
        later = self.now + 8 * publish.DAY
        with patch('time.time', return_value=later):
            self.assertEqual(self.run_renew('--apply')['sequence'], 3)
            self.assertGreater(json.loads(self.github.files['index.json'])['expires'], later)
            self.assertEqual(self.run_renew()['result'], 'current')

    def test_interruption_before_signing_and_corrupt_journal(self):
        self.install()
        with patch('renew.save_release', side_effect=OSError('full')), self.assertRaises(OSError):
            self.run_renew('--apply', '--force')
        self.assertEqual(self.run_renew()['result'], 'pending')
        path = self.root / 'state.json'
        state = json.loads(path.read_bytes())
        state['pending']['expires'] = 1
        renew.atomic_write(path, publish.encoded(state))
        with self.assertRaisesRegex(ValueError, 'журнала'):
            self.run_renew('--apply')
        self.assertEqual(self.github.writes, [])

    def test_key_permissions_local_signatures_and_lock(self):
        self.install()
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):
            self.run_renew('--apply', '--force')
        self.key.chmod(0o600)
        self.key.write_bytes(bytes(self.plugin))
        with self.assertRaises(ValueError):
            self.run_renew('--apply', '--force')
        self.key.write_bytes(bytes(self.catalog))
        with (self.root / 'renew.lock').open('rb') as lock:
            renew.fcntl.flock(lock, renew.fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.run_renew('--apply', '--force')
        for path in (self.root / 'release-1').glob('*.sig'):
            previous = path.read_bytes()
            path.write_bytes(bytes(64))
            with self.assertRaises(renew.BadSignatureError):
                self.run_renew('--apply', '--force')
            path.write_bytes(previous)
        self.assertEqual(self.github.writes, [])

    def test_schedule_threshold_expiry_and_automatic_retry(self):
        self.install()
        plist = Path.home() / 'Library/LaunchAgents' / (renew.LABEL + '.plist')
        agent = plistlib.loads(plist.read_bytes())
        self.assertTrue(agent['RunAtLoad'])
        self.assertIn('--apply', agent['ProgramArguments'])
        self.assertNotIn('--force', agent['ProgramArguments'])
        self.assertFalse(any('key' in arg or 'tmp/' in arg.replace(str(self.root), '') for arg in agent['ProgramArguments']))
        self.assertEqual(len(agent['StartCalendarInterval']), 3)
        for file in [self.key, self.root / 'state.json', self.root / 'renew.log', plist]:
            renew.private(file)
        initial = json.loads(self.old['index.json'])['expires']
        with patch('time.time', return_value=initial - renew.THRESHOLD - 1):
            self.assertEqual(self.run_renew('--apply')['result'], 'current')
        with patch('time.time', return_value=initial - renew.THRESHOLD):
            self.assertEqual(self.run_renew()['result'], 'due')
        with patch('time.time', return_value=initial + publish.DAY):
            self.assertEqual(self.run_renew()['result'], 'expired')
            self.github.failure = 5
            with patch('time.sleep') as sleep, contextlib.redirect_stdout(io.StringIO()) as output:
                renew.main(['--apply'])
            sleep.assert_called_once_with(5)
            self.assertEqual(json.loads(output.getvalue())['result'], 'renewed')
            self.assertEqual(len(self.github.writes), 8)
        with patch('install_renewal.launchctl') as ctl:
            install_renewal.main(['--remove'])
            self.assertTrue(plist.exists())
            install_renewal.main(['--remove', '--apply'])
            self.assertFalse(plist.exists())
            ctl.assert_called_once_with('bootout', f'gui/{os.getuid()}', str(plist))
        self.assertTrue((self.root / 'state.json').exists())
        self.assertTrue(self.key.exists())

    def test_status_uses_launchd_exit_code(self):
        self.install()
        for code in (0, 1, None):
            def command(args, **kwargs):
                if args[0] != '/bin/launchctl':
                    return self.github.request(args, **kwargs)
                return subprocess.CompletedProcess(args, int(code is None), f'last exit code = {code}'.encode())
            with patch('subprocess.run', side_effect=command), contextlib.redirect_stdout(io.StringIO()) as output:
                if code == 0:
                    renew.main(['--status'])
                else:
                    with self.assertRaises(SystemExit):
                        renew.main(['--status'])
            self.assertEqual(json.loads(output.getvalue())['lastExit'], code)
        self.assertEqual(self.github.writes, [])


class Background(unittest.TestCase):
    def test_venv_is_independent_of_repository_and_temporary_python(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / 'Application Support/Atlas Publisher/renewal'
            root.mkdir(parents=True, mode=0o700)
            install_renewal.install_program(root)
            args = install_renewal.agent(root)['ProgramArguments'][:-2]
            code = ('import sys, nacl, renew, publish, project; from pathlib import Path; '
                    'assert all(Path(m.__file__).is_relative_to(Path.cwd()) for m in (nacl, renew, publish, project)); '
                    'k = publish.SigningKey.generate(); k.verify_key.verify(k.sign(b"self-test")); '
                    'assert "/tmp/" not in sys.base_prefix and "/Documents/" not in sys.base_prefix')
            subprocess.run([*args, '-c', code], cwd=root, env={'HOME': work, 'PATH': '/usr/bin:/bin'},
                           check=True, timeout=30)
