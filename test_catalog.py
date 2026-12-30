import json
import contextlib
from io import StringIO
import subprocess
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from nacl.signing import SigningKey, VerifyKey

import publish
import project


class Publisher(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.release = self.work / 'release'
        self.fixture = Path('fixtures/project.json')
        self.cards = publish.fixture_cards(self.fixture)
        self.package = self.work / 'example.atlasplugin'
        self.manifest = dict(id='atlas.selection', name='Панель', version='0.1.0', panel='selection',
                             permissions=['selection.read'], commands=[dict(id='atlas.selection.inspect', title='Показать')],
                             dependencies=[], api=1, dataVersion=1)
        self.raw = json.dumps(dict(manifest=self.manifest, js='void 0', css='')).encode()
        self.package.write_bytes(self.raw)
        self.digest = sha256(self.raw).hexdigest()

    def cli(self, *args):
        return subprocess.run([sys.executable, '-B', 'publish.py', '--fixture', self.fixture, '--test-keys',
                               '--sequence', '1', '--output', self.release, '--package', self.package, *args],
                              capture_output=True, timeout=15)

    def test_check_runs_offline_without_keys_or_output(self):
        args = [sys.executable, '-B', Path(publish.__file__).resolve(), '--check', self.package]
        result = subprocess.run(args, cwd=self.work, env={'PATH': ''}, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {'packages': [
            dict(id='atlas.selection', version='0.1.0', size=len(self.raw), sha256=self.digest)]})
        self.assertEqual(list(self.work.iterdir()), [self.package])
        for extra in [[], ['--output', self.release], ['--test-keys'], ['--catalog-key', self.work / 'key'],
                      ['--approve', 'x'], ['--sequence', '1'], ['--package', self.package]]:
            cmd = args + extra if extra else args[:-1]
            result = subprocess.run(cmd, cwd=self.work, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 2, extra)
        self.assertFalse(self.release.exists())

    def test_check_validates_whole_set_before_reporting_success(self):
        canvas = self.work / 'canvas.atlasplugin'
        manifest = dict(self.manifest, id='atlas.canvas', panel='canvas', permissions=['canvas.control'],
                        commands=[dict(id='atlas.canvas.open', title='Холст')])
        canvas.write_bytes(publish.encoded(dict(manifest=manifest, js='void 0', css='')))
        selection = dict(self.manifest, dependencies=['atlas.canvas'])
        self.package.write_bytes(publish.encoded(dict(manifest=selection, js='void 0', css='')))
        with patch('publish.fixture_cards', return_value=self.cards), patch('publish.secret') as secret, \
                patch.object(SigningKey, 'generate') as generate, patch('publish.read_project') as github, \
                patch('sys.argv', ['publish.py', '--check', str(canvas), str(self.package)]), \
                contextlib.redirect_stdout(StringIO()) as output:
            publish.main()
            github.assert_not_called()
            generate.assert_not_called()
            secret.assert_not_called()
        self.assertEqual([p['id'] for p in json.loads(output.getvalue())['packages']], ['atlas.canvas', 'atlas.selection'])
        with self.assertRaisesRegex(ValueError, 'зависимост'):
            self.invoke('--check', self.package)
        with self.assertRaisesRegex(ValueError, 'Повтор'):
            self.invoke('--check', canvas, canvas)
        canvas.write_bytes(b'{}')
        result = subprocess.run([sys.executable, '-B', 'publish.py', '--check', self.package, canvas],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual((result.returncode, result.stdout), (1, ''))
        self.assertIn(canvas.name, result.stderr)

    def test_package_limits_match_the_runtime(self):
        title = '🌍' * 50
        command = dict(id='a.' + 'x' * 98, title=title)
        valid = dict(self.manifest, version='0.4294967295.0', name='🌍' * 40, commands=[command])
        def candidate(**changes):
            manifest = dict(valid, **changes)
            self.package.write_bytes(publish.encoded(dict(manifest=manifest, js='void 0', css='')))
            return publish.build(self.cards, [self.package], 1)
        candidate()
        candidate(name='Панель 👩‍💻')
        for change in [dict(id='other.panel'), dict(id=[]), dict(version='0.4294967296.0'),
                       dict(version='0.01.0'), dict(name='🌍' * 40 + 'x'), dict(name='x\x7f'),
                       dict(commands=[dict(command, title=title + 'x')]), dict(commands=[command, command]),
                       dict(commands=[dict(command, id=command['id'] + 'x')]), dict(commands=[dict(command, id=4)]),
                       dict(commands=[dict(command, id='atlas.team.open')]), dict(commands=[None]),
                       dict(dependencies=[{}]), dict(dependencies=['atlas.canvas', 'atlas.canvas'])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                candidate(**change)
        for malformed in [b'null', b'{"manifest":null,"js":"x","css":""}',
                          self.raw.replace(b'void 0', b'\\ud800')]:
            self.package.write_bytes(malformed)
            with self.assertRaises(ValueError):
                publish.package(self.package)
        self.package.write_bytes(self.raw.ljust(publish.MAX_BYTES))
        publish.package(self.package)

    def test_signed_fixture_through_cli(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        keys = json.loads(result.stdout)
        self.assertNotEqual(keys['pluginKey'], keys['catalogKey'])
        for name, key in [('index.json', 'catalogKey'), ('plans.json', 'catalogKey'),
                          (self.digest + '.atlasplugin', 'pluginKey')]:
            raw = (self.release / name).read_bytes()
            VerifyKey(bytes.fromhex(keys[key])).verify(raw, (self.release / (name + '.sig')).read_bytes())
        self.assertEqual((self.release / (self.digest + '.atlasplugin')).read_bytes(), self.raw)
        index = json.loads((self.release / 'index.json').read_bytes())
        self.assertEqual(index['packages'], [dict(manifest=self.manifest, size=len(self.raw), sha256=self.digest,
                                                 channel='stable', minApp='0.5.0')])
        self.assertEqual([p['id'] for p in json.loads((self.release / 'plans.json').read_bytes())['plans']],
                         sorted({'atlas.artifacts', 'atlas.canvas', 'atlas.library'} |
                                {'atlas.' + key for key in project.SERVICES}))
        previous = {p.name: p.read_bytes() for p in self.release.iterdir()}
        self.assertNotEqual(self.cli().returncode, 0)
        self.assertEqual(previous, {p.name: p.read_bytes() for p in self.release.iterdir()})

    def test_graphql_two_connections_two_pages_and_no_private_data(self):
        source = dict(id='P1', updatedAt='timestamp', closed=False)

        def page(key, nodes, cursor=None):
            return dict(node={**source, key: dict(totalCount=7,
                pageInfo=dict(hasNextPage=cursor is not None, endCursor=cursor), nodes=nodes)})

        fields = [dict(id=key, name=name, dataType='TEXT') for key, name in project.FIELDS.items()]
        fields[0]['dataType'] = 'SINGLE_SELECT'
        fields[2]['dataType'] = 'REPOSITORY'
        fields.append(dict(id='repo', name='Plugin repository', dataType='TEXT'))
        repo = dict(isPrivate=False, nameWithOwner='washka20-atlas/atlas')
        issue = dict(__typename='Issue', closed=False, repository=repo)
        values = {'v_' + key: {'field': {'id': 'repo' if key == 'repository' else key},
                              'name' if key == 'kind' else 'text': value}
                  for key, value in self.cards[0].items()}
        card = dict(isArchived=False, content=issue, **values)
        responses = [
            dict(owner=dict(projectV2=source)),
            page('fields', fields[:2], 'fields-cursor'), page('fields', fields[2:]),
            page('items', [{**card, 'id': '1', 'isArchived': True},
                           {**card, 'id': '2', 'content': {'__typename': 'DraftIssue'}},
                           {**card, 'id': '3', 'content': {**issue, 'closed': True}}], 'items-cursor'),
            page('items', [{**card, 'id': '4', 'content': {**issue, 'repository': {**repo, 'isPrivate': True}}},
                           {**card, 'id': '5', 'content': None}, {**card, 'id': '6'},
                           {**card, 'id': '7', 'content': {**issue, 'repository': {**repo, 'nameWithOwner': 'washka20/atlas'}}}])]
        commands = []

        def github(args, **kwargs):
            commands.append(args)
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(dict(data=responses.pop(0))).encode())

        with patch('subprocess.run', side_effect=github):
            cards = project.read_project()
        self.assertEqual(cards, [self.cards[0]])
        self.assertEqual(len(commands), 5)
        self.assertIn('owner: organization(login:"washka20-atlas") { projectV2(number:1)', commands[0][-1])
        self.assertIn('after=fields-cursor', commands[2])
        self.assertIn('after=items-cursor', commands[4])
        self.assertTrue(all('project=P1' in args for args in commands[1:]))
        self.assertTrue(all(args[:3] == ['gh', 'api', 'graphql'] for args in commands))

    def test_truncated_result_cursor_loop_and_project_change_abort(self):
        source = dict(id='P1', updatedAt='first', closed=False)
        page = dict(totalCount=3, nodes=[dict(id='new')], pageInfo=dict(hasNextPage=False))
        for node in [{**source, 'items':page}, {**source, 'items':page, 'updatedAt':'second'},
                     {**source,'items':{**page,'pageInfo':dict(hasNextPage=True,endCursor=None)}}]:
            with self.assertRaises(ValueError):
                list(project.pages(lambda *a, **k: {'node':node}, source, 'items', 'id'))
        cursor = dict(hasNextPage=True, endCursor='one')
        pages = [dict(node={**source,'items':{**page,'nodes':[dict(id=i)],'pageInfo':cursor}}) for i in ['x','y']]
        with self.assertRaisesRegex(ValueError, 'страница'):
            list(project.pages(lambda *a, **k: pages.pop(0), source, 'items', 'id'))

    def test_select_only_explicit_public_plugins(self):
        for key, value in [('kind','Задача'),('kind','Этап'),('id','arbitrary.id'),('visibility','Private'),
                           ('repository','https://github.com/washka20-atlas/atlas-plugins'),
                           ('repository','washka20/atlas-plugins'),('channel','nightly'),
                           ('targetVersion','0.5.0-alpha'),('targetVersion','0.5.00')]:
            self.assertEqual(project.public_cards([{**self.cards[0],key:value}]), {})
        self.assertEqual(project.public_cards([{}]), {})
        with self.assertRaisesRegex(ValueError, 'Повтор ID'):
            project.public_cards(self.cards + self.cards)
        bad = [{**self.cards[1], 'repository':'washka20-atlas/atlas-plugins'}]
        with self.assertRaises(ValueError):
            publish.build(bad, [self.package], 1)

    def test_missing_fields_and_unknown_types_abort(self):
        definitions = [dict(id=key, name=name, dataType='TEXT') for key, name in project.FIELDS.items()]
        for fields in [definitions[:-1], [*definitions[:-1],{**definitions[-1],'dataType':'NUMBER'}],
                       [*definitions,definitions[-1]]]:
            with patch('project.pages',return_value=fields),self.assertRaises(ValueError):
                project.fields(None,None)

    def test_plans_never_become_packages_and_never_expose_project_text(self):
        cards = [{**self.cards[0],'body':'PRIVATE','url':'private.invalid','channel':'beta'}]
        index, plans, assets = publish.build(cards, [], 1)
        self.assertEqual((index['packages'],assets),([],{}))
        self.assertEqual(plans['plans'],[dict(id='atlas.artifacts',targetVersion='0.5.0',channel='beta')])
        self.assertNotIn(b'PRIVATE',publish.encoded(plans))
        self.assertNotIn(b'private.invalid',publish.encoded(plans))

    def test_invalid_packages_do_not_reach_signer(self):
        for change in [dict(api=2),dict(api=True),dict(permissions=['document.read']),
                       dict(dependencies=['atlas.selection']),dict(url='https://invalid.invalid'),dict(dataVersion=2)]:
            data = json.loads(self.raw)
            data['manifest'].update(change)
            self.package.write_bytes(publish.encoded(data))
            with self.assertRaises(ValueError):
                publish.build(self.cards, [self.package], 1)
        self.package.write_bytes(b'{"js":"a","js":"b"}')
        with self.assertRaisesRegex(ValueError, 'Повтор'):
            publish.build(self.cards, [self.package], 1)
        self.package.write_bytes(b'x' * (publish.MAX_BYTES + 1))
        with self.assertRaisesRegex(ValueError, '4 МиБ'):
            publish.build(self.cards, [self.package], 1)

    def test_canvas_has_no_viewer_dependency_or_selection_access(self):
        manifest = dict(self.manifest, id='atlas.canvas', panel='canvas', permissions=['canvas.control'],
                        commands=[dict(id='atlas.canvas.open',title='Открыть холст')])
        def candidate(**change):
            self.package.write_bytes(publish.encoded(dict(manifest=dict(manifest, **change), js='void 0', css='')))
            return publish.build(self.cards, [self.package], 1)
        index, _, _ = candidate()
        self.assertEqual(index['packages'][0]['manifest'], manifest)
        for change in [dict(dependencies=['atlas.artifacts']),dict(panel='selection'),
                       dict(permissions=['selection.read']),dict(commands=self.manifest['commands'])]:
            with self.assertRaises(ValueError):
                candidate(**change)

    def test_library_reserved_command_and_read_only_contract(self):
        manifest = dict(self.manifest, id='atlas.library', panel='library', permissions=['library.read'],
                        commands=[dict(id='atlas.library.open', title='Открыть библиотеку')])
        def candidate(**change):
            self.package.write_bytes(publish.encoded(dict(manifest=dict(manifest, **change), js='void 0', css='')))
            return publish.build(self.cards, [self.package], 1)
        index, plans, _ = candidate()
        self.assertEqual(index['packages'][0]['manifest'], manifest)
        self.assertNotIn('atlas.library', [plan['id'] for plan in plans['plans']])
        for change in [dict(dependencies=['atlas.canvas']),dict(panel='document'),
                       dict(permissions=['library.read','library.write']),dict(commands=self.manifest['commands']),
                       dict(id='atlas.selection',panel='selection',permissions=['selection.read'])]:
            with self.assertRaises(ValueError):
                candidate(**change)

    def test_native_services_are_declarative_and_bound_to_their_own_permission(self):
        for key in project.SERVICES:
            manifest = dict(self.manifest, id='atlas.'+key, panel='service',
                            permissions=[key+'.use'], commands=[])
            raw = dict(manifest=manifest, js='', css='')
            self.package.write_bytes(publish.encoded(raw))
            index, _, _ = publish.build(self.cards, [self.package], 1)
            self.assertEqual(index['packages'][0]['manifest'], manifest)
            for bad in [dict(raw, js='void 0'), dict(raw, css='body{}'),
                        dict(raw, manifest=dict(manifest, panel='selection')),
                        dict(raw, manifest=dict(manifest, commands=self.manifest['commands'])),
                        dict(raw, manifest=dict(manifest, dependencies=['atlas.library'])),
                        dict(raw, manifest=dict(manifest, permissions=['selection.read']))]:
                self.package.write_bytes(publish.encoded(bad))
                with self.assertRaises(ValueError):
                    publish.package(self.package)
        proxy = dict(self.manifest, dependencies=['atlas.team'])
        self.package.write_bytes(publish.encoded(dict(manifest=proxy, js='void 0', css='')))
        with self.assertRaises(ValueError):
            publish.package(self.package)

    def test_approval_is_specific_to_bytes_and_each_publisher_key(self):
        keys = [SigningKey.generate(), SigningKey.generate()]
        paths = [self.work / 'catalog.key', self.work / 'plugin.key']
        for path, key in zip(paths, keys):
            path.write_bytes(bytes(key))
            path.chmod(0o600)
        args = ['publish.py', '--sequence', '1', '--package', str(self.package), '--output', str(self.release)]
        output = StringIO()
        with patch('publish.read_project', return_value=self.cards), patch('sys.argv', args), contextlib.redirect_stdout(output):
            publish.main()
        self.assertFalse(self.release.exists())
        approved = json.loads(output.getvalue())['approve']
        args.extend(['--approve',approved,'--plugin-key',str(paths[1]),'--catalog-key',str(paths[0])])
        with patch('publish.read_project', return_value=self.cards), patch('sys.argv', args):
            self.package.write_bytes(self.raw + b' ')
            with contextlib.redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                publish.main()
            self.assertFalse(self.release.exists())
            self.package.write_bytes(self.raw)
            with contextlib.redirect_stdout(StringIO()):
                publish.main()
        keys[0].verify_key.verify((self.release/'index.json').read_bytes(), (self.release/'index.json.sig').read_bytes())
        keys[1].verify_key.verify(self.raw, (self.release/(self.digest + '.atlasplugin.sig')).read_bytes())
        with self.assertRaises(ValueError):
            publish.write_release(publish.build(self.cards, [], 2), self.work/'next', keys[0], keys[0])

    def invoke(self, *args):
        output = StringIO()
        with patch('publish.read_project', return_value=self.cards), patch('sys.argv',['publish.py',*map(str,args)]), \
                contextlib.redirect_stdout(output):
            publish.main()
        return json.loads(output.getvalue())

    def test_three_cli_releases_preserve_prior_revocations(self):
        keys = [SigningKey.generate(), SigningKey.generate()]
        public = bytes(keys[0].verify_key).hex()
        key_files = [self.work / 'catalog.key', self.work / 'plugin.key']
        for key, path in zip(keys,key_files):
            path.write_bytes(bytes(key))
            path.chmod(0o600)
        for sequence in (1, 2, 3):
            args = ['--sequence',sequence,'--output',self.work/str(sequence)]
            if sequence > 1:
                args.extend(['--previous',self.work/str(sequence-1),'--catalog-public-key',public])
            if sequence == 1:
                args.extend(['--package',self.package])
            if sequence == 2:
                args.extend(['--revoke',self.digest])
            with patch('publish.secret', side_effect=AssertionError('preview opened private key')):
                preview = self.invoke(*args)
            self.invoke(*args,'--approve',preview['approve'],'--catalog-key',key_files[0],'--plugin-key',key_files[1])
        last = self.work/'3'
        raw = (last/'index.json').read_bytes()
        keys[0].verify_key.verify(raw, (last/'index.json.sig').read_bytes())
        self.assertEqual(json.loads(raw)['revoked'], [self.digest])
        with self.assertRaisesRegex(ValueError,'отозван'):
            self.invoke(*args,'--package',self.package)
        with self.assertRaisesRegex(ValueError,'ключ'):
            self.invoke(*args,'--approve',preview['approve'],'--catalog-key',key_files[1],'--plugin-key',key_files[0])

    def test_previous_index_required_sequential_and_signed(self):
        key = SigningKey.generate()
        publish.write_release(publish.build(self.cards, [], 1), self.release, key, SigningKey.generate())
        previous = ['--previous',self.release,'--catalog-public-key',bytes(key.verify_key).hex()]
        with self.assertRaises(ValueError):
            self.invoke('--sequence',2)
        with self.assertRaises(ValueError):
            self.invoke('--sequence',3,*previous)
        with self.assertRaises(ValueError):
            self.invoke('--sequence',2,*previous[:-1],bytes(SigningKey.generate().verify_key).hex())
        index = self.release/'index.json'
        index.write_bytes(index.read_bytes()+b' ')
        with self.assertRaisesRegex(ValueError,'подпись'):
            self.invoke('--sequence',2,*previous)

    def test_revocation_and_interrupted_release(self):
        with self.assertRaisesRegex(ValueError, 'отозван'):
            publish.build(self.cards, [self.package], 2, [self.digest])
        candidate = publish.build(self.cards, [], 2, [self.digest])
        self.assertEqual(candidate[0]['revoked'], [self.digest])
        with patch.object(SigningKey, 'sign', side_effect=OSError('full')), self.assertRaises(OSError):
            publish.write_release(candidate, self.release, SigningKey.generate(), SigningKey.generate())
        self.assertFalse(self.release.exists())

    def test_graphql_api_failure_preserves_existing_snapshot(self):
        self.release.mkdir()
        previous = self.release/'index.json'
        previous.write_text('old')
        args = ['publish.py','--sequence','1','--output',str(self.release),'--approve','x']
        for status, data in [(0, b'{"errors":[{}],"data":{}}'),(1, b'read:project')]:
            response = subprocess.CompletedProcess([],status,stdout=data,stderr=b'')
            with patch('subprocess.run', return_value=response), patch('sys.argv',args), self.assertRaises(ValueError):
                publish.main()
            self.assertEqual(previous.read_text(), 'old')

    def test_fixture_cannot_use_release_key(self):
        self.assertNotEqual(self.cli('--plugin-key', '/path/to/key').returncode, 0)
        self.assertFalse(self.release.exists())
