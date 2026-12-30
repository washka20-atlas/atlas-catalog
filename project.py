"""Чтение карточек без выгрузки описаний, комментариев и черновиков."""
import json
import re
import subprocess

REPO = 'washka20-atlas/atlas'
SERVICES = ('discussions', 'tasks', 'assistants', 'backups', 'notifications',
            'tools', 'lessons', 'diagnostics', 'team')
REPOSITORIES = {'atlas.' + key: 'washka20-atlas/atlas-plugins' for key in ('artifacts', 'canvas', 'library', *SERVICES)}
REPOSITORIES['atlas.selection'] = 'washka20-atlas/atlas-plugin-sdk'
FIELDS = {'kind': 'Kind', 'id': 'Plugin ID', 'repository': 'Repository',
          'channel': 'Channel', 'visibility': 'Visibility', 'targetVersion': 'Target version'}
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,9})(?:\.(?:0|[1-9][0-9]{0,9})){2}')
PROJECT_OWNER = 'organization(login:"washka20-atlas")'
PROJECT_NUMBER = 1
PROJECT = 'query { owner: %s { projectV2(number:%d) { id closed updatedAt } } }' % (PROJECT_OWNER, PROJECT_NUMBER)
FIELD = '... on ProjectV2FieldCommon { id name dataType }'
VALUE = '''{
    ... on ProjectV2ItemFieldTextValue { text field { ... on ProjectV2FieldCommon { id } } }
    ... on ProjectV2ItemFieldSingleSelectValue { name field { ... on ProjectV2FieldCommon { id } } }
    ... on ProjectV2ItemFieldRepositoryValue { repository { nameWithOwner } field { ... on ProjectV2FieldCommon { id } } }
}'''


def github(query, **variables):
    args = ['gh', 'api', 'graphql', '--hostname', 'github.com', '-f', 'query=' + query]
    for key, value in variables.items():
        args.extend(['-f', key + '=' + value])
    result = subprocess.run(args, capture_output=True, timeout=60)
    if result.returncode:
        if b'read:project' in result.stderr or b'read:project' in result.stdout:
            raise ValueError(f'GitHub не дал доступ к Project №{PROJECT_NUMBER}. Для чтения требуется read:project.')
        raise ValueError(f'Не удалось прочитать GitHub Project №{PROJECT_NUMBER}. Проверьте подключение и право read:project.')
    response = json.loads(result.stdout)
    if response.get('errors'):
        raise ValueError('GitHub вернул неполные данные.')
    return response['data']


def pages(fetch, source, connection, selection):
    query = '''query($project:ID!, $after:String) {
        node(id:$project) { ... on ProjectV2 { id closed updatedAt
            %s(first:50, after:$after) { totalCount pageInfo { hasNextPage endCursor } nodes { %s } }
        } }
    }''' % (connection, selection)
    variables = {'project': source['id']}
    seen = set()
    cursors = set()
    expected = None
    while True:
        node = fetch(query, **variables)['node']
        if node['id'] != source['id'] or node['updatedAt'] != source['updatedAt'] or node['closed'] is not False:
            raise ValueError('Проект изменился во время чтения. Повторите сборку.')
        page = node[connection]
        if expected is None:
            expected = page['totalCount']
        if page['totalCount'] != expected:
            raise ValueError('Число записей изменилось во время чтения.')
        for item in page['nodes']:
            if not item['id'] or item['id'] in seen:
                raise ValueError('Повтор записи GitHub.')
            seen.add(item['id'])
            yield item
        info = page['pageInfo']
        if info['hasNextPage'] is False:
            if len(seen) != expected:
                raise ValueError('Получены не все страницы GitHub.')
            return
        cursor = info['endCursor']
        if info['hasNextPage'] is not True or not cursor or cursor in cursors or len(seen) >= expected:
            raise ValueError('Некорректная страница GitHub.')
        cursors.add(cursor)
        variables['after'] = cursor


def fields(fetch, source):
    definitions = {}
    for field in pages(fetch, source, 'fields', FIELD):
        name = field['name']
        if name in definitions:
            raise ValueError('Повтор названия поля Project.')
        definitions[name] = field
    names = FIELDS.copy()
    # Repository is a built-in issue field. A separate text field can point to the source repo.
    if 'Plugin repository' in definitions:
        names['repository'] = 'Plugin repository'
    result = {}
    for key, name in names.items():
        field = definitions.get(name)
        allowed = {'TEXT', 'SINGLE_SELECT'}
        if key == 'repository':
            allowed.add('REPOSITORY')
        if not field or field['dataType'] not in allowed:
            raise ValueError('Отсутствует поле или неверный тип поля Project: ' + name)
        result[key] = field
    return result


def read_project(fetch=github):
    source = fetch(PROJECT)['owner']['projectV2']
    if not source or not source['id'] or source['closed'] is not False:
        raise ValueError(f'Проект №{PROJECT_NUMBER} недоступен или закрыт.')
    mapping = fields(fetch, source)
    selection = 'id isArchived content { __typename ... on Issue { closed repository { nameWithOwner isPrivate } } }'
    for key, field in mapping.items():
        selection += ' v_%s:fieldValueByName(name:%s)%s' % (key, json.dumps(field['name']), VALUE)
    cards = []
    for item in pages(fetch, source, 'items', selection):
        issue = item['content']
        if item['isArchived'] is not False or not issue or issue['__typename'] != 'Issue' or issue['closed'] is not False:
            continue
        repo = issue['repository']
        if repo['isPrivate'] is not False or repo['nameWithOwner'] not in (REPO, *REPOSITORIES.values()):
            continue
        card = {}
        for key, field in mapping.items():
            value = item['v_' + key]
            if not value:
                continue
            if value['field']['id'] != field['id']:
                raise ValueError('Идентификатор поля изменился во время чтения.')
            if field['dataType'] == 'REPOSITORY':
                card[key] = value['repository']['nameWithOwner']
            else:
                card[key] = value['text' if field['dataType'] == 'TEXT' else 'name']
        cards.append(card)
    return cards


def valid_version(value):
    return isinstance(value, str) and VERSION.fullmatch(value) and max(map(int, value.split('.'))) <= 2**32 - 1


def public_cards(cards):
    selected = {}
    for card in cards:
        if card.get('kind') not in ('Plugin', 'Плагин') or card.get('visibility') not in ('Public', 'public'):
            continue
        plugin_id = card.get('id')
        if plugin_id not in REPOSITORIES or card.get('repository') != REPOSITORIES[plugin_id]:
            continue
        if card.get('channel') not in ('stable', 'beta') or not valid_version(card.get('targetVersion')):
            continue
        if plugin_id in selected:
            raise ValueError('Повтор ID плагина: ' + plugin_id)
        selected[plugin_id] = {key: card[key] for key in ('id', 'channel', 'targetVersion')}
    return selected
