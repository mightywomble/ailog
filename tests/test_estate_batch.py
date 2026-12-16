"""Batch updates: one selection, one commit, one deploy, one prune.

The Fleet panel can select several services and press Update once.  That has to
be one commit and one ``ship.yml`` run - six PRs merged one after another is six
chances for a half-applied estate - and it must refuse to start while another
run is in flight, because a second merge racing the first is how a bump gets
lost.  These tests pin both decisions, plus the mixed selection (bumps first,
rebuilds after) that a fleet view makes easy to ask for by accident.
"""

import time

import pytest

WIZARD = """version: 1
services:
- name: dozzle
  kind: mirror
  service: dozzle
  version: v11.4.0
  source: docker.io/amir20/dozzle:v11.4.0
- name: gitea
  kind: mirror
  service: gitea
  version: 1.22.0
  source: docker.io/gitea/gitea:1.22.0
- name: ingest
  kind: build
  service: ingest
  version: build-120
  source: ''
"""

STACKS = {
    'stacks/dozzle/stack.yml': 'services:\n  dozzle:\n    image: zot.safehomelan.com/dozzle:v11.4.0\n',
    'stacks/gitea/stack.yml': 'services:\n  gitea:\n    image: zot.safehomelan.com/gitea:1.22.0\n',
    'stacks/ingest/stack.yml': 'services:\n  ingest:\n    image: zot.safehomelan.com/ingest:${IMAGE_TAG:-build-120}\n',
}

MIRRORS = ('{"mirrors": ['
           '{"name": "dozzle", "source": "docker.io/amir20/dozzle:v11.4.0"},'
           '{"name": "gitea", "source": "docker.io/gitea/gitea:1.22.0"}]}')


class RecordingSink:
    def __init__(self):
        self.steps, self.lines, self.progress_values = [], [], []
        self.current = 0.0

    def step(self, label, ok=None, detail=''):
        self.steps.append((label, ok, detail))

    def log(self, text):
        self.lines.append(text)

    def progress(self, pct):
        self.current = pct
        self.progress_values.append(pct)


@pytest.fixture()
def batch(monkeypatch, tmp_path):
    from estate import update

    monkeypatch.setenv('AILOG_ALLOW_ESTATE', 'on')
    monkeypatch.setenv('AILOG_ESTATE_DIR', str(tmp_path))

    tree = dict(STACKS)
    tree['wizard.yaml'] = WIZARD
    tree['mirror-images.json'] = MIRRORS
    calls = {'apply': 0, 'prs': [], 'pruned': 0}
    runs = {'count': 0}

    class FakeRepo:
        dir = str(tmp_path)

        def sync(self):
            return 'head1'

        def read(self, relpath, default=''):
            return tree.get(relpath, default)

        def write(self, relpath, text):
            tree[relpath] = text

        def head(self):
            return 'head1'

        def apply(self, edit, message, attempts=4):
            calls['apply'] += 1
            _entry, files = edit(self)
            return {'changed': files, 'head': 'head1', 'attempts': 1}

    class FakeForge:
        def create_pr(self, title, head, base='', body=''):
            calls['prs'].append({'title': title, 'body': body})
            return {'number': 7, 'title': title, 'html_url': 'https://forge/pr/7'}

        def merge_when_ready(self, index, report=None, runs=None, **kwargs):
            if report:
                report('required checks', 'none', ok=True)
            return {'merged': True, 'sha': 'merge-sha'}

        def merge_pr(self, index, attempts=8):
            return {'merged': True, 'sha': 'merge-sha'}

        def find_run(self, workflow, sha='', newer_than=0, timeout=120, cancel=None):
            runs['count'] += 1
            return {'id': 4242, 'path': workflow, 'run_number': 141,
                    'html_url': 'https://forge/run/4242'}

    def fake_prune(sink):
        calls['pruned'] += 1
        sink.step('prune old images', ok=True, detail='1 manifest(s) removed')
        return {'deleted': [{'repo': 'dozzle', 'tag': 'v11.3.0'}], 'failed': []}

    monkeypatch.setattr(update, 'Repo', FakeRepo)
    monkeypatch.setattr(update.forge_mod, 'Forge', lambda *a, **k: FakeForge())
    monkeypatch.setattr(update, '_watch_run', lambda *a, **k: (True, 'success'))
    monkeypatch.setattr(update, '_prune_registry', fake_prune)
    monkeypatch.setattr(update.tags, 'newest_tag', lambda image, limit=100: {
        'best': 'v11.5.0' if 'dozzle' in image else '1.23.0',
        'current': '', 'up_to_date': False, 'host': 'docker.io',
        'repo': image, 'candidates': ['v11.5.0', '1.23.0']})
    return {'update': update, 'tree': tree, 'calls': calls, 'runs': runs}


def test_two_bumps_are_one_commit_one_pr_and_one_deploy(batch):
    sink = RecordingSink()
    out = batch['update'].perform_many(
        [{'name': 'dozzle', 'version': 'v11.5.0'},
         {'name': 'gitea', 'version': '1.23.0'}], sink)

    assert batch['calls']['apply'] == 1        # one commit for the whole selection
    assert len(batch['calls']['prs']) == 1     # one PR, so one merge and one ship run
    assert batch['calls']['pruned'] == 1       # ...and one prune afterwards

    intent = batch['update'].render.load_intent(batch['tree']['wizard.yaml'])
    versions = {row['name']: row['version'] for row in intent['services']}
    assert versions['dozzle'] == 'v11.5.0'
    assert versions['gitea'] == '1.23.0'
    # both stack files moved, and the mirror list carries both new sources
    assert 'dozzle:v11.5.0' in batch['tree']['stacks/dozzle/stack.yml']
    assert 'gitea:1.23.0' in batch['tree']['stacks/gitea/stack.yml']
    mirrors = batch['update'].json.loads(batch['tree']['mirror-images.json'])
    sources = {row['name']: row['source'] for row in mirrors['mirrors']}
    assert sources['dozzle'].endswith('v11.5.0')
    assert sources['gitea'].endswith('1.23.0')

    assert out['updated'] == 2 and out['rebuilt'] == 0
    assert out['pr'] == 7 and out['run'] == 4242
    assert sink.progress_values[-1] == 100


def test_a_selection_with_a_rebuild_bumps_first_then_rebuilds(batch, monkeypatch):
    order = []

    def fake_build(repo, entry, name, sink, version=''):
        order.append(('build', name))
        sink.progress(100)
        return {'name': name, 'action': 'rebuild', 'tag': 'build-142'}

    monkeypatch.setattr(batch['update'], '_perform_build', fake_build)
    sink = RecordingSink()
    out = batch['update'].perform_many(
        [{'name': 'dozzle', 'version': 'v11.5.0'}, {'name': 'ingest'}], sink)

    assert order == [('build', 'ingest')]
    # the bump landed before the build ran: one commit, then the rebuild phase
    assert batch['calls']['apply'] == 1
    assert out['updated'] == 1 and out['rebuilt'] == 1


def test_an_unknown_service_fails_the_batch_before_anything_is_committed(batch):
    sink = RecordingSink()
    with pytest.raises(batch['update'].EstateError):
        batch['update'].perform_many(
            [{'name': 'dozzle', 'version': 'v11.5.0'}, {'name': 'nope'}], sink)
    assert batch['calls']['apply'] == 0


def test_progress_never_goes_backwards_when_phases_chain(batch, monkeypatch):
    def fake_build(repo, entry, name, sink, version=''):
        sink.progress(10)          # a phase that starts low again
        sink.progress(100)
        return {'name': name, 'action': 'rebuild'}

    monkeypatch.setattr(batch['update'], '_perform_build', fake_build)
    sink = RecordingSink()
    batch['update'].perform_many(
        [{'name': 'dozzle', 'version': 'v11.5.0'}, {'name': 'ingest'}], sink)
    assert sink.progress_values == sorted(sink.progress_values)


def test_plans_for_a_selection_come_back_one_row_each(batch, monkeypatch):
    out = batch['update'].plan_many([{'name': 'dozzle'}, {'name': 'nope'}])
    rows = {row['name']: row for row in out['services']}
    assert rows['dozzle']['target'] in ('v11.5.0', '1.23.0')
    assert rows['nope']['supported'] is False and rows['nope']['error']


def test_running_reports_the_job_in_flight(batch):
    update = batch['update']
    update.clear()
    try:
        assert update.running() is None
        with update._jobs_lock:
            update._jobs['abc'] = {'id': 'abc', 'status': 'running', 'name': 'dozzle',
                                   'names': ['dozzle'], 'steps': [], 'output': [],
                                   'started': time.time(), 'progress': 12.0,
                                   'kind': 'batch', 'label': 'commit'}
        found = update.running()
        assert found and found['id'] == 'abc' and found['names'] == ['dozzle']
    finally:
        update.clear()


def test_the_api_refuses_a_second_update_while_one_is_running(client, monkeypatch):
    from estate import update as estupdate

    monkeypatch.setenv('AILOG_ALLOW_ESTATE', 'on')
    estupdate.clear()
    with estupdate._jobs_lock:
        estupdate._jobs['inflight'] = {'id': 'inflight', 'status': 'running',
                                        'name': 'dozzle', 'names': ['dozzle'],
                                        'steps': [], 'output': [], 'started': time.time(),
                                        'progress': 5.0, 'kind': 'batch', 'label': 'commit'}
    try:
        res = client.post('/api/estate/update',
                          json={'items': [{'name': 'dozzle'}], 'confirm': True})
        assert res.status_code == 409
        body = res.get_json()
        assert body['in_flight']['id'] == 'inflight'
        assert body['actions_url'].endswith('/actions')

        other = client.get('/api/estate/in-flight').get_json()
        assert other['running'] is True and other['actions_url'].endswith('/actions')
    finally:
        estupdate.clear()


def test_the_api_takes_items_and_starts_one_batch_job(client, monkeypatch):
    from estate import update as estupdate

    monkeypatch.setenv('AILOG_ALLOW_ESTATE', 'on')
    estupdate.clear()
    started = {}

    def fake_start_many(app, items):
        started['items'] = items
        return {'id': 'job1', 'status': 'running', 'names': [i['name'] for i in items]}

    monkeypatch.setattr(estupdate, 'start_many', fake_start_many)
    monkeypatch.setattr(estupdate, 'running', lambda: None)
    try:
        res = client.post('/api/estate/update', json={
            'items': [{'name': 'dozzle', 'version': 'v11.5.0'},
                      {'name': 'gitea', 'version': '1.23.0'}],
            'confirm': True})
        assert res.status_code == 200
        assert res.get_json()['job']['id'] == 'job1'
        assert [row['name'] for row in started['items']] == ['dozzle', 'gitea']
    finally:
        estupdate.clear()


def test_plan_previews_the_lines_the_commit_would_change(batch):
    """The dialog shows the diff before the click, so the plan must carry one."""
    plan = batch['update'].plan_one(batch['update'].Repo(), 'dozzle')
    assert plan['target'] == 'v11.5.0'

    files = {row['path']: row for row in plan['diff']}
    intent = files['wizard.yaml']['diff']
    assert any(line.startswith('-') and 'v11.4.0' in line for line in intent.splitlines())
    assert any(line.startswith('+') and 'v11.5.0' in line for line in intent.splitlines())

    stack = files['stacks/dozzle/stack.yml']['diff'].splitlines()
    assert any(line.startswith('-') and 'dozzle:v11.4.0' in line for line in stack)
    assert any(line.startswith('+') and 'dozzle:v11.5.0' in line for line in stack)

    # A mirror's JSON entry is rewritten whole, so it is described instead of
    # pretending to be a one-line diff.
    assert files['mirror-images.json']['note']
