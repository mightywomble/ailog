"""The fleet panel: what the homepage offers to update, and what it refuses to.

Two things are easy to get wrong here and expensive to get wrong in production:

* offering a checkbox for something the estate cannot move, and
* offering one for a service whose sibling is the thing that actually carries
  the version (``metamcp/postgres`` rides along with ``metamcp/app``).

Both are decided in ``dockermon.fleet.build_rows``, which is a pure join over two
dicts, so they can be pinned without a swarm.  The rest of this file is the page
side: the panel, the dialog and the tab have to exist and have to be wired to the
endpoints that exist.
"""

from __future__ import annotations

import os

from dockermon import fleet

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(ROOT, 'static', 'js')


def _app(name, services, **extra):
    return {'name': name, 'services': services, **extra}


def _service(name, image_tag='v1.0.0', **extra):
    return {
        'name': name,
        'containers': [{'name': f'{name}.1', 'node': 'swarm-worker1',
                        'image': f'zot.safehomelan.com/{name}:{image_tag}',
                        'image_tag': image_tag, 'cpu_percent': 2.0,
                        'mem_used': 1024}],
        'cpu_pct': 2.0, 'mem_used': 1024, 'net_rx': 10, 'net_tx': 20,
        'running_count': 1, 'container_count': 1,
        **extra,
    }


INTENT = {
    'metamcp': {'name': 'metamcp', 'kind': 'mirror', 'version': 'v1.0.0',
                'service': 'app', 'action': 'bump', 'supported': True,
                'image': 'zot.safehomelan.com/metamcp:v1.0.0', 'drift': '',
                'managed': True},
}


def test_only_the_estates_own_service_gets_the_update():
    """A stack is bumped at one service; its siblings are shown, not offered."""
    apps = [_app('metamcp', [_service('app'), _service('postgres')])]
    plan = {'metamcp': {'name': 'metamcp', 'target': 'v1.1.0', 'up_to_date': False,
                        'candidates': ['v1.1.0'], 'steps': [], 'diff': []}}

    rows = fleet.build_rows(apps, INTENT, plan)
    by_service = {row['service']: row for row in rows}

    assert by_service['app']['primary'] is True
    assert by_service['app']['needs_update'] is True
    assert by_service['app']['target'] == 'v1.1.0'

    assert by_service['postgres']['primary'] is False
    assert by_service['postgres']['needs_update'] is None
    assert by_service['postgres']['managed'] is True      # it is in the estate
    assert by_service['postgres']['supported'] is True    # ...but it is not the one


def test_a_standalone_container_is_shown_but_never_selectable():
    apps = [_app('(standalone)', [_service('nginx')])]
    rows = fleet.build_rows(apps, INTENT, {})
    assert len(rows) == 1
    row = rows[0]
    assert row['managed'] is False
    assert row['primary'] is False
    assert row['needs_update'] is None
    assert row['supported'] is False


def test_an_unscanned_service_says_so_instead_of_claiming_it_is_current():
    """``None`` is "the tag scan is still warming" - not "up to date"."""
    apps = [_app('metamcp', [_service('app')])]
    rows = fleet.build_rows(apps, INTENT, {})
    assert rows[0]['needs_update'] is None
    assert rows[0]['managed'] is True


def test_a_failed_scan_is_reported_on_the_row_it_belongs_to():
    apps = [_app('metamcp', [_service('app')])]
    plan = {'metamcp': {'name': 'metamcp', 'supported': True,
                        'error': 'could not read upstream tags: 403'}}
    row = fleet.build_rows(apps, INTENT, plan)[0]
    assert row['plan_error'].startswith('could not read upstream tags')
    # the selection is not offered as "nothing to do" either: it is unknown
    assert row['up_to_date'] is None


def test_rows_put_the_updates_first():
    apps = [_app('quiet', [_service('quiet')]),
            _app('metamcp', [_service('app')])]
    intent = dict(INTENT)
    intent['quiet'] = {'name': 'quiet', 'kind': 'mirror', 'version': 'v1.0.0',
                       'service': 'quiet', 'action': 'bump', 'supported': True,
                       'image': 'zot.safehomelan.com/quiet:v1.0.0',
                       'drift': '', 'managed': True}
    plan = {'metamcp': {'name': 'metamcp', 'target': 'v1.1.0', 'up_to_date': False},
            'quiet': {'name': 'quiet', 'target': 'v1.0.0', 'up_to_date': True}}

    rows = fleet.build_rows(apps, intent, plan)
    assert [row['stack'] for row in rows][0] == 'metamcp'


# --------------------------------------------------------------- the page side

def test_the_homepage_has_the_panel_the_dialog_and_the_tab(client):
    body = client.get('/').data.decode()
    for element_id in ('fleet-pane', 'fleet-list', 'fleet-update-btn', 'fleet-count',
                       'mobile-fleet-view', 'fleet-mobile-slot',
                       'fleetUpdateModal', 'fleetPlanList', 'fleetSteps', 'fleetLog',
                       'fleetDiffBody', 'fleetBusy', 'fleetModalStart'):
        assert f'id="{element_id}"' in body, element_id
    assert 'data-tab="fleet"' in body
    assert '/static/css/fleet-panel.css' in body
    # the module is loaded once, from the single entry point
    assert "import './fleet-panel.js'" in open(os.path.join(STATIC, 'main.js')).read()
    assert "import './netdata-pane.js'" in open(os.path.join(STATIC, 'main.js')).read()


def test_the_removed_panes_are_really_gone(client):
    """Alerts, recent reports and the instance strip have their own homes."""
    body = client.get('/').data.decode()
    assert 'id="overview-cards"' in body
    assert 'id="netdata-sidebar"' in body
    source = open(os.path.join(STATIC, 'overview.js')).read()
    for gone in ('renderAlerts', 'renderReports', 'renderNetdata', 'loadNetdata'):
        assert gone not in source, gone


def test_the_panel_polls_the_join_and_never_touches_docker_itself():
    source = open(os.path.join(STATIC, 'fleet-panel.js')).read()
    assert "fetch('/api/docker/fleet-panel'" in source
    assert "fetch('/api/docker/fleet-panel/refresh'" in source
    assert 'POLL_MS = 10000' in source
    assert 'docker service update' not in source
    assert 'docker stack deploy' not in source


def test_the_dialog_plans_before_it_updates_and_follows_the_job():
    source = open(os.path.join(STATIC, 'fleet-panel.js')).read()
    assert "fetch('/api/estate/plan'" in source
    assert "fetch('/api/estate/update'" in source
    assert 'confirm: true' in source
    assert '/api/estate/jobs/' in source
    assert "fetch('/api/estate/in-flight'" in source
    # a refusal has to be actionable: the run already in flight is a link, not a
    # dead end, and it can be followed from this dialog.
    assert 'res.status === 409' in source
    assert 'fleetBusyFollow' in source
    assert 'actions_url' in source


def test_the_dialog_shows_the_diff_before_the_click():
    source = open(os.path.join(STATIC, 'fleet-panel.js')).read()
    assert 'row.diff' in source
    assert 'd-add' in source and 'd-del' in source


def test_the_shell_knows_the_fleet_view():
    source = open(os.path.join(STATIC, 'shell.js')).read()
    assert "'mobile-fleet-view'" in source
    assert "tab === 'fleet'" in source
    assert 'window.showFleet' in source


def test_the_panel_route_returns_what_the_page_reads(client, monkeypatch):
    """One request per poll, and the page reads exactly these keys."""
    from dockermon import routes as droutes
    from dockermon import swarm as dswarm

    apps = [_app('metamcp', [_service('app')])]
    monkeypatch.setattr(fleet, 'manager_key', lambda: 'swarm1')
    monkeypatch.setattr(droutes, '_transport_for', lambda key: ({'ip': '10.0.0.5'}, 'ssh', None))
    monkeypatch.setattr(droutes, 'host_snapshot', lambda key: {'stats': {'swarm': True}})
    monkeypatch.setattr(dswarm, 'cluster', lambda key, info, **kw: {
        'swarm': True, 'generated': 1234.0, 'apps': apps, 'nodes': [],
        'totals': {'nodes_total': 1, 'nodes_online': 1}, 'partial': False,
        'errors': [], 'master': {},
        'app_spark': {'metamcp': {'cpu': [1.0, 2.0], 'mem_used': [1, 2],
                                  'net_rx': [0, 0], 'net_tx': [0, 0]}},
    })
    monkeypatch.setattr(fleet, 'estate_index', lambda force=False: INTENT)
    monkeypatch.setattr(fleet, 'plans', lambda names: {})
    monkeypatch.setattr(fleet, 'request_plans', lambda names: None)
    monkeypatch.setattr(fleet, 'estate_error', lambda: '')

    body = client.get('/api/docker/fleet-panel').get_json()

    assert body['success'] is True
    assert body['host_key'] == 'swarm1'
    row = body['rows'][0]
    assert row['service'] == 'app'
    assert row['needs_update'] is None          # the tag scan has not answered yet
    assert row['diff'] == []                    # ...so there is nothing to preview
    assert body['app_spark']['metamcp']['cpu'] == [1.0, 2.0]
    assert body['plans_pending'] == ['metamcp']


def test_a_swarm_prefixed_service_name_still_matches_the_estate():
    """The swarm calls it ``patchmon_server``; wizard.yaml calls it ``server``.

    Comparing those two strings directly is how every row came back
    ``primary: false`` - the panel looked right and offered nothing.
    """
    service = _service('patchmon_server')
    apps = [_app('patchmon', [service])]
    intent = {'patchmon': {'name': 'patchmon', 'kind': 'mirror', 'version': '2.1.8',
                           'service': 'server', 'action': 'bump', 'supported': True,
                           'image': 'zot.safehomelan.com/patchmon:2.1.8',
                           'drift': '', 'managed': True}}
    plan = {'patchmon': {'name': 'patchmon', 'target': '2.1.9', 'up_to_date': False}}

    row = fleet.build_rows(apps, intent, plan)[0]
    assert row['primary'] is True
    assert row['needs_update'] is True
    assert row['service'] == 'server'            # what the row displays
    assert row['service_full'] == 'patchmon_server'
    assert row['key'] == 'patchmon/server'


def test_a_digest_pinned_task_shows_its_tag_not_the_digest():
    """``repo:tag@sha256:…`` is how a swarm task reports a digest-pinned image."""
    assert fleet.display_tag({
        'image': 'zot.safehomelan.com/redis:7-alpine@sha256:ec1c2d3',
        'image_tag': 'sha256:ec1c2d3'}) == '7-alpine'
    # nothing to recover: a shortened digest is still an identifier
    short = fleet.display_tag({'image': 'zot.safehomelan.com/x@sha256:' + 'a' * 64,
                               'image_tag': 'sha256:' + 'a' * 64})
    assert short == 'sha256:aaaaaaaa'          # 15 chars: short id, not a wall
    assert fleet.display_tag({'image': 'zot.safehomelan.com/x:1.2.3',
                              'image_tag': '1.2.3'}) == '1.2.3'
