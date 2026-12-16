"""HTTP surface for the estate: what git says, and the one-click update.

Read endpoints are cheap (one clone read, no network) so the UI can render them
on demand.  Anything that writes is a job, because the interesting part is CI and
a request must not sit on a build for ten minutes:

    GET  /api/estate/status                mode, checkout, head
    GET  /api/estate/services              intent + drift per service
    GET  /api/estate/services/<name>       one service, with ?check=1 for upstream
    POST /api/estate/update                start the bump (needs confirm)
    GET  /api/estate/jobs/<id>             steps, progress, log
    GET  /estate                           the page that shows all of it
"""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, render_template, request

from . import render, settings
from . import update as estupdate
from .git import GitError, Repo

estate_bp = Blueprint('estate', __name__)


@estate_bp.get('/estate')
def estate_page():
    """The estate view: intent, drift, and the one click that moves a service."""
    return render_template('estate.html')


def _fail(exc, status: int = 502):
    return jsonify({'success': False, 'error': settings.redact(str(exc))}), status


@estate_bp.get('/api/estate/status')
def api_status():
    repo = Repo()
    out = {
        'success': True,
        'mode': settings.mode(),
        'enabled': settings.enabled(),
        'repo': f'{settings.owner()}/{settings.name()}',
        'branch': settings.work_branch(),
        'base': settings.base_branch(),
        'dir': repo.dir,
        'checkout': repo.exists(),
        'head': '',
        'error': '',
    }
    if repo.exists():
        try:
            out['head'] = repo.fresh()
        except GitError as exc:
            out['error'] = str(exc)
    return jsonify(out)


@estate_bp.get('/api/estate/services')
def api_services():
    repo = Repo()
    if not repo.exists():
        return jsonify({'success': False,
                        'error': 'no estate checkout yet (the first update clones it)',
                        'services': []}), 200
    try:
        repo.fresh()                     # the view must not lag the last release
        text = repo.read('wizard.yaml')
    except (OSError, GitError) as exc:
        return _fail(exc)
    doc = render.load_intent(text)
    rows = []
    for entry in doc.get('services') or []:
        stack_rel = f'stacks/{entry.get("name")}/stack.yml'
        kind = entry.get('kind')
        release = entry.get('release') or ''
        if kind == 'build' and release != 'manual':
            # a build app has no version to resolve; "supported" means the estate
            # knows what source to rebuild (apps/<name>/Dockerfile or build.json)
            supported = estupdate.can_rebuild(repo, entry.get('name') or '')
            source = estupdate.build_source(repo, entry.get('name') or '')
            action = 'rebuild'
        else:
            supported = kind in ('mirror', 'image') and bool(entry.get('source'))
            source = entry.get('source') or ''
            action = 'bump'
        rows.append({
            'name': entry.get('name'),
            'kind': kind,
            'release': release,
            'action': action,
            'version': entry.get('version'),
            'source': source,
            'image': render.image_ref(entry, settings.registry()),
            'url': entry.get('url') or '',
            'drift': render.drift(entry, repo.read(stack_rel)),
            'supported': supported,
        })
    return jsonify({'success': True, 'services': rows, 'head': repo.head(),
                    'mode': settings.mode()})


@estate_bp.get('/api/estate/services/<name>')
def api_service(name):
    try:
        check = (request.args.get('check') or '').lower() in ('1', 'true', 'yes')
        if check:
            return jsonify({'success': True, 'plan': estupdate.plan(name)})
        repo = Repo()
        if not repo.exists():
            return _fail('no estate checkout yet', 404)
        repo.fresh()
        entry = render.find_service(render.load_intent(repo.read('wizard.yaml')), name)
        if entry is None:
            return _fail(f'{name} is not in wizard.yaml', 404)
        return jsonify({'success': True, 'service': entry})
    except Exception as exc:                      # noqa: BLE001 - shown in the UI
        return _fail(exc)


def _in_flight_payload(job) -> dict:
    return {
        'id': job.get('id'),
        'names': job.get('names') or ([job.get('name')] if job.get('name') else []),
        'label': job.get('label') or '',
        'kind': job.get('kind') or 'estate',
        'elapsed': job.get('elapsed') or 0,
        'progress': job.get('progress') or 0,
    }


@estate_bp.get('/api/estate/in-flight')
def api_in_flight():
    """Is an update already running? The Fleet dialog asks before it offers one."""
    job = estupdate.running()
    return jsonify({
        'success': True,
        'running': bool(job),
        'job': _in_flight_payload(job) if job else None,
        'actions_url': settings.actions_url(),
        'mode': settings.mode(),
        'enabled': settings.enabled(),
        'dry_run': settings.dry_run(),
    })


@estate_bp.post('/api/estate/plan')
def api_plan():
    """Plans for a whole selection: versions, candidates, the files it touches."""
    body = request.get_json(silent=True) or {}
    items = body.get('items')
    if not items:
        name = str(body.get('name') or '').strip()
        if not name:
            return _fail('items or name is required', 400)
        items = [{'name': name, 'version': body.get('version') or ''}]
    try:
        return jsonify({'success': True, **estupdate.plan_many(items)})
    except Exception as exc:                      # noqa: BLE001 - shown in the dialog
        return _fail(exc)


@estate_bp.post('/api/estate/update')
def api_update():
    """Start the pipeline: one service, or a whole selection in one commit."""
    body = request.get_json(silent=True) or {}
    items = body.get('items')
    name = str(body.get('name') or '').strip()
    version = str(body.get('version') or '').strip()
    if items is not None:
        items = [{'name': str((row or {}).get('name') or '').strip(),
                  'version': str((row or {}).get('version') or '').strip()}
                 for row in items if str((row or {}).get('name') or '').strip()]
    elif name:
        items = [{'name': name, 'version': version}]
    else:
        return _fail('a service name (or items) is required', 400)
    if not items:
        return _fail('nothing to update', 400)
    if not body.get('confirm'):
        return _fail('confirmation is required: the dialog must show the plan first', 400)
    if not settings.enabled():
        return _fail('the estate pipeline is disabled on this server (AILOG_ALLOW_ESTATE=off)', 403)

    # One run at a time: a second merge racing the first is how a bump is lost.
    busy = estupdate.running()
    if busy:
        payload = {
            'success': False,
            'error': 'an update is already in flight',
            'in_flight': _in_flight_payload(busy),
            'actions_url': settings.actions_url(),
        }
        return jsonify(payload), 409

    try:
        app = current_app._get_current_object()
        started = (estupdate.start_many(app, items) if len(items) > 1 or body.get('items') is not None
                   else estupdate.start(app, items[0]['name'], items[0]['version']))
    except Exception as exc:                      # noqa: BLE001 - shown in the UI
        return _fail(exc)
    return jsonify({'success': True, 'job': started})


@estate_bp.get('/api/estate/jobs/<job_id>')
def api_job(job_id):
    found = estupdate.job(job_id)
    if not found:
        return _fail(f'unknown estate job {job_id}', 404)
    return jsonify({'success': True, 'job': found})
