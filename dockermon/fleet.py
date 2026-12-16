"""The Fleet panel: live container stats joined to the estate's update intent.

Two very different data sources meet here:

* ``dockermon.swarm`` already knows what is running where, with CPU/memory/net
  per container and ring-buffer history per app.  That is the left half of a
  row.
* ``estate`` knows what the *estate* wants that stack to be running - the
  version pinned in ``wizard.yaml``, the upstream tags it could move to, and
  whether the pipeline can move it at all.  That is the right half.

Joining them in the browser would mean two polls, two caches and a rule about
which wins.  Joining them here means the panel shows one row per service whose
"needs update" is the estate's own opinion, and whose checkbox is only offered
when an update is actually something the pipeline can do.

The estate side is cached hard (upstream tag scans are network calls) and warmed
in the background, so the panel never blocks on a registry.
"""

from __future__ import annotations

import os
import threading
import time

_lock = threading.Lock()
_estate_cache: dict = {'ts': 0.0, 'rows': {}, 'error': ''}
_plan_cache: dict[str, tuple[float, dict]] = {}
_plan_attempt: dict[str, float] = {}
_warming: set[str] = set()
_warm_thread = None

ESTATE_TTL = 60.0          # wizard.yaml rarely moves; one read per minute
PLAN_TTL = 900.0           # upstream tags move on the order of days
PLAN_RETRY = 120.0         # a failed scan is retried, but not on every poll


_manager = {'ts': 0.0, 'key': '', 'reason': ''}
_probe: dict[str, tuple[float, bool]] = {}
MANAGER_TTL = 600.0
PROBE_TTL = 900.0


def manager_key() -> str:
    """Which host the Fleet panel reads the cluster from.

    It has to be a swarm *manager* (only a manager can answer ``docker node ls``
    and ``docker service ls``), and the panel has no host selected, so it is
    discovered rather than configured: every host is probed once, the answer is
    cached, and ``AILOG_FLEET_HOST`` short-circuits the whole thing.
    """
    from . import endpoints as ep

    override = (os.getenv('AILOG_FLEET_HOST') or '').strip()
    if override:
        return override

    now = time.time()
    with _lock:
        if _manager['key'] and (now - _manager['ts']) < MANAGER_TTL:
            return _manager['key']

    candidates = []
    try:
        from . import swarm as dswarm
        with dswarm._lock:                       # already-known managers first
            for key, (ts, view) in dswarm._cluster_cache.items():
                if view.get('swarm') and (time.time() - ts) < 300:
                    candidates.append(key)
    except Exception:
        pass
    candidates.extend(k for k in ep.all_host_keys() if k not in candidates)

    chosen = ''
    reason = ''
    for key in candidates:
        info = ep.resolve_host(key)
        if not info or not info.get('ip'):
            continue
        with _lock:
            hit = _probe.get(key)
        if hit and (now - hit[0]) < PROBE_TTL:
            is_manager = hit[1]
        else:
            try:
                ok, out = ep.ssh_run(
                    info.get('user') or 'root', info['ip'],
                    "docker info --format '{{.Swarm.LocalNodeState}}|{{.Swarm.ControlAvailable}}' 2>/dev/null",
                    info.get('ssh_key_id'), timeout=8)
                is_manager = bool(ok and 'active|true' in (out or '').lower())
            except Exception:
                is_manager = False
            with _lock:
                _probe[key] = (now, is_manager)
        if is_manager:
            chosen = key
            break
        reason = reason or f'{key} is not a swarm manager'

    if not chosen:
        # No manager reachable: fall back to the first host we can talk to, so
        # the panel still shows that host's containers rather than nothing.
        for key in candidates:
            info = ep.resolve_host(key)
            if info and info.get('ip'):
                chosen = key
                reason = reason or 'no swarm manager reachable'
                break

    with _lock:
        _manager.update({'ts': time.time(), 'key': chosen, 'reason': reason})
    return chosen


def _estate_settings():
    from estate import settings
    return settings


def estate_index(force: bool = False) -> dict:
    """``name -> intent`` for every service in wizard.yaml (cheap, cached)."""
    now = time.time()
    with _lock:
        if not force and _estate_cache['rows'] and (now - _estate_cache['ts']) < ESTATE_TTL:
            return _estate_cache['rows']
    rows: dict[str, dict] = {}
    error = ''
    try:
        from estate import render
        from estate.git import Repo
        from estate import update as estupdate

        settings = _estate_settings()
        repo = Repo()
        if repo.exists():
            try:
                repo.fresh()
            except Exception:
                pass                      # an older tree still answers, just later
            doc = render.load_intent(repo.read('wizard.yaml'))
            for entry in doc.get('services') or []:
                name = entry.get('name') or ''
                if not name:
                    continue
                kind = entry.get('kind') or ''
                stack_rel = f'stacks/{name}/stack.yml'
                try:
                    drift = render.drift(entry, repo.read(stack_rel))
                except Exception:
                    drift = ''
                if kind == 'build' and entry.get('release') != 'manual':
                    supported = estupdate.can_rebuild(repo, name)
                    action = 'rebuild'
                else:
                    supported = kind in ('mirror', 'image') and bool(entry.get('source'))
                    action = 'bump'
                rows[name] = {
                    'name': name,
                    'kind': kind,
                    'release': entry.get('release') or '',
                    'version': entry.get('version') or '',
                    'source': entry.get('source') or '',
                    'image': render.image_ref(entry, settings.registry()),
                    'service': render.service_of(entry),
                    'action': action,
                    'supported': bool(supported),
                    'drift': drift,
                    'managed': True,
                }
        else:
            error = 'no estate checkout yet'
    except Exception as exc:              # noqa: BLE001 - the panel renders without it
        error = str(exc)
    with _lock:
        _estate_cache.update({'ts': time.time(), 'rows': rows, 'error': error})
    return rows


def estate_error() -> str:
    estate_index()
    with _lock:
        return _estate_cache.get('error') or ''


def plans(names) -> dict:
    """Whatever plans are cached, without ever doing network work."""
    now = time.time()
    out = {}
    with _lock:
        for name in names:
            hit = _plan_cache.get(name)
            if hit and (now - hit[0]) < PLAN_TTL:
                out[name] = hit[1]
    return out


def _warm(names) -> None:
    """Scan upstream tags for ``names``, one at a time, in a background thread."""
    global _warm_thread
    with _lock:
        _warming.update(names)
    try:
        from estate import update as estupdate
        from estate.git import Repo

        if estupdate.running():
            return                        # never sync a checkout a job is editing
        repo = Repo()
        try:
            repo.sync()
        except Exception:
            pass
        for name in names:
            try:
                row = estupdate.plan_one(repo, name)
            except Exception as exc:      # noqa: BLE001 - shown on the row
                row = {'name': name, 'supported': False, 'error': str(exc)}
            with _lock:
                _plan_cache[name] = (time.time(), row)
                _plan_attempt[name] = time.time()
    finally:
        with _lock:
            _warming.difference_update(names)
            _warm_thread = None


def request_plans(names) -> None:
    """Queue a background scan for any name we have no fresh plan for."""
    global _warm_thread
    now = time.time()
    wanted = []
    with _lock:
        for name in names:
            hit = _plan_cache.get(name)
            if hit and (now - hit[0]) < PLAN_TTL:
                continue
            if name in _warming:
                continue
            if (now - _plan_attempt.get(name, 0)) < PLAN_RETRY:
                continue
            wanted.append(name)
        if not wanted or _warm_thread is not None:
            return
        _warm_thread = threading.Thread(target=_warm, args=(wanted,),
                                        name='fleet-plans', daemon=True)
        _warm_thread.start()


def display_tag(container: dict) -> str:
    """The version a row can show, from a container's image reference.

    A swarm task deployed by digest reports ``repo:tag@sha256:...``, and cutting
    on the last colon then yields the digest - which is 71 characters of nothing
    a person wants in a 264px column.  The tag in front of the ``@`` is the
    version; when there is none, the digest is shortened to something that still
    identifies the image.
    """
    tag = (container or {}).get('image_tag') or ''
    image = (container or {}).get('image') or ''
    if not tag.startswith('sha256:'):
        return tag
    ref = image.split('@', 1)[0]
    tail = ref.rsplit('/', 1)[-1]
    if ':' in tail:
        return tail.rsplit(':', 1)[1]
    return tag[:15]


def bare_name(stack: str, service: str) -> str:
    """``patchmon_server`` -> ``server``: the swarm prefixes the stack name.

    ``wizard.yaml`` names the service, the swarm names it ``<stack>_<service>``,
    and comparing the two strings directly is how no row was ever selectable.
    """
    service = service or ''
    if stack and stack != '(standalone)' and service.startswith(stack + '_'):
        return service[len(stack) + 1:]
    return service


def build_rows(apps, estate: dict, plan_rows: dict, master: dict | None = None):
    """Join running services with the estate's intent, one row per service."""
    rows = []
    for app in apps or []:
        stack = app.get('name') or '(standalone)'
        intent = estate.get(stack) if stack != '(standalone)' else None
        plan = plan_rows.get(stack) if intent else None
        base = {
            'stack': stack,
            'managed': bool(intent),
            'action': (intent or {}).get('action'),
            'supported': bool((intent or {}).get('supported')),
            'version': (intent or {}).get('version') or '',
            'target': (plan or {}).get('target') or '',
            'candidates': (plan or {}).get('candidates') or [],
            'up_to_date': (plan or {}).get('up_to_date'),
            'plan_error': (plan or {}).get('error') or ((intent or {}).get('error') or ''),
            'reason': (plan or {}).get('reason') or '',
            'files': (plan or {}).get('files') or [],
            'diff': (plan or {}).get('diff') or [],
            'steps': (plan or {}).get('steps') or [],
            'drift': (intent or {}).get('drift') or '',
            'estate_image': (intent or {}).get('image') or '',
            'estate_service': (intent or {}).get('service') or '',
            'kind': (intent or {}).get('kind') or '',
            'release': (intent or {}).get('release') or '',
        }
        for service in app.get('services') or []:
            containers = service.get('containers') or []
            full_name = service.get('name') or ''
            name = bare_name(stack, full_name)
            # Only the estate's own service moves when a stack is bumped; the
            # siblings ride along with the deploy, so they are shown but not
            # offered as separate updates.
            primary = bool(intent) and (not base['estate_service']
                                        or name == base['estate_service']
                                        or full_name == base['estate_service'])
            needs = None
            if base['managed'] and base['supported'] and primary:
                if base['up_to_date'] is None and not base['plan_error']:
                    needs = None            # scan still warming
                else:
                    needs = not bool(base['up_to_date'])
            rows.append({
                'key': f'{stack}/{name}',
                'stack': stack,
                'service': name,
                'service_full': full_name,
                'image': (containers[0].get('image') if containers else '') or '',
                'image_tag': display_tag(containers[0]) if containers else '',
                'running': service.get('running_count') or 0,
                'total': service.get('container_count') or 0,
                'cpu_pct': service.get('cpu_pct') or 0,
                'mem_used': service.get('mem_used') or 0,
                'net_rx': service.get('net_rx') or 0,
                'net_tx': service.get('net_tx') or 0,
                'nodes': sorted({c.get('node') for c in containers if c.get('node')}),
                'containers': containers,
                'primary': primary,
                'needs_update': needs,
                **base,
            })
    rows.sort(key=lambda r: (r['stack'] == '(standalone)',
                             r['needs_update'] is not True,
                             -float(r.get('cpu_pct') or 0),
                             r['key']))
    return rows
