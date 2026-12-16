"""Moving one swarm service forward, through the pipeline that already ships it.

The update is four small commits' worth of work - actually one commit touching
three files - and then a wait:

    bump wizard.yaml (version, and the mirror's source tag)
    bump stacks/<name>/stack.yml (one image: line, comments untouched)
    bump mirror-images.json (so mirror.yml copies the new image into zot)
        -> push dev -> wait for mirror.yml (zot has the image)
        -> PR dev -> main -> merge -> wait for ship.yml (build + stack deploy)

Everything the estate needs to stay coherent happens in CI, on the runners that
hold the zot credentials and the manager socket.  AILog's contribution is the
judgement (which tag, which files) and the visibility (steps, progress, the
run's own log).

Build-kind services take a different road to the same place.  Their tag is not a
version anyone can look up - it is `build-<run>`, produced by the release job - so
there is nothing to resolve and nothing to mirror.  What "update" means for them
is "rebuild `apps/<name>` from its source and roll the service onto that build",
so the pipeline writes a build request into the app directory (which is what makes
`build.yml` and `ship.yml` see the app as changed), waits for `build.yml` to build
and smoke test it on `dev`, merges the PR, and lets `ship.yml` build, push and
deploy.  Only afterwards, when the new tag exists, is the pinned `build-<n>` in
wizard.yaml and the stack corrected to it - a stale pin is how a later, unrelated
`docker stack deploy` quietly rolls a service back to an old build.

`release: manual` services are still refused: a hand-pushed version tag has no
source-to-build mapping the estate could follow.
"""

from __future__ import annotations

import calendar
import datetime
import difflib
import json
import threading
import time
import uuid

from . import forge as forge_mod
from . import render, settings, tags
from .git import Conflict, GitError, Repo

# Matched against the run's workflow file name (estate.forge.Forge.workflow_of).
MIRROR_WF = 'mirror.yml'
SHIP_WF = 'ship.yml'
BUILD_WF = 'build.yml'
CI_WF = 'ci.yml'

PULL_TIMEOUT = 180
JOB_TTL = 3600


def _age(stamp: str) -> str:
    """How long ago an ISO timestamp was, or '' when it is not a real one."""
    try:
        when = datetime.datetime.strptime(str(stamp), '%Y-%m-%dT%H:%M:%SZ')
    except (TypeError, ValueError):
        return ''
    if when.year < 2000:            # Gitea's zero value for "has not started"
        return ''
    seconds = int(time.time() - calendar.timegm(when.timetuple()))
    if seconds < 60:
        return ''
    if seconds < 3600:
        return f'{seconds // 60}m'
    return f'{seconds // 3600}h{(seconds % 3600) // 60:02d}m'


def _runs_note(forge, sha: str) -> str:
    """What is running for this commit, and for how long.

    A wedged runner and a slow build are identical through the status API: both
    are just "pending". The age is the only thing that tells them apart, and it
    is the difference between waiting and restarting act-runner.
    """
    try:
        rows = [r for r in forge.runs(limit=30) if str(r.get('head_sha') or '') == sha]
    except Exception:               # noqa: BLE001 - a note must never fail the run
        return ''
    if not rows:
        return 'no run registered yet'
    bits = []
    for run in rows[:3]:
        state = str(run.get('conclusion') or run.get('status') or '?').lower()
        if state in ('success', 'failure', 'cancelled', 'skipped'):
            continue
        age = _age(run.get('started_at') or '')
        bits.append(f'{forge.workflow_of(run)} {state}' + (f' for {age}' if age else ''))
    return '; '.join(bits)


def _merge(forge, sink, pr: dict, label: str = 'required checks') -> dict:
    """Merge, saying which required check is still running while it waits.

    A protected branch refuses the merge until CI finishes, so this is a wait,
    not a retry: see ``Forge.merge_when_ready``.
    """
    def report(what: str, detail: str, ok=None) -> None:
        sink.step(what or label, ok=ok, detail=detail)
        sink.log(f'{what or label}: {detail}')

    try:
        return forge.merge_when_ready(pr['number'], report=report,
                                      runs=lambda sha: _runs_note(forge, sha))
    except forge_mod.ForgeError as exc:
        # Leave the reason on the step as well as in the error: the job's error
        # field is one message, but the step list is what a person reads first,
        # and "merge PR #99" must not stay unmarked while the run says it failed.
        sink.step('merged', ok=False, detail=str(exc))
        sink.log(f'merge refused: {exc}')
        raise

# Written into apps/<name>/ so the estate's own CI treats the app as changed.
BUILD_MARKER = 'BUILD_REQUEST.json'


class EstateError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# progress sinks
# --------------------------------------------------------------------------

class Sink:
    """Where a run's progress goes: the dialog's own job, or a caller's."""

    def step(self, label: str, ok=None, detail: str = '') -> None: ...
    def log(self, text: str) -> None: ...
    def progress(self, pct: float) -> None: ...


class LinkedSink(Sink):
    """Forwards to plain callables, so updateflow can reuse its own job dict."""

    def __init__(self, step=None, log=None, progress=None):
        self._step = step
        self._log = log
        self._progress = progress

    def step(self, label, ok=None, detail=''):
        if self._step:
            self._step(label, ok, detail)

    def log(self, text):
        if self._log:
            self._log(text)

    def progress(self, pct):
        if self._progress:
            self._progress(pct)


_jobs: dict[str, dict] = {}
_jobs_lock = threading.Lock()


class JobSink(Sink):
    def __init__(self, job_id: str):
        self.job_id = job_id

    def _patch(self, **changes):
        with _jobs_lock:
            job = _jobs.get(self.job_id)
            if job:
                job.update(changes)

    def step(self, label, ok=None, detail=''):
        with _jobs_lock:
            job = _jobs.get(self.job_id)
            if not job:
                return
            last = job['steps'][-1] if job['steps'] else None
            if last and last['label'] == label:
                if detail:
                    last['detail'] = settings.redact(detail)
                if ok is not None:
                    last['ok'] = ok
                job['label'] = label
                return
            job['steps'].append({'label': label, 'ok': ok, 'detail': settings.redact(detail)})
            job['label'] = label

    def log(self, text):
        with _jobs_lock:
            job = _jobs.get(self.job_id)
            if job is None:
                return
            lines = job['output']
            lines.extend(settings.redact(text).splitlines())
            del lines[:-400]                 # keep the tail, not the transcript

    def progress(self, pct):
        self._patch(progress=max(0.0, min(100.0, round(float(pct), 1))))


def job(job_id: str) -> dict | None:
    with _jobs_lock:
        found = _jobs.get(job_id)
        if not found:
            return None
        snapshot = dict(found)
        snapshot['steps'] = [dict(step) for step in found['steps']]
        snapshot['output'] = list(found['output'])
    snapshot['elapsed'] = round(time.time() - snapshot['started'], 1)
    return snapshot


def clear() -> None:
    with _jobs_lock:
        _jobs.clear()


def _prune() -> None:
    cutoff = time.time() - JOB_TTL
    with _jobs_lock:
        for key in [k for k, v in _jobs.items() if v.get('finished') and v['finished'] < cutoff]:
            _jobs.pop(key, None)



# --------------------------------------------------------------------------
# build-kind apps (apps/<name> in the estate repo, built by CI)
# --------------------------------------------------------------------------

def app_dir(name: str) -> str:
    return f'apps/{name}'


def build_spec(repo: Repo, name: str) -> dict:
    """apps/<name>/build.json when the app builds external source, else {}."""
    raw = repo.read(f'{app_dir(name)}/build.json', '')
    if not raw:
        return {}
    try:
        return json.loads(raw) or {}
    except ValueError:
        return {}


def can_rebuild(repo: Repo, name: str) -> bool:
    return bool(build_spec(repo, name) or repo.read(f'{app_dir(name)}/Dockerfile', ''))


def build_source(repo: Repo, name: str) -> str:
    """What a rebuild would compile: an external clone, or apps/<name> itself."""
    spec = build_spec(repo, name)
    if spec.get('source'):
        return f'{spec["source"]}@{spec.get("ref") or "main"}'
    return f'apps/{name} in {settings.owner()}/{settings.name()}'


def build_image(entry: dict) -> str:
    """The image the stack resolves to, with the CI tag left as a placeholder."""
    return render.image_ref(entry, settings.registry())


# --------------------------------------------------------------------------
# planning (read-only, safe to call from a page render)
# --------------------------------------------------------------------------

def _plan_build(repo: Repo, entry: dict, out: dict) -> dict:
    """A build app has no version to resolve: the update is a rebuild."""
    name = entry.get('name') or out['name']
    stack_rel = out['stack']
    out['action'] = 'rebuild'
    out['upstream'] = build_source(repo, name)
    out['supported'] = can_rebuild(repo, name)
    out['target'] = 'the current source'
    out['files'] = [f'{app_dir(name)}/{BUILD_MARKER}', 'wizard.yaml', stack_rel]
    # A build app is always "behind": its image is a snapshot of the source, and
    # the source may have moved since.  Saying up_to_date would be a guess.
    out['up_to_date'] = False
    out['steps'] = [
        f'git reset --hard origin/{settings.work_branch()} in {repo.dir}',
        f'{app_dir(name)}/{BUILD_MARKER}: ask CI to rebuild {out["upstream"]}',
        'git commit + push origin ' + settings.work_branch(),
        f'wait for {BUILD_WF.split("/")[-1]} to build and smoke test the image',
        f'open PR {settings.work_branch()} -> {settings.base_branch()} and merge it',
        f'wait for {SHIP_WF.split("/")[-1]} to build, push and deploy the stack',
        'pin the new build tag in wizard.yaml and the stack',
    ]
    if not out['supported']:
        out['reason'] = (f'{name} has no apps/{name}/Dockerfile or build.json, so there is '
                         f'nothing the estate knows how to build')
    return out


def plan(name: str, version: str = '') -> dict:
    """What an update of ``name`` would do, without touching anything."""
    repo = Repo()
    repo.sync()
    return plan_one(repo, name, version)


def plan_many(items, sync: bool = True) -> dict:
    """Plans for several services from *one* repo sync.

    The fleet dialog opens on a selection, so N services must not cost N
    fetches of the same branch.  Each row is planned independently and a
    failure on one is reported on that row instead of taking the dialog down.
    """
    repo = Repo()
    if sync:
        repo.sync()
    rows = []
    for item in items or []:
        name = str((item or {}).get('name') or '').strip()
        version = str((item or {}).get('version') or '').strip()
        if not name:
            continue
        try:
            rows.append(plan_one(repo, name, version))
        except Exception as exc:                  # noqa: BLE001 - one row, not the dialog
            rows.append({'name': name, 'supported': False,
                         'error': settings.redact(str(exc) or exc.__class__.__name__)})
    return {'mode': settings.mode(), 'enabled': settings.enabled(),
            'dry_run': settings.dry_run(), 'services': rows}


def _unified(before: str, after: str, path: str, context: int = 2) -> str:
    return '\n'.join(difflib.unified_diff(
        before.splitlines(), after.splitlines(),
        fromfile=f'a/{path}', tofile=f'b/{path}', lineterm='', n=context))


def preview_diff(repo: Repo, entry: dict, target: str) -> list[dict]:
    """The lines a bump would rewrite, per file, so the dialog can show them.

    The interesting part of a version bump is two lines in two files, and the
    person clicking Update should see exactly those before they commit to a
    build.  ``render`` already returns the new text instead of writing it, so
    the preview is the same code path the update uses, not a description of it.
    """
    if not target:
        return []
    name = entry.get('name') or ''
    files = []
    try:
        before = repo.read('wizard.yaml')
        after, _ = render.bump_intent(before, name, target)
        text = _unified(before, after, 'wizard.yaml')
        if text:
            files.append({'path': 'wizard.yaml', 'diff': text})
    except Exception:                          # noqa: BLE001 - a preview may fail alone
        pass

    stack_rel = f'stacks/{name}/stack.yml'
    try:
        before = repo.read(stack_rel)
        image = render.image_ref(dict(entry, version=target), settings.registry())
        after, changed = render.bump_image(before, render.service_of(entry), image)
        if changed:
            text = _unified(before, after, stack_rel)
            if text:
                files.append({'path': stack_rel, 'diff': text})
    except Exception:                          # noqa: BLE001
        pass

    if entry.get('kind') == 'mirror' and render.mirror_entry(entry):
        # A new JSON entry is one added block, not a two-line edit, and the
        # shape of that block is decided at run time (perform_many rewrites the
        # whole document).  Say what happens instead of faking a diff.
        files.append({
            'path': 'mirror-images.json',
            'note': f'mirror.yml copies {target} into {settings.registry()} before the PR',
        })
    return files


def plan_one(repo: Repo, name: str, version: str = '') -> dict:
    """The body of :func:`plan`, against an already-synced checkout."""
    text = repo.read('wizard.yaml')
    doc = render.load_intent(text)
    entry = render.find_service(doc, name)
    if entry is None:
        raise EstateError(f'{name} is not in wizard.yaml')

    stack_rel = f'stacks/{name}/stack.yml'
    stack_text = repo.read(stack_rel)
    current = str(entry.get('version') or '')
    kind = entry.get('kind') or ''
    out = {
        'name': name,
        'kind': kind,
        'service': render.service_of(entry),
        'current': current,
        'image': render.image_ref(entry, settings.registry()),
        'upstream': entry.get('source') or '',
        'stack': stack_rel,
        'drift': render.drift(entry, stack_text),
        'mode': settings.mode(),
        'supported': kind in ('mirror', 'image') and bool(entry.get('source')),
        'reason': '',
        'target': '',
        'files': ['wizard.yaml', stack_rel],
        'steps': [],
        'diff': [],
    }
    if kind == 'build' and entry.get('release') != 'manual':
        out = _plan_build(repo, entry, out)
        out['diff'] = [{
            'path': f'{app_dir(name)}/{BUILD_MARKER}',
            'note': 'touched by the commit so build.yml and ship.yml see the app as changed; '
                    'the new build-<n> is pinned back into wizard.yaml after it exists',
        }]
        return out

    if not out['supported']:
        if kind == 'build':
            out['reason'] = (f'{name} is built from source and pinned by hand under a version tag '
                             f'(release: manual) - bump it deliberately rather than by a tag scan')
        else:
            out['reason'] = 'a mirrored service needs an upstream source in wizard.yaml'
        return out

    if version:
        out['target'] = version
    else:
        try:
            newest = tags.newest_tag(entry['source'])
            out['target'] = newest['best']
            out['up_to_date'] = bool(newest['up_to_date'])
            out['candidates'] = newest['candidates']
        except Exception as exc:              # noqa: BLE001 - shown in the dialog
            out['target'] = ''
            out['error'] = f'could not read upstream tags: {exc}'

    # "supported" has to mean "there is a version to move to", not just "this
    # kind is handled": a mirror that tracks `latest` upstream has no version tag
    # to pin, and offering one is how a moving tag gets frozen at a commit sha.
    if not out['target']:
        out['supported'] = False
        out['reason'] = out.get('error') or 'no newer version tag could be resolved'
    if entry.get('kind') == 'mirror' and render.mirror_entry(entry):
        out['files'].append('mirror-images.json')
    out['steps'] = [
        f'git reset --hard origin/{settings.work_branch()} in {repo.dir}',
        f'wizard.yaml: version {current} -> {out["target"] or "?"}',
        f'{stack_rel}: image -> {render.image_ref(dict(entry, version=out["target"] or current), settings.registry())}',
        'git commit + push origin ' + settings.work_branch(),
        f'wait for {MIRROR_WF.split("/")[-1]} to copy the image into {settings.registry()}',
        f'open PR {settings.work_branch()} -> {settings.base_branch()} and merge it',
        f'wait for {SHIP_WF.split("/")[-1]} to deploy the stack (docker stack deploy)',
    ]
    out['diff'] = preview_diff(repo, entry, out['target'])
    return out


# --------------------------------------------------------------------------
# the run
# --------------------------------------------------------------------------

def _watch_run(forge, run: dict, sink: Sink, base: float, span: float,
               cancel=None) -> tuple[bool, str]:
    """Follow one workflow run to its end, tailing the jobs' logs.

    Gitea's run status is coarse (queued/running/success/failure) and the log is
    the only way to say *what* is happening, so both are polled: the log drives
    the text, the job count drives the bar.
    """
    run_id = run.get('id')
    deadline = time.time() + settings.run_wait()
    seen_jobs: dict[int, int] = {}          # job id -> lines already shown
    total_jobs = max(1, len(forge.jobs(run_id)))
    last_status = ''
    while time.time() < deadline:
        if cancel and cancel():
            return False, 'cancelled'
        try:
            current = forge.run(run_id)
        except Exception as exc:              # noqa: BLE001 - a blip is not a failure
            sink.log(f'(could not read run {run_id}: {exc})')
            time.sleep(5)
            continue
        status = (current.get('conclusion') or current.get('status') or '').lower()
        jobs = forge.jobs(run_id)
        total_jobs = max(total_jobs, len(jobs))
        done = sum(1 for j in jobs if (j.get('conclusion') or '').lower() in ('success', 'failure', 'cancelled', 'skipped'))
        for meta in jobs:
            job_id = meta.get('id')
            if not job_id:
                continue
            text = forge.job_log(job_id)
            lines = settings.redact(text).splitlines()
            at = seen_jobs.get(job_id, 0)
            if len(lines) > at:
                for line in lines[at:]:
                    if line.strip():
                        sink.log(line)
                seen_jobs[job_id] = len(lines)
        sink.progress(base + span * min(1.0, done / max(1, total_jobs)))
        if status != last_status:
            last_status = status
            sink.step(f'run {run_id}', detail=status or 'running')
        if status in ('success', 'failure', 'cancelled', 'skipped', 'error'):
            ok = status == 'success'
            sink.step(f'run {run_id}', ok=ok, detail=status)
            return ok, status
        time.sleep(5)
    return False, f'timed out after {settings.run_wait()}s'


def perform(name: str, sink: Sink, version: str = '') -> dict:
    """Do the update. Raises :class:`EstateError` with a reason a person can act on."""
    if not settings.enabled():
        raise EstateError('the estate pipeline is disabled on this server '
                          '(AILOG_ALLOW_ESTATE=off)')

    repo = Repo()
    sink.progress(2)
    sink.step('sync estate repo', detail=f'{settings.owner()}/{settings.name()} @ {settings.work_branch()}')
    head = repo.sync()
    sink.step('sync estate repo', ok=True, detail=f'{(head or "")[:8]}')
    text = repo.read('wizard.yaml')
    entry = render.find_service(render.load_intent(text), name)
    if entry is None:
        raise EstateError(f'{name} is not in wizard.yaml')
    problems = render.validate(entry)
    if problems:
        raise EstateError('; '.join(problems))
    if entry.get('kind') == 'build':
        if entry.get('release') == 'manual':
            raise EstateError(
                f'{name} is built from source and pinned under a version tag by hand '
                f'(release: manual): a tag scan cannot know which build to move to.')
        return _perform_build(repo, entry, name, sink)
    source = entry.get('source') or ''
    if not source:
        raise EstateError(f'{name} has no upstream source in wizard.yaml')

    current = str(entry.get('version') or '')
    sink.progress(8)
    if version:
        target = version
        sink.step('tag pinned by the caller', detail=target)
    else:
        sink.step('newest upstream tag', detail=f'listing {source}')
        newest = tags.newest_tag(source)
        target = newest['best']
        if newest['up_to_date']:
            sink.step('newest upstream tag', ok=True,
                      detail=f'{current} is the newest {newest.get("repo") or source} tag')
            sink.step('already newest', ok=True, detail=current)
            sink.progress(100)
            return {'up_to_date': True, 'current': current, 'name': name}
        sink.step('newest upstream tag', ok=True, detail=f'{current} -> {target}')
    sink.progress(15)

    if settings.dry_run():
        sink.log('(dry run - AILOG_ALLOW_ESTATE is not "on")')
        sink.log(f'would bump {name}: {current} -> {target}')
        sink.log(f'would commit wizard.yaml, stacks/{name}/stack.yml, mirror-images.json')
        sink.log(f'would push {settings.work_branch()}, open a PR to {settings.base_branch()} and merge it')
        sink.progress(100)
        return {'dry_run': True, 'current': current, 'target': target, 'name': name}

    def edit(repo: Repo):
        """Regenerated on every attempt: it is a function of the tree + target."""
        live_text = repo.read('wizard.yaml')
        live_entry = render.find_service(render.load_intent(live_text), name)
        live_version = str((live_entry or {}).get('version') or '')
        if live_version and live_version != current:
            raise Conflict(f'{name} moved to {live_version} on the branch while this update was '
                           f'being prepared (was {current}) - re-plan it')
        if live_version and tags._version_key(live_version) >= tags._version_key(target):
            raise Conflict(f'{name} is already on {live_version} on the branch, which is not '
                           f'behind {target} - re-plan it')
        new_text, new_entry = render.bump_intent(live_text, name, target)
        files = {'wizard.yaml': new_text}

        stack_rel = f'stacks/{name}/stack.yml'
        stack_text = repo.read(stack_rel)
        if stack_text:
            image = render.image_ref(new_entry, settings.registry())
            bumped, changed = render.bump_image(stack_text, render.service_of(new_entry), image)
            if changed:
                files[stack_rel] = bumped
        mirror = render.mirror_entry(new_entry)
        if mirror:
            try:
                doc = json.loads(repo.read('mirror-images.json', '{"mirrors": []}') or '{}')
            except ValueError:
                doc = {'mirrors': []}
            rows = doc.setdefault('mirrors', [])
            for index, row in enumerate(rows):
                if row.get('name') == mirror['name']:
                    rows[index] = mirror
                    break
            else:
                rows.append(mirror)
            files['mirror-images.json'] = json.dumps(doc, indent=2) + '\n'
        for relpath, body in files.items():
            repo.write(relpath, body)
        return new_entry, list(files)

    message = (f'{name}: {current} -> {target}\n\n'
               f'Moved by ailog from the Docker view, for {name!r} only. '
               f'wizard.yaml, the stack image and the mirror entry in one commit so '
               f'mirror.yml and ship.yml see the same version.')
    # One bullet per thing that happened: the step is opened with what it is
    # about and closed with what it did, rather than leaving a dangling line.
    sink.step(f'commit {name} {current} -> {target}')
    result = repo.apply(edit, message)
    if not result['changed']:
        sink.step('nothing to commit', ok=True, detail='the estate already matches')
        sink.progress(100)
        return {'changed': [], 'name': name, 'target': target}
    sink.step(f'commit {name} {current} -> {target}', ok=True,
              detail=', '.join(result['changed']))
    sink.progress(30)

    forge = forge_mod.Forge()
    sha = result['head']

    if 'mirror-images.json' in result['changed']:
        sink.step('mirror into zot', detail=f'waiting for {MIRROR_WF.split("/")[-1]}')
        run = forge.find_run(MIRROR_WF, sha=sha, timeout=PULL_TIMEOUT)
        if run is None:
            raise EstateError(f'{MIRROR_WF.split("/")[-1]} did not start for {sha[:8]} - '
                              f'the push to {settings.work_branch()} may not have triggered CI')
        ok, status = _watch_run(forge, run, sink, base=30, span=25)
        if not ok:
            raise EstateError(f'the mirror run failed ({status}) - zot does not have the image, '
                              f'so the stack would not deploy')
        sink.progress(58)

    title = f'{name}: {current} -> {target}' if target else f'{name}: estate update'
    body = (f'Opened by ailog after an update was requested for `{name}` in the Docker view.\n\n'
            f'- wizard.yaml: `{current}` -> `{target}`\n'
            f'- stacks/{name}/stack.yml: image pinned to the new version\n'
            + ('- mirror-images.json: new image copied into zot by mirror.yml\n'
               if 'mirror-images.json' in result['changed'] else '')
            + f'\nMerging this deploys only the `{name}` stack (ship.yml diffs the merge).')
    pr = forge.create_pr(title, head=settings.work_branch(),
                         base=settings.base_branch(), body=body)
    sink.step('pull request', ok=True, detail=f'#{pr.get("number")} {summary_title(pr)}')
    sink.progress(62)

    merged = _merge(forge, sink, pr)
    sink.step('merged', ok=True, detail=f'PR #{pr["number"]}')
    sink.progress(68)

    run = forge.find_run(SHIP_WF, sha=merged.get('sha') or '', timeout=PULL_TIMEOUT)
    if run is None:
        raise EstateError(f'the merge landed but {SHIP_WF.split("/")[-1]} did not start for '
                          f'{(merged.get("sha") or "")[:8]} - check the run list in Gitea')
    ok, status = _watch_run(forge, run, sink, base=68, span=32)
    if not ok:
        raise EstateError(f'the deploy run failed ({status}) - see the log above')
    sink.progress(100)
    return {'name': name, 'current': current, 'target': target, 'pr': pr['number'],
            'run': run.get('id'), 'sha': merged.get('sha') or ''}


class ScaleSink(Sink):
    """Map a run's own 0-100 progress into a slice of a bigger job.

    A batch runs several of the existing single-service phases back to back;
    without this the bar would fall back to zero every time a new phase began.
    Progress is clamped upward, so the bar never goes backwards.
    """

    def __init__(self, inner: Sink, lo: float, hi: float):
        self.inner = inner
        self.lo = float(lo)
        self.hi = float(hi)
        self.seen = float(lo)

    def step(self, label, ok=None, detail=''):
        self.inner.step(label, ok, detail)

    def log(self, text):
        self.inner.log(text)

    def progress(self, pct):
        span = max(0.0, self.hi - self.lo)
        value = self.lo + span * max(0.0, min(100.0, float(pct))) / 100.0
        self.seen = max(self.seen, value)
        self.inner.progress(self.seen)


def _resolve_bump(repo: Repo, name: str, entry: dict, version: str) -> dict:
    """current -> target for one bump, resolved against the fresh tree."""
    source = entry.get('source') or ''
    if not source:
        raise EstateError(f'{name} has no upstream source in wizard.yaml')
    current = str(entry.get('version') or '')
    if version:
        target = version
    else:
        newest = tags.newest_tag(source)
        target = newest.get('best') or ''
        if not target:
            raise EstateError(f'{name}: no newer version tag could be resolved '
                              f'({newest.get("error") or "no candidates"})')
        if newest.get('up_to_date') or target == current:
            return {'name': name, 'current': current, 'target': current, 'up_to_date': True}
    if target == current:
        return {'name': name, 'current': current, 'target': current, 'up_to_date': True}
    return {'name': name, 'current': current, 'target': target, 'up_to_date': False}


def _prune_registry(sink: Sink) -> dict:
    """Delete the images nothing references any more (the update flow's last step).

    ``registrygc.prune`` is two-sided on purpose: anything pinned in git, used
    by a swarm service or running on a host is never deleted, so running it
    right after a release only removes the version we just moved off.
    """
    from dockermon import registrygc          # local: dockermon imports estate.settings
    sink.step('prune old images', detail='keeping everything still referenced')
    try:
        result = registrygc.prune()
    except Exception as exc:                   # noqa: BLE001 - never fail a good update
        sink.step('prune old images', ok=False, detail=settings.redact(str(exc)))
        return {'error': settings.redact(str(exc))}
    deleted = result.get('deleted') or []
    failed = result.get('failed') or []
    detail = f'{len(deleted)} manifest(s) removed'
    if failed:
        detail += f', {len(failed)} could not be removed'
    sink.step('prune old images', ok=not failed, detail=detail)
    for row in deleted[:20]:
        sink.log(f"pruned {row.get('repo')}:{row.get('tag')} ({str(row.get('digest'))[:19]})")
    return result


def _ship(forge, sink: Sink, head_sha: str, title: str, body: str,
          base: float, span: float) -> dict:
    """PR -> wait for checks -> merge -> wait for ship.yml. Shared by batch runs."""
    pr = forge.create_pr(title, head=settings.work_branch(),
                         base=settings.base_branch(), body=body)
    sink.step('pull request', ok=True, detail=f'#{pr.get("number")} {summary_title(pr)}')
    sink.progress(base)
    merged = _merge(forge, sink, pr)
    sink.step('merged', ok=True, detail=f'PR #{pr["number"]}')
    sink.progress(base + span * 0.12)
    run = forge.find_run(SHIP_WF, sha=merged.get('sha') or '', timeout=PULL_TIMEOUT)
    if run is None:
        raise EstateError(f'the merge landed but {SHIP_WF.split("/")[-1]} did not start for '
                          f'{(merged.get("sha") or "")[:8]} - check the run list in Gitea')
    ok, status = _watch_run(forge, run, sink, base=base + span * 0.12, span=span * 0.88)
    if not ok:
        raise EstateError(f'the deploy run failed ({status}) - see the log above')
    return {'pr': pr, 'merged': merged, 'run': run}


def perform_many(items, sink: Sink) -> dict:
    """Update several services from one click.

    Version bumps all land in **one commit**, so one ``mirror.yml`` run and one
    ``ship.yml`` run deploy the whole batch - which is also why a mixed
    selection (bumps plus rebuilds) is sequenced rather than merged into a
    single commit: a rebuild has to be built and smoke tested on the branch
    before anything can be merged, so it runs after the bumps have shipped.
    """
    if not settings.enabled():
        raise EstateError('the estate pipeline is disabled on this server '
                          '(AILOG_ALLOW_ESTATE=off)')
    items = [row for row in (items or []) if str((row or {}).get('name') or '').strip()]
    if not items:
        raise EstateError('nothing selected')

    repo = Repo()
    sink.progress(2)
    sink.step('sync estate repo',
              detail=f'{settings.owner()}/{settings.name()} @ {settings.work_branch()}')
    head = repo.sync()
    sink.step('sync estate repo', ok=True, detail=f'{(head or "")[:8]}')

    doc = render.load_intent(repo.read('wizard.yaml'))
    bumps, builds, results = [], [], []
    for item in items:
        name = str(item.get('name')).strip()
        version = str(item.get('version') or '').strip()
        entry = render.find_service(doc, name)
        if entry is None:
            raise EstateError(f'{name} is not in wizard.yaml')
        problems = render.validate(entry)
        if problems:
            raise EstateError(f'{name}: ' + '; '.join(problems))
        if (entry.get('kind') or '') == 'build':
            if entry.get('release') == 'manual':
                raise EstateError(f'{name} is built from source and pinned under a version '
                                  f'tag by hand (release: manual) - bump it deliberately')
            builds.append({'name': name, 'version': version})
        else:
            bumps.append(_resolve_bump(repo, name, entry, version))

    if settings.dry_run():
        sink.log('(dry run - AILOG_ALLOW_ESTATE is not "on")')
        for row in bumps:
            sink.log(f"would bump {row['name']}: {row['current']} -> {row['target']}")
            results.append({**row, 'action': 'bump', 'dry_run': True})
        for row in builds:
            sink.log(f"would rebuild {row['name']} from source")
            results.append({'name': row['name'], 'action': 'rebuild', 'dry_run': True})
        sink.progress(100)
        job = {'kind': 'batch', 'items': results, 'dry_run': True,
               'up_to_date': all(r.get('up_to_date') for r in results) if results else False}
        return job

    out = {'kind': 'batch', 'items': results, 'pr': None, 'run': None,
           'sha': '', 'pruned': None}

    # ---- phase 1: every version bump in one commit -------------------------
    changed = []
    if bumps:
        sink.step(f"commit {len(bumps)} service(s)",
                  detail=', '.join(f"{r['name']} {r['current']}->{r['target']}"
                                   for r in bumps))

        def edit(repo: Repo):
            live_text = repo.read('wizard.yaml')
            files = {}
            mirror_doc = None
            for row in bumps:
                live_entry = render.find_service(render.load_intent(live_text), row['name'])
                if live_entry is None:
                    raise Conflict(f"{row['name']} is no longer in wizard.yaml - re-plan it")
                live_version = str(live_entry.get('version') or '')
                if live_version and live_version != row['current']:
                    raise Conflict(f"{row['name']} moved to {live_version} on the branch while "
                                   f"this update was being prepared (was {row['current']}) - re-plan it")
                if live_version and tags._version_key(live_version) >= tags._version_key(row['target']):
                    raise Conflict(f"{row['name']} is already on {live_version} on the branch - "
                                   f"re-plan it")
                live_text, new_entry = render.bump_intent(live_text, row['name'], row['target'])
                files['wizard.yaml'] = live_text

                stack_rel = f"stacks/{row['name']}/stack.yml"
                stack_text = repo.read(stack_rel)
                if stack_text:
                    image = render.image_ref(new_entry, settings.registry())
                    bumped, did = render.bump_image(stack_text, render.service_of(new_entry), image)
                    if did:
                        files[stack_rel] = bumped

                mirror = render.mirror_entry(new_entry)
                if mirror:
                    if mirror_doc is None:
                        try:
                            mirror_doc = json.loads(repo.read('mirror-images.json', '{"mirrors": []}') or '{}')
                        except ValueError:
                            mirror_doc = {'mirrors': []}
                    rows = mirror_doc.setdefault('mirrors', [])
                    for index, existing in enumerate(rows):
                        if existing.get('name') == mirror['name']:
                            rows[index] = mirror
                            break
                    else:
                        rows.append(mirror)
            if mirror_doc is not None:
                files['mirror-images.json'] = json.dumps(mirror_doc, indent=2) + '\n'
            for relpath, body in files.items():
                repo.write(relpath, body)
            return (bumps[0]['name'], list(files))

        lines = '\n'.join(f"{r['name']}: {r['current']} -> {r['target']}" for r in bumps)
        message = (f"estate: update {len(bumps)} service(s)\n\n{lines}\n\n"
                   f"Moved by ailog from the Docker view. wizard.yaml, the stack images and "
                   f"the mirror entries land in one commit so mirror.yml and ship.yml see "
                   f"the same versions.")
        result = repo.apply(edit, message)
        changed = result.get('changed') or []
        if changed:
            sink.step(f"commit {len(bumps)} service(s)", ok=True, detail=', '.join(changed))
        else:
            sink.step('nothing to commit', ok=True, detail='the estate already matches')
        sink.progress(24)
        for row in bumps:
            results.append({**row, 'action': 'bump',
                            'up_to_date': bool(row.get('up_to_date'))})
        out['sha'] = result.get('head') or ''

        if changed:
            forge = forge_mod.Forge()
            sha = result['head']
            if 'mirror-images.json' in changed:
                sink.step('mirror into zot', detail=f'waiting for {MIRROR_WF.split("/")[-1]}')
                run = forge.find_run(MIRROR_WF, sha=sha, timeout=PULL_TIMEOUT)
                if run is None:
                    raise EstateError(f'{MIRROR_WF.split("/")[-1]} did not start for {sha[:8]} - '
                                      f'the push to {settings.work_branch()} may not have triggered CI')
                ok, status = _watch_run(forge, run, sink, base=24, span=14)
                if not ok:
                    raise EstateError(f'the mirror run failed ({status}) - zot does not have '
                                      f'all the images, so the stacks would not deploy')
            sink.progress(40)

            title = (f"estate: update {len(bumps)} service(s)" if len(bumps) > 1
                     else f"{bumps[0]['name']}: {bumps[0]['current']} -> {bumps[0]['target']}")
            table = '\n'.join(f"| `{r['name']}` | `{r['current']}` | `{r['target']}` |" for r in bumps)
            body = ("Opened by ailog after an update was requested from the Fleet panel.\n\n"
                    "| service | from | to |\n| --- | --- | --- |\n" + table +
                    "\n\nMerging this makes ship.yml build, mirror and deploy only the stacks "
                    "whose files changed in this commit.")
            shipped = _ship(forge, sink, sha, title, body, base=40, span=45)
            out['pr'] = (shipped['pr'] or {}).get('number')
            out['pr_url'] = (shipped['pr'] or {}).get('html_url')
            out['run'] = (shipped['run'] or {}).get('id')
            out['run_url'] = (shipped['run'] or {}).get('html_url')
            out['sha'] = shipped['merged'].get('sha') or sha
            for row in results:
                row['pr'] = out['pr']
                row['run'] = out['run']

    # ---- phase 2: rebuilds, one at a time (each is its own build gate) -----
    if builds:
        sink.step(f"rebuild {len(builds)} app(s)",
                  detail=', '.join(row['name'] for row in builds))
        for index, row in enumerate(builds):
            live_entry = render.find_service(
                render.load_intent(repo.read('wizard.yaml')), row['name'])
            if live_entry is None:
                raise EstateError(f"{row['name']} is no longer in wizard.yaml")
            sink.step(f"rebuild {row['name']}")
            part = ScaleSink(sink, 85, 98)
            try:
                built = _perform_build(repo, live_entry, row['name'], part)
            except EstateError as exc:
                build_row = next((r for r in results if r['name'] == row['name']), None)
                if build_row is None:
                    results.append({'name': row['name'], 'action': 'rebuild',
                                    'error': settings.redact(str(exc))})
                else:
                    build_row['error'] = settings.redact(str(exc))
                raise
            results.append({**built, 'action': 'rebuild'})

    # ---- phase 3: reclaim the images we just moved off ---------------------
    out['pruned'] = _prune_registry(sink)
    out['up_to_date'] = (not builds and not changed and bool(results)
                         and all(row.get('up_to_date') for row in results))
    out['updated'] = sum(1 for row in results if row.get('action') == 'bump'
                         and not row.get('up_to_date'))
    out['rebuilt'] = sum(1 for row in results if row.get('action') == 'rebuild')
    sink.progress(100)
    return out


def _perform_build(repo: Repo, entry: dict, name: str, sink: Sink, version: str = '') -> dict:
    """Rebuild apps/<name> through CI, then pin the tag CI produced.

    Three CI runs' worth of work, and every one of them is a gate: `build.yml`
    compiles and smoke tests on the branch, `ship.yml` builds, pushes and deploys
    the stack, and the pin commit afterwards makes the estate's recorded version
    agree with what is actually running.
    """
    app = app_dir(name)
    if not can_rebuild(repo, name):
        raise EstateError(f'{name} has no {app}/Dockerfile or build.json, so there is nothing '
                          f'the estate knows how to build')
    spec = build_spec(repo, name)
    current = str(entry.get('version') or '')
    source = build_source(repo, name)
    sink.progress(8)
    sink.step('rebuild from source', detail=source)

    if settings.dry_run():
        sink.step('rebuild from source', ok=True, detail='(dry run)')
        sink.log('(dry run - AILOG_ALLOW_ESTATE is not "on")')
        sink.log(f'would write {app}/{BUILD_MARKER} asking CI to rebuild {source}')
        sink.log(f'would push {settings.work_branch()}, wait for {BUILD_WF}, open a PR to '
                 f'{settings.base_branch()}, merge it and wait for {SHIP_WF}')
        sink.log('would then pin the build tag CI produced in wizard.yaml and the stack')
        sink.progress(100)
        return {'dry_run': True, 'name': name, 'action': 'rebuild', 'current': current}

    requested = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    payload = {
        'requested_at': requested,
        'requested_by': 'ailog (update from the Docker view)',
        'app': name,
        'source': spec.get('source') or f'apps/{name}',
        'ref': spec.get('ref') or '',
        'replaces': current or '',
    }

    def edit(repo: Repo):
        """Regenerated on every lost race: same request, current tree."""
        live_entry = render.find_service(render.load_intent(repo.read('wizard.yaml')), name)
        if live_entry is None:
            raise Conflict(f'{name} is no longer in wizard.yaml - re-plan it')
        relpath = f'{app}/{BUILD_MARKER}'
        body = json.dumps(payload, indent=2) + chr(10)
        repo.write(relpath, body)
        return live_entry, [relpath]

    message = (f'{name}: rebuild from source\n\n'
               f'Requested by ailog from the Docker view. {BUILD_WF} builds and smoke tests it '
               f'on this branch; merging builds, pushes and deploys it.')
    sink.step(f'rebuild {name}')
    result = repo.apply(edit, message)
    if not result['changed']:
        sink.step(f'rebuild {name}', ok=True, detail='a request was already on the branch')
    else:
        sink.step(f'rebuild {name}', ok=True, detail=', '.join(result['changed']))
    sink.progress(18)

    forge = forge_mod.Forge()
    sha = result['head']

    # The gate: if it does not compile and pass its smoke test on the branch,
    # merging it would deploy an image nobody has run.
    sink.step(f'wait for {BUILD_WF}')
    run = forge.find_run(BUILD_WF, sha=sha, timeout=PULL_TIMEOUT)
    if run is None:
        raise EstateError(f'{BUILD_WF} did not start for {sha[:8]} - the push to '
                          f'{settings.work_branch()} may not have triggered CI')
    ok, status = _watch_run(forge, run, sink, base=18, span=30)
    if not ok:
        raise EstateError(f'the build failed on {settings.work_branch()} ({status}) - nothing was '
                          f'merged, so the running service is untouched')
    sink.progress(50)

    title = f'{name}: rebuild from source'
    body = (f'Opened by ailog after an update was requested for `{name}` in the Docker view.\n\n'
            f'- {app}/{BUILD_MARKER}: rebuild request\n'
            f'- source: `{source}`\n'
            f'- built and smoke tested by {BUILD_WF} on {settings.work_branch()}\n\n'
            f'Merging this makes {SHIP_WF} build the image, push it to the registry and deploy '
            f'only the `{name}` stack with the tag it just built.')
    pr = forge.create_pr(title, head=settings.work_branch(),
                         base=settings.base_branch(), body=body)
    sink.step('pull request', ok=True, detail=f'#{pr.get("number")} {summary_title(pr)}')
    sink.progress(54)

    merged = _merge(forge, sink, pr)
    sink.step('merged', ok=True, detail=f'PR #{pr["number"]}')
    sink.progress(58)

    ship = forge.find_run(SHIP_WF, sha=merged.get('sha') or '', timeout=PULL_TIMEOUT)
    if ship is None:
        raise EstateError(f'the merge landed but {SHIP_WF} did not start for '
                          f'{(merged.get("sha") or "")[:8]} - check the run list in Gitea')
    ok, status = _watch_run(forge, ship, sink, base=58, span=30)
    if not ok:
        raise EstateError(f'the release run failed ({status}) - see the log above')

    # The deploy used the tag this run produced.  The pin in git still names the
    # previous build, and a pin is what any later stack deploy falls back to, so
    # leaving it would make the next unrelated deploy roll this service back.
    tag = f'build-{ship.get("run_number") or ""}'.rstrip('-')
    result_out = {'name': name, 'action': 'rebuild', 'current': current,
                  'pr': pr.get('number'), 'run': ship.get('id'),
                  'sha': merged.get('sha') or '', 'tag': tag}
    if not ship.get('run_number'):
        sink.step('pin the build tag', ok=False, detail='the run did not report its number')
        sink.progress(100)
        return result_out
    pinned = _pin_build(repo, name, tag, sink)
    result_out['pinned'] = pinned
    sink.progress(100)
    return result_out


def _pin_build(repo: Repo, name: str, tag: str, sink: Sink) -> bool:
    """Point wizard.yaml and the stack at the build that just shipped."""
    sink.step('pin the build tag', detail=tag)

    def edit(repo: Repo):
        live_text = repo.read('wizard.yaml')
        live_entry = render.find_service(render.load_intent(live_text), name)
        if live_entry is None:
            raise Conflict(f'{name} is no longer in wizard.yaml')
        live_version = str(live_entry.get('version') or '')
        if live_version == tag:
            return live_entry, {}
        new_text, new_entry = render.bump_intent(live_text, name, tag)
        files = {'wizard.yaml': new_text}
        stack_rel = f'stacks/{name}/stack.yml'
        stack_text = repo.read(stack_rel)
        if stack_text:
            image = build_image(new_entry)
            bumped, changed = render.bump_image(stack_text, render.service_of(new_entry), image)
            if changed:
                files[stack_rel] = bumped
        for relpath, text in files.items():
            repo.write(relpath, text)
        return new_entry, list(files)

    try:
        result = repo.apply(edit, f'{name}: pin {tag}\n\n'
                                 f'The tag {SHIP_WF} built and deployed, recorded in git so a '
                                 f'later stack deploy does not fall back to the previous build.')
        if not result['changed']:
            sink.step('pin the build tag', ok=True, detail=f'{tag} was already pinned')
            return True
        sink.step('pin the build tag', ok=True, detail=', '.join(result['changed']))
    except (Conflict, GitError) as exc:
        # The service is already updated; a stale pin is a follow-up, not a
        # failure of the update the person asked for.
        sink.step('pin the build tag', ok=False, detail=str(exc)[:200])
        return False

    forge = forge_mod.Forge()
    pr = forge.create_pr(f'{name}: pin {tag}', head=settings.work_branch(),
                         base=settings.base_branch(),
                         body=f'The build tag {SHIP_WF} produced for `{name}`, pinned in '
                              f'wizard.yaml and the stack so a later deploy cannot fall back '
                              f'to the previous build.')
    sink.step('pin pull request', ok=True, detail=f'#{pr.get("number")} {summary_title(pr)}')
    merged = _merge(forge, sink, pr)
    sink.step('pin merged', ok=True, detail=f'PR #{pr["number"]}')
    run = forge.find_run(SHIP_WF, sha=merged.get('sha') or '', timeout=PULL_TIMEOUT)
    if run is not None:
        ok, status = _watch_run(forge, run, sink, base=94, span=6)
        if not ok:
            sink.step('pin deploy', ok=False, detail=status)
    return True


def summary_title(pr: dict) -> str:
    return str(pr.get('title') or pr.get('html_url') or '')[:120]


# --------------------------------------------------------------------------
# background jobs (the dialog polls these)
# --------------------------------------------------------------------------

def _worker(app, job_id: str, runner) -> None:
    sink = JobSink(job_id)
    try:
        if app is not None:
            with app.app_context():
                result = runner(sink)
        else:
            result = runner(sink)
        with _jobs_lock:
            job = _jobs.get(job_id)
            if job is not None:
                job['result'] = result
                job['status'] = 'done'
                job['error'] = '' if result.get('up_to_date') is not True else 'already newest'
    except Exception as exc:                      # noqa: BLE001 - shown in the dialog
        with _jobs_lock:
            job = _jobs.get(job_id)
            if job is not None:
                job['status'] = 'error'
                job['error'] = settings.redact(str(exc) or exc.__class__.__name__)
    finally:
        with _jobs_lock:
            job = _jobs.get(job_id)
            if job is not None:
                job['finished'] = time.time()
                job['label'] = job.get('label') or 'finished'


def running() -> dict | None:
    """The job in flight, if any.

    The pipeline is serial: two merges racing on one branch is how a bump gets
    lost, so the UI is told to wait rather than queueing a second run.
    """
    now = time.time()
    with _jobs_lock:
        for found in _jobs.values():
            if found.get('status') == 'running':
                snapshot = dict(found)
                snapshot['steps'] = [dict(step) for step in found['steps']]
                snapshot['output'] = list(found['output'])
                snapshot['elapsed'] = round(now - snapshot['started'], 1)
                return snapshot
    return None


def _new_job(kind: str, label: str, names: list[str]) -> str:
    _prune()
    job_id = uuid.uuid4().hex[:12]
    with _jobs_lock:
        _jobs[job_id] = {
            'id': job_id,
            'kind': kind,
            'name': names[0] if len(names) == 1 else f'{len(names)} services',
            'names': list(names),
            'status': 'running',
            'label': label,
            'progress': 0.0,
            'steps': [],
            'output': [],
            'result': None,
            'error': '',
            'started': time.time(),
            'finished': 0.0,
        }
    return job_id


def start(app, name: str, version: str = '') -> dict:
    if not settings.enabled():
        raise EstateError('the estate pipeline is disabled on this server '
                          '(AILOG_ALLOW_ESTATE=off)')
    job_id = _new_job('estate', 'queued', [name])
    threading.Thread(target=_worker, args=(app, job_id, lambda sink: perform(name, sink, version)),
                     name=f'estate-{job_id}', daemon=True).start()
    return job(job_id)


def start_many(app, items) -> dict:
    """Start one batch job for several services. Caller checks ``running()``."""
    rows = [row for row in (items or []) if str((row or {}).get('name') or '').strip()]
    if not rows:
        raise EstateError('nothing selected')
    if not settings.enabled():
        raise EstateError('the estate pipeline is disabled on this server '
                          '(AILOG_ALLOW_ESTATE=off)')
    names = [str(row.get('name')).strip() for row in rows]
    job_id = _new_job('batch', 'queued', names)
    threading.Thread(target=_worker, args=(app, job_id, lambda sink: perform_many(rows, sink)),
                     name=f'estate-{job_id}', daemon=True).start()
    return job(job_id)


__all__ = ['EstateError', 'Conflict', 'GitError', 'LinkedSink', 'JobSink', 'ScaleSink',
           'Sink', 'perform', 'perform_many', 'plan', 'plan_many', 'plan_one',
           'start', 'start_many', 'running', 'job', 'clear', 'MIRROR_WF', 'SHIP_WF']
