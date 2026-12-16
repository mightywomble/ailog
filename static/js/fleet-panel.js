// The fleet: everything running on the cluster, and the one button that moves
// the parts of it the estate knows how to move.
//
// Two data sources, joined by the server (dockermon/fleet.py):
//   * /api/docker/fleet-panel - services with live CPU/RAM/net, fifteen minutes
//     of sparkline per service, and the estate's opinion of what needs updating
//   * /api/estate/* - the plan for a selection, the job that carries it out
//
// The panel polls every 10s. That is the same cache the Docker page reads
// (AILOG_DOCKER_SWARM_TTL), so a poll costs one manager call, not a fan-out.
//
// Selection is deliberately narrow: only a service the estate can actually move
// gets a checkbox. A row that is visible but unselectable (a standalone
// container, a service the estate does not manage, a hand-pinned build) says
// why in its detail pane instead of offering a click that would fail.
//
// The dialog is the visible half of a pipeline: a version bump is a commit, a
// CI run, a pull request and a merge, and the only honest progress indicator for
// that is a list of steps with the run's own log underneath.

(function () {
    const el = (id) => document.getElementById(id);
    const esc = (value) => String(value == null ? '' : value)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');

    const POLL_MS = 10000;
    const JOB_POLL_MS = 1500;
    // The sampler runs every 15s and keeps an hour; fifteen minutes is the last
    // 60 points. A sparkline that promised more history than the panel refreshes
    // at would be decoration.
    const SPARK_POINTS = 60;

    const state = {
        payload: null,
        filter: 'all',
        picked: new Set(),
        open: new Set(),
        versions: {},          // service name -> chosen version ('' = the plan's latest)
        loading: false,
        error: '',
        stamp: '',
        timer: null,
    };

    const modal = {
        open: false,
        names: [],
        plans: [],             // rows from /api/estate/plan
        active: '',
        jobId: '',
        job: null,
        jobTimer: null,
        startedAt: 0,
        busy: null,            // in-flight job when a 409 came back
        actionsUrl: '',
        finished: false,
        autoscroll: true,
        status: '',
        tone: '',
    };

    // ------------------------------------------------------------- formatting
    const num = (value) => {
        const n = Number(value);
        return Number.isFinite(n) ? n : 0;
    };

    const fmtBytes = (value) => {
        const n = num(value);
        if (!n) return '0 B';
        const units = ['B', 'kB', 'MB', 'GB', 'TB'];
        let i = 0;
        let v = n;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
        return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
    };

    const fmtRate = (value) => `${fmtBytes(num(value))}/s`;

    const fmtPct = (value) => {
        const n = num(value);
        if (!n) return '0%';
        return `${n < 10 ? n.toFixed(1) : Math.round(n)}%`;
    };

    const fmtAgo = (seconds) => {
        const s = Math.max(0, Math.round(num(seconds)));
        if (s < 60) return `${s}s`;
        const m = Math.floor(s / 60);
        if (m < 60) return `${m}m ${s % 60}s`;
        return `${Math.floor(m / 60)}h ${m % 60}m`;
    };

    const clock = () => new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

    // ------------------------------------------------------------------ spark
    // A service's CPU and memory over the window the panel can honestly claim.
    // Drawn from the server's ring buffer, so a reload does not erase it.
    const sparkSvg = (series, max) => {
        const values = (series || []).slice(-SPARK_POINTS).map(num);
        if (values.length < 2) return '';
        const top = Math.max(num(max) || 0, ...values, 1);
        const step = 100 / (values.length - 1);
        const points = values
            .map((v, i) => `${(i * step).toFixed(2)},${(28 - (v / top) * 26).toFixed(2)}`)
            .join(' ');
        return points;
    };

    const renderSpark = (spark) => {
        const cpu = sparkSvg(spark && spark.cpu);
        const mem = sparkSvg(spark && spark.mem_used);
        if (!cpu && !mem) return '';
        return `<svg class="fleet-spark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
            ${mem ? `<polyline class="sp-mem" points="${mem}"/>` : ''}
            ${cpu ? `<polyline class="sp-cpu" points="${cpu}"/>` : ''}
        </svg>`;
    };

    // ------------------------------------------------------------------- rows
    const selectable = (row) => Boolean(row.managed && row.supported && row.primary);

    const why = (row) => {
        if (!row.managed) return 'not in the estate (wizard.yaml), so there is nothing to bump';
        if (!row.primary) return 'rides along with the estate service in this stack';
        if (row.action === 'rebuild' && !row.supported) return row.reason || 'the estate has no source to rebuild';
        if (!row.supported) return row.reason || row.plan_error || 'the estate cannot move this service';
        return '';
    };

    const stateChip = (row) => {
        // "unmanaged" first: a service the estate does not own has no version to
        // be behind on, so "checking" would promise an answer that never comes.
        if (!row.managed || !row.primary) return '<span class="fleet-pill">unmanaged</span>';
        if (row.plan_error) {
            return `<span class="fleet-pill is-bad" title="${esc(row.plan_error)}">scan failed</span>`;
        }
        if (row.needs_update === true) return '<span class="fleet-pill is-warn">update</span>';
        if (row.needs_update === null) return '<span class="fleet-pill">checking</span>';
        if (row.needs_update === false) return '<span class="fleet-pill is-ok">current</span>';
        if (!row.supported) return '<span class="fleet-pill">by hand</span>';
        return '<span class="fleet-pill">—</span>';
    };

    const actionChip = (row) => {
        if (!row.managed || !row.primary) return '';
        if (row.action === 'rebuild') return '<span class="fleet-pill">rebuild</span>';
        if (row.action === 'bump') return '';
        return '';
    };

    const rowDetail = (row) => {
        const facts = [];
        if (row.image) facts.push(['image', row.image]);
        if (row.estate_image && row.estate_image !== row.image) facts.push(['estate image', row.estate_image]);
        if (row.kind) facts.push(['kind', `${row.kind}${row.release ? ` · release ${row.release}` : ''}`]);
        if (row.version) facts.push(['pinned', row.version]);
        if (row.target) facts.push(['newest', row.target]);
        if (row.drift) facts.push(['drift', row.drift]);
        if (row.nodes && row.nodes.length) facts.push(['nodes', row.nodes.join(', ')]);
        if (row.running !== row.total) facts.push(['replicas', `${row.running}/${row.total} running`]);
        const reason = why(row);
        if (reason) facts.push(['why not', reason]);
        if (row.plan_error) facts.push(['scan', row.plan_error]);

        const containers = (row.containers || []).slice(0, 8).map((c) => `
            <div class="fleet-ctr">
                <span title="${esc(c.image || '')}">${esc(c.name || c.id || '?')}</span>
                <span>${esc(c.node || '')} · ${fmtPct(c.cpu_percent)} · ${fmtBytes(c.mem_used)}</span>
            </div>`).join('');

        return `
            <dl class="fleet-dl">
                ${facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}
            </dl>
            ${containers ? `<div class="space-y-1">${containers}</div>` : ''}`;
    };

    const renderRow = (row) => {
        const canPick = selectable(row);
        const picked = state.picked.has(row.stack);
        const isOpen = state.open.has(row.key);
        const label = row.stack === '(standalone)'
            ? esc(row.service)
            : `${esc(row.stack)}<span class="fleet-svc">/${esc(row.service)}</span>`;
        const title = canPick ? `Select ${row.stack} to update` : why(row) || row.stack;
        return `
        <article class="fleet-row ${row.needs_update === true ? 'is-needs' : ''} ${picked ? 'is-picked' : ''} ${canPick ? '' : 'is-locked'} ${isOpen ? 'is-open' : ''} ${row.stack === '(standalone)' ? 'is-standalone' : ''}"
                 data-key="${esc(row.key)}" data-stack="${esc(row.stack)}" role="listitem">
            <div class="fleet-row-main">
                <input type="checkbox" class="fleet-pick" data-pick="${esc(row.stack)}"
                       ${canPick ? '' : 'disabled'} ${picked ? 'checked' : ''}
                       title="${esc(title)}" aria-label="${esc(title)}">
                <div class="fleet-row-body">
                    <div class="fleet-row-top">
                        <button type="button" class="fleet-name" data-expand="${esc(row.key)}" title="${esc(row.key)}">
                            <span class="fleet-caret">▶</span>${label}
                        </button>
                        <span class="fleet-tag">${esc(row.image_tag || '—')}</span>
                        ${row.needs_update === true && row.target && row.target !== row.image_tag
                            ? `<span class="fleet-arrow">→ ${esc(row.target)}</span>` : ''}
                    </div>
                    <div class="fleet-metrics">
                        <span>cpu <b>${fmtPct(row.cpu_pct)}</b></span>
                        <span>ram <b>${fmtBytes(row.mem_used)}</b></span>
                        <span>net <b>${fmtRate(row.net_rx)}</b>↓ <b>${fmtRate(row.net_tx)}</b>↑</span>
                        ${stateChip(row)}${actionChip(row)}
                    </div>
                    ${renderSpark((state.payload && state.payload.app_spark || {})[row.stack])}
                </div>
            </div>
            <div class="fleet-detail" ${isOpen ? '' : 'hidden'}>${isOpen ? rowDetail(row) : ''}</div>
        </article>`;
    };

    const visibleRows = () => {
        const rows = (state.payload && state.payload.rows) || [];
        if (state.filter === 'updates') return rows.filter((r) => r.needs_update === true);
        return rows;
    };

    const renderTotals = () => {
        const payload = state.payload || {};
        const totals = payload.totals || {};
        const box = el('fleet-totals');
        if (!box) return;
        if (!totals.nodes_total) {
            box.hidden = true;
            return;
        }
        box.hidden = false;
        box.innerHTML = `
            <div class="fleet-total"><span>nodes</span><b>${num(totals.nodes_online)}/${num(totals.nodes_total)}</b></div>
            <div class="fleet-total"><span>cpu</span><b>${fmtPct(totals.cpu_pct)}</b></div>
            <div class="fleet-total"><span>ram</span><b>${fmtPct(totals.mem_pct)}</b></div>`;
    };

    // Network per node: `docker stats` counts per container, the host counters
    // per node, and only the node figure answers "what is the cluster pulling".
    const renderNodes = () => {
        const box = el('fleet-nodes');
        const fold = el('fleet-nodes-fold');
        const nodes = (state.payload && state.payload.nodes) || [];
        if (fold) fold.hidden = !nodes.length;
        const count = el('fleet-nodes-count');
        if (count) count.textContent = nodes.length ? `${nodes.length}` : '';
        if (!box) return;
        if (!nodes.length) { box.innerHTML = ''; return; }
        box.innerHTML = nodes.map((node) => {
            const metrics = node.metrics || {};
            const off = node.online === false || node.error;
            return `<div class="fleet-node ${off ? 'is-off' : ''}">
                <span class="fleet-node-name" title="${esc(node.error || node.hostname || node.id || '')}">
                    ${esc(node.hostname || node.id || '?')}
                    <em>${esc(node.role || '')}${off ? ' · offline' : ''}</em>
                </span>
                <span class="fleet-node-net">↓${fmtRate(metrics.net_rx_bps)} ↑${fmtRate(metrics.net_tx_bps)}</span>
                <span></span>
                <span class="fleet-node-net">cpu ${fmtPct(metrics.cpu_pct)} · ram ${fmtPct(metrics.mem_pct)}</span>
            </div>`;
        }).join('');
    };

    const renderHeader = () => {
        const payload = state.payload || {};
        const rows = payload.rows || [];
        const needs = rows.filter((r) => r.needs_update === true).length;
        const badge = el('fleet-count');
        if (badge) {
            badge.textContent = String(needs);
            badge.hidden = !needs;
        }
        const sub = el('fleet-sub');
        if (sub) {
            if (state.error && !rows.length) {
                sub.textContent = `the fleet could not be read: ${state.error}`;
            } else if (!payload.success && !rows.length) {
                sub.textContent = `the cluster did not answer: ${payload.error || 'unknown error'}`;
            } else {
                const pending = (payload.plans_pending || []).length;
                const parts = [
                    `${rows.length} service${rows.length === 1 ? '' : 's'}`,
                    needs ? `${needs} need${needs === 1 ? 's' : ''} an update` : 'all current',
                ];
                if (pending) parts.push(`scanning ${pending}…`);
                if (payload.partial) parts.push('partial (a node did not answer)');
                sub.textContent = parts.join(' · ');
            }
        }
        const mode = el('fleet-mode');
        if (mode) {
            const p = state.payload || {};
            const pending = p.estate_error;
            if (pending) {
                mode.hidden = false;
                mode.textContent = 'estate unavailable';
                mode.dataset.tone = 'bad';
                mode.title = pending;
            } else {
                mode.hidden = true;
            }
        }
        renderTotals();
        renderNodes();
    };

    const renderList = () => {
        const list = el('fleet-list');
        if (!list) return;
        if (state.loading && !state.payload) {
            list.innerHTML = '<div class="fleet-empty">Reading the swarm…</div>';
            list.setAttribute('aria-busy', 'true');
            return;
        }
        const payload = state.payload || {};
        if (!payload.success && !(payload.rows || []).length) {
            list.innerHTML = `<div class="fleet-empty is-bad">
                The cluster did not answer${payload.error || state.error
                    ? `: <code>${esc(payload.error || state.error)}</code>` : '.'}
                <div style="margin-top:6px">Check the host list, then press ⟳.</div>
            </div>`;
            list.setAttribute('aria-busy', 'false');
            return;
        }
        const rows = visibleRows();
        if (!rows.length) {
            list.innerHTML = `<div class="fleet-empty">${state.filter === 'updates'
                ? 'Nothing needs updating.'
                : 'No services found on this cluster.'}</div>`;
            list.setAttribute('aria-busy', 'false');
            return;
        }
        list.innerHTML = rows.map(renderRow).join('');
        list.setAttribute('aria-busy', 'false');
    };

    const renderFooter = () => {
        const stamp = el('fleet-stamp');
        if (stamp) stamp.textContent = state.stamp || '—';
        syncSelection();
    };

    // The list is replaced on every poll. Without this, a person halfway through
    // ticking checkboxes loses focus to the body every ten seconds - and a
    // keyboard user loses their place entirely.
    const focusKey = () => {
        const active = document.activeElement;
        if (!active || !active.dataset) return '';
        const attr = active.dataset.pick !== undefined ? 'data-pick'
            : active.dataset.expand !== undefined ? 'data-expand' : '';
        if (!attr) return '';
        const value = active.getAttribute(attr);
        return value ? `[${attr}="${(window.CSS && CSS.escape) ? CSS.escape(value) : value}"]` : '';
    };

    const render = () => {
        const keep = focusKey();
        renderHeader();
        renderList();
        renderFooter();
        if (keep) {
            const node = document.querySelector(`#fleet-list ${keep}`);
            if (node) node.focus({ preventScroll: true });
        }
    };

    // -------------------------------------------------------------- selection
    const updatable = () => ((state.payload && state.payload.rows) || [])
        .filter((row) => selectable(row))
        .map((row) => row.stack);

    const syncSelection = () => {
        // A service that stopped being updatable (a re-scan, a version bump in
        // git) must not stay in the selection: the dialog would plan for it and
        // the plan would refuse.
        const allowed = new Set(updatable());
        let dropped = false;
        for (const name of [...state.picked]) {
            if (!allowed.has(name)) { state.picked.delete(name); dropped = true; }
        }
        if (dropped) renderList();

        const count = state.picked.size;
        const btn = el('fleet-update-btn');
        if (btn) {
            btn.disabled = count === 0;
            btn.textContent = count ? `Update ${count} selected` : 'Update 0 selected';
        }
        const all = el('fleet-select-all');
        if (all) {
            const names = updatable();
            all.disabled = names.length === 0;
            all.checked = names.length > 0 && count === names.length;
            all.indeterminate = count > 0 && count < names.length;
        }
        const label = el('fleet-select-all-label');
        if (label) {
            const n = updatable().length;
            label.textContent = n ? `Select all updatable (${n})` : 'Nothing here can be updated';
        }
    };

    // ------------------------------------------------------------------ fetch
    const load = async (options) => {
        const opts = options || {};
        if (state.loading) return;
        state.loading = true;
        const refresh = el('fleet-refresh');
        if (refresh) refresh.classList.toggle('is-busy', Boolean(opts.force));
        try {
            const res = opts.force
                ? await fetch('/api/docker/fleet-panel/refresh', {
                    method: 'POST', headers: { Accept: 'application/json' } })
                : await fetch('/api/docker/fleet-panel', { headers: { Accept: 'application/json' } });
            const body = await res.json().catch(() => ({}));
            if (!res.ok || body.success === false) {
                // Keep the last good rows on screen: a hiccup must not blank the
                // panel. The subtitle says what went wrong.
                state.error = body.error || `HTTP ${res.status}`;
                if (!state.payload) state.payload = body;
                else state.payload = { ...state.payload, success: state.payload.rows.length > 0 };
            } else {
                state.error = '';
                state.payload = body;
            }
            state.stamp = `updated ${clock()}`;
        } catch (err) {
            state.error = String(err && err.message ? err.message : err);
            if (!state.payload) state.payload = { success: false, rows: [], error: state.error };
        } finally {
            state.loading = false;
            if (refresh) refresh.classList.remove('is-busy');
            render();
        }
    };

    const schedule = () => {
        if (state.timer) clearInterval(state.timer);
        state.timer = setInterval(() => {
            if (document.hidden) return;         // no polls for an unseen page
            load();
        }, POLL_MS);
    };

    // --------------------------------------------------------------- panel in
    // The homepage has three panes; the fleet is the third. It only exists while
    // the dashboard is the visible view, because a log pane needs the width.
    const dashboardVisible = () => {
        const view = el('dashboard-view');
        return Boolean(view) && !view.classList.contains('hidden');
    };

    const isPhone = () => window.matchMedia('(max-width: 640px)').matches;

    const syncColumn = () => {
        const on = dashboardVisible() && !isPhone();
        document.body.classList.toggle('fleet-on', on);
    };

    // The panel's three blocks (head, list, foot) are the same nodes on a phone
    // and on a desktop; only their parent changes. Moving them keeps one poll,
    // one selection and one set of listeners instead of two panels to keep in
    // step.
    const movePanel = (target) => {
        const node = target || el('fleet-mobile-slot');
        if (!node) return;
        ['fleet-head', 'fleet-list', 'fleet-foot'].forEach((cls) => {
            const part = document.querySelector(`#fleet-sidebar .${cls}, #fleet-mobile-slot .${cls}`);
            if (part && part.parentElement !== node) node.appendChild(part);
        });
    };

    const movePanelToSlot = () => movePanel(el('fleet-mobile-slot'));
    const movePanelToAside = () => movePanel(el('fleet-sidebar'));

    window.showFleet = () => {
        if (isPhone()) {
            ['dashboard-view', 'mobile-hosts-view', 'mobile-logs-view', 'logs-view', 'suricata-stats-view']
                .forEach((id) => el(id)?.classList.add('hidden'));
            movePanelToSlot();
            el('mobile-fleet-view')?.classList.remove('hidden');
            document.body.classList.remove('fleet-on');
        } else {
            el('mobile-fleet-view')?.classList.add('hidden');
            syncColumn();
            el('fleet-list')?.scrollTo({ top: 0 });
        }
        load();
    };

    // ----------------------------------------------------------------- events
    const onClick = (event) => {
        const expand = event.target.closest('[data-expand]');
        if (expand) {
            const key = expand.dataset.expand;
            if (state.open.has(key)) state.open.delete(key);
            else state.open.add(key);
            renderList();
            return;
        }
        const filter = event.target.closest('[data-fleet-filter]');
        if (filter) {
            state.filter = filter.dataset.fleetFilter;
            document.querySelectorAll('[data-fleet-filter]').forEach((btn) => {
                btn.setAttribute('aria-pressed', String(btn === filter));
            });
            renderList();
            syncSelection();
        }
    };

    const onPick = (event) => {
        const pick = event.target.closest('[data-pick]');
        if (!pick) return;
        const name = pick.dataset.pick;
        if (pick.checked) state.picked.add(name);
        else state.picked.delete(name);
        pick.closest('.fleet-row')?.classList.toggle('is-picked', pick.checked);
        syncSelection();
    };

    // ---------------------------------------------------------------- dialog
    const modalEl = () => el('fleetUpdateModal');

    const setModalStatus = (text, tone) => {
        modal.status = text || '';
        modal.tone = tone || '';
        const node = el('fleetModalStatus');
        if (!node) return;
        node.textContent = modal.status;
        node.className = `fleet-status ${tone === 'bad' ? 'is-bad' : tone === 'ok' ? 'is-ok' : ''}`;
    };

    const setProgress = (pct, phase) => {
        const fill = el('fleetProgressFill');
        const bar = el('fleetProgress');
        const value = Math.max(0, Math.min(100, num(pct)));
        if (fill) fill.style.width = `${value}%`;
        if (bar) bar.setAttribute('aria-valuenow', String(Math.round(value)));
        if (phase) {
            const label = el('fleetPhase');
            if (label) label.textContent = phase;
        }
    };

    const setBusy = (busy) => {
        modal.busy = busy;
        const box = el('fleetBusy');
        const start = el('fleetModalStart');
        if (!box) return;
        if (!busy) {
            box.hidden = true;
            box.innerHTML = '';
            if (start && !modal.finished) start.disabled = false;
            return;
        }
        const names = (busy.names || []).join(', ');
        box.hidden = false;
        box.innerHTML = `
            <div>
                <strong>An update is already in flight.</strong>
                <div>${esc(busy.label || 'running')} · ${esc(names || 'a service')} · ${fmtAgo(busy.elapsed)} elapsed</div>
            </div>
            <span class="spacer" style="margin-left:auto"></span>
            ${modal.actionsUrl ? `<a href="${esc(modal.actionsUrl)}" target="_blank" rel="noopener">Gitea Actions ↗</a>` : ''}
            <button type="button" id="fleetBusyFollow">Follow it</button>`;
        if (start) start.disabled = true;
        el('fleetBusyFollow')?.addEventListener('click', () => {
            if (!busy.id) return;
            modal.jobId = busy.id;
            modal.busy = null;
            el('fleetBusy').hidden = true;
            setModalStatus('following the run already in flight', '');
            pollJob();
        });
    };

    const planRowHtml = (row) => {
        const name = row.name || '';
        const chosen = state.versions[name] || '';
        const target = row.target || '';
        const current = row.current || '';
        const candidates = row.candidates || [];
        const active = modal.active === name ? 'is-active' : '';
        const bad = (!row.supported && row.reason) || row.error ? 'is-bad' : '';
        const pill = row.error || row.reason && !row.supported
            ? '<span class="fleet-pill is-bad">cannot</span>'
            : row.up_to_date
                ? '<span class="fleet-pill is-ok">current</span>'
                : row.action === 'rebuild'
                    ? '<span class="fleet-pill is-warn">rebuild</span>'
                    : '<span class="fleet-pill is-warn">bump</span>';
        const versionBox = row.supported && row.action !== 'rebuild'
            ? `<div class="fleet-version-pick">
                    <select data-version="${esc(name)}" aria-label="Version for ${esc(name)}">
                        ${target ? `<option value="" ${chosen ? '' : 'selected'}>${esc(target)} (latest)</option>` : ''}
                        ${candidates.filter((tag) => tag !== target).map((tag) =>
                            `<option value="${esc(tag)}" ${chosen === tag ? 'selected' : ''}>${esc(tag)}</option>`).join('')}
                        ${chosen && chosen !== target ? `<option value="${esc(chosen)}" selected>${esc(chosen)}</option>` : ''}
                    </select>
                    <button type="button" class="fleet-latest-btn" data-latest="${esc(name)}"
                            aria-pressed="${chosen ? 'false' : 'true'}"
                            title="Use the newest tag the scan found">latest</button>
               </div>`
            : '';
        const meta = [];
        if (row.image) meta.push(`<span class="fleet-image" title="the image this becomes">${esc(row.image)}</span>`);
        if (row.upstream) meta.push(`<span title="upstream">${esc(row.upstream)}</span>`);
        if (row.stack) meta.push(`<span class="fleet-flag">${esc(row.stack)}</span>`);
        if (row.drift) meta.push(`<span class="fleet-flag" title="${esc(row.drift)}">drift</span>`);
        if (row.reason) meta.push(`<span>${esc(row.reason)}</span>`);
        if (row.error) meta.push(`<span class="vbad">${esc(row.error)}</span>`);
        return `
            <div class="fleet-plan-row ${active} ${bad}" data-plan="${esc(name)}">
                <div class="fleet-plan-top">
                    <button type="button" class="fleet-plan-name" data-plan-focus="${esc(name)}">${esc(name)}</button>
                    <span class="fleet-plan-versions">
                        <span>${esc(current || '?')}</span>${target && target !== current
                            ? `<span class="${row.up_to_date ? 'vbad' : 'vexp'}">→ ${esc(target)}</span>` : ''}
                    </span>
                </div>
                <div class="fleet-plan-meta">${pill}${meta.join('')}</div>
                ${versionBox}
            </div>`;
    };

    const renderPlans = () => {
        const list = el('fleetPlanList');
        if (!list) return;
        if (!modal.plans.length) {
            list.innerHTML = '<div class="fleet-empty">No services in the plan.</div>';
            return;
        }
        // Choosing a version re-plans (the diff has to match the choice), which
        // rebuilds the row - so put the focus back on the select that was used.
        const focused = document.activeElement;
        const keepName = focused && focused.dataset ? focused.dataset.version : '';
        list.innerHTML = modal.plans.map(planRowHtml).join('');
        if (keepName) {
            list.querySelector(`[data-version="${(window.CSS && CSS.escape) ? CSS.escape(keepName) : keepName}"]`)
                ?.focus({ preventScroll: true });
        }
        const active = modal.plans.find((row) => row.name === modal.active) || modal.plans[0];
        renderDiff(active);
        syncStartButton();
    };

    const diffHtml = (files) => {
        if (!files || !files.length) {
            return '<p class="fleet-note">Nothing to change: the estate already matches.</p>';
        }
        return files.map((file) => {
            if (file.note) {
                return `<div class="fleet-diff-path">${esc(file.path)}</div>
                        <p class="fleet-note">${esc(file.note)}</p>`;
            }
            const lines = String(file.diff || '').split('\n').map((line) => {
                const cls = line.startsWith('+++') || line.startsWith('---') ? 'd-file'
                    : line.startsWith('@@') ? 'd-hunk'
                        : line.startsWith('+') ? 'd-add'
                            : line.startsWith('-') ? 'd-del' : '';
                return `<span class="${cls}">${esc(line)}</span>`;
            }).join('\n');
            return `<div class="fleet-diff-path">${esc(file.path)}</div>
                    <pre class="fleet-diff">${lines}</pre>`;
        }).join('');
    };

    const renderDiff = (row) => {
        const body = el('fleetDiffBody');
        const count = el('fleetDiffCount');
        if (!body) return;
        if (!row) {
            body.innerHTML = '<p class="fleet-note">Nothing selected.</p>';
            if (count) count.textContent = '';
            return;
        }
        const files = row.diff || [];
        body.innerHTML = diffHtml(files);
        if (count) {
            const changed = files.filter((file) => file.diff).length;
            count.textContent = changed ? `${changed} file${changed === 1 ? '' : 's'}` : '';
        }
    };

    const syncStartButton = () => {
        const start = el('fleetModalStart');
        if (!start) return;
        if (modal.jobId && !modal.finished) {
            start.disabled = true;
            start.textContent = 'Updating…';
            return;
        }
        if (modal.busy) {
            start.disabled = true;
            start.textContent = 'Update';
            return;
        }
        const ready = modal.plans.filter((row) => row.supported && !row.up_to_date && !row.error);
        start.disabled = ready.length === 0;
        start.textContent = ready.length ? `Update ${ready.length}${ready.length === 1 ? '' : ' services'}` : 'Nothing to update';
    };

    const planItems = () => modal.plans
        .filter((row) => row.supported && !row.error)
        .map((row) => ({ name: row.name, version: state.versions[row.name] || '' }));

    const fetchPlan = async () => {
        const names = modal.names;
        setModalStatus('reading wizard.yaml and the upstream tags…', '');
        setProgress(4, 'planning');
        const items = names.map((name) => ({ name, version: state.versions[name] || '' }));
        try {
            const res = await fetch('/api/estate/plan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                body: JSON.stringify({ items }),
            });
            const body = await res.json().catch(() => ({}));
            if (!res.ok || body.success === false) throw new Error(body.error || `HTTP ${res.status}`);
            modal.plans = body.services || [];
            modal.dryRun = Boolean(body.dry_run);
            if (!modal.active || !modal.plans.some((row) => row.name === modal.active)) {
                modal.active = (modal.plans[0] || {}).name || '';
            }
            const behind = modal.plans.filter((row) => row.supported && !row.up_to_date && !row.error).length;
            setModalStatus(
                `${modal.plans.length} service${modal.plans.length === 1 ? '' : 's'} planned · `
                + `${behind} to move${modal.dryRun ? ' · dry run (AILOG_ALLOW_ESTATE is not "on")' : ''}`,
                behind ? '' : 'ok');
            setProgress(0, 'ready');
            renderPlans();
            // A tile list of what is behind, so "Update all" is an informed click.
            const sub = el('fleetModalSub');
            if (sub) {
                sub.textContent = behind
                    ? `${behind} of ${modal.plans.length} will change, in one commit`
                    : 'everything selected is already current';
            }
        } catch (err) {
            modal.plans = [];
            el('fleetPlanList').innerHTML = `<div class="fleet-empty is-bad">${esc(String(err && err.message ? err.message : err))}</div>`;
            setModalStatus('the plan could not be read', 'bad');
            syncStartButton();
        }
    };

    // ------------------------------------------------------------------- job
    const stopJobPolling = () => {
        if (modal.jobTimer) clearInterval(modal.jobTimer);
        modal.jobTimer = null;
    };

    const renderSteps = (job) => {
        const box = el('fleetSteps');
        if (!box) return;
        const steps = (job.steps || []).slice();
        const running = job.status === 'running';
        const html = steps.map((step, index) => {
            const last = index === steps.length - 1;
            const status = step.ok === true ? 'is-ok' : step.ok === false ? 'is-bad'
                : (last && running ? 'is-run' : '');
            const mark = step.ok === true ? '✓' : step.ok === false ? '✕' : (last && running ? '●' : '·');
            return `<div class="fleet-step ${status}">
                <span class="fs-mark">${mark}</span>
                <span class="fs-label">${esc(step.label)}
                    ${step.detail ? `<span class="fs-detail">${esc(step.detail)}</span>` : ''}
                </span>
            </div>`;
        }).join('');
        box.innerHTML = html || '<div class="fleet-step"><span class="fs-mark">·</span><span class="fs-label">waiting for the first step…</span></div>';
        box.scrollTop = box.scrollHeight;
        const count = el('fleetStepsCount');
        if (count) count.textContent = steps.length ? `${steps.length}` : '';
    };

    const renderLog = (job) => {
        const pre = el('fleetLog');
        if (!pre) return;
        const lines = job.output || [];
        const text = lines.join('\n');
        if (pre.textContent === text) return;
        pre.textContent = text || 'no log yet';
        const count = el('fleetLogCount');
        if (count) count.textContent = lines.length ? `${lines.length}` : '';
        if (modal.autoscroll) pre.scrollTop = pre.scrollHeight;
    };

    const summaryFromResult = (job) => {
        const result = job.result || {};
        if (job.kind === 'batch' && result.items) {
            const moved = result.items.filter((row) => row.action && !row.up_to_date).length;
            const current = result.items.filter((row) => row.up_to_date).length;
            const parts = [];
            if (moved) parts.push(`${moved} moved`);
            if (current) parts.push(`${current} already current`);
            return parts.join(' · ') || 'finished';
        }
        if (result.up_to_date) return 'already current';
        if (result.target) return `${result.current || '?'} → ${result.target}`;
        return job.error || 'finished';
    };

    const onJob = (job) => {
        modal.job = job;
        renderSteps(job);
        renderLog(job);
        setProgress(job.progress, job.label || job.status);
        const elapsed = el('fleetElapsed');
        if (elapsed) elapsed.textContent = job.finished
            ? `took ${fmtAgo((job.finished || 0) - (job.started || 0))}`
            : fmtAgo(job.elapsed);
        if (job.status === 'running') {
            setModalStatus(`${job.label || 'running'} · ${Math.round(num(job.progress))}%`, '');
            return false;
        }
        modal.finished = true;
        stopJobPolling();
        const ok = job.status === 'done';
        setModalStatus(ok ? summaryFromResult(job) : (job.error || 'the update failed'), ok ? 'ok' : 'bad');
        setProgress(ok ? 100 : job.progress, ok ? 'done' : 'failed');
        const again = el('fleetModalAgain');
        if (again) again.hidden = false;
        syncStartButton();
        // The rows on the left ending up "current" is the point of the dialog.
        load({ force: true });
        return true;
    };

    const pollJob = async () => {
        if (!modal.jobId) return;
        const id = modal.jobId;
        stopJobPolling();
        const tick = async () => {
            try {
                const res = await fetch(`/api/estate/jobs/${encodeURIComponent(id)}`,
                    { headers: { Accept: 'application/json' } });
                const body = await res.json().catch(() => ({}));
                if (!res.ok || body.success === false) throw new Error(body.error || `HTTP ${res.status}`);
                const done = onJob(body.job || {});
                if (done) return;
            } catch (err) {
                setModalStatus(`lost the job (${err && err.message ? err.message : err}) - the run continues in Gitea`, 'bad');
                stopJobPolling();
            }
        };
        await tick();
        if (modal.finished) return;
        modal.jobTimer = setInterval(tick, JOB_POLL_MS);
    };

    const startUpdate = async () => {
        const items = planItems().filter((item) => {
            const row = modal.plans.find((r) => r.name === item.name);
            return row && !row.up_to_date;
        });
        if (!items.length) return;
        const start = el('fleetModalStart');
        if (start) start.disabled = true;
        modal.finished = false;
        setModalStatus('starting…', '');
        try {
            const res = await fetch('/api/estate/update', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                body: JSON.stringify({ items, confirm: true }),
            });
            const body = await res.json().catch(() => ({}));
            if (res.status === 409) {
                modal.actionsUrl = body.actions_url || modal.actionsUrl;
                setBusy(body.in_flight || {});
                setModalStatus('an update is already in flight', 'bad');
                return;
            }
            if (!res.ok || body.success === false) {
                throw new Error(body.error || `HTTP ${res.status}`);
            }
            const job = body.job || {};
            modal.jobId = job.id || '';
            modal.startedAt = Date.now();
            const logFold = el('fleetLogFold');
            if (logFold) logFold.open = true;
            const again = el('fleetModalAgain');
            if (again) again.hidden = true;
            onJob(job);
            if (modal.jobId) pollJob();
        } catch (err) {
            setModalStatus(String(err && err.message ? err.message : err), 'bad');
            syncStartButton();
        }
    };

    const openModal = async () => {
        const box = modalEl();
        if (!box) return;
        const names = [...state.picked];
        if (!names.length) return;
        modal.open = true;
        modal.names = names;
        modal.plans = [];
        modal.active = names[0];
        modal.jobId = '';
        modal.job = null;
        modal.finished = false;
        modal.busy = null;
        modal.autoscroll = true;
        stopJobPolling();
        box.classList.remove('hidden');
        const title = el('fleetModalTitle');
        if (title) title.textContent = names.length === 1 ? `Update ${names[0]}` : `Update ${names.length} services`;
        const sub = el('fleetModalSub');
        if (sub) sub.textContent = 'one commit, one pull request, one deploy';
        el('fleetPlanList').innerHTML = '<div class="fleet-empty">Reading the estate…</div>';
        el('fleetSteps').innerHTML = '';
        el('fleetLog').textContent = '';
        el('fleetDiffBody').innerHTML = '<p class="fleet-note">Reading the plan…</p>';
        el('fleetDiffCount').textContent = '';
        el('fleetModalAgain').hidden = true;
        setProgress(0, 'planning');
        setModalStatus('', '');
        setBusy(null);

        // Ask whether something is already running before promising an update:
        // the pipeline is serial, and a second merge would race the first.
        try {
            const res = await fetch('/api/estate/in-flight', { headers: { Accept: 'application/json' } });
            const body = await res.json().catch(() => ({}));
            modal.actionsUrl = body.actions_url || '';
            const link = el('fleetActionsLink');
            if (link && modal.actionsUrl) {
                link.href = modal.actionsUrl;
                link.hidden = false;
            }
            if (body.running && body.job) {
                setBusy(body.job);
                setModalStatus('an update is already in flight', 'bad');
            } else if (body.enabled === false) {
                setModalStatus('the estate pipeline is disabled on this server (AILOG_ALLOW_ESTATE=off)', 'bad');
                const start = el('fleetModalStart');
                if (start) start.disabled = true;
            }
        } catch (_) { /* the panel still plans; the update will refuse if it must */ }

        await fetchPlan();
    };

    const closeModal = () => {
        modal.open = false;
        stopJobPolling();
        modalEl()?.classList.add('hidden');
        // The job keeps running in the background; the panel is the truth.
        load();
    };

    // ------------------------------------------------------------- modal wiring
    const wireModal = () => {
        const planList = el('fleetPlanList');
        planList?.addEventListener('click', async (event) => {
            const focus = event.target.closest('[data-plan-focus]');
            if (focus) {
                modal.active = focus.dataset.planFocus;
                planList.querySelectorAll('[data-plan]').forEach((row) => {
                    row.classList.toggle('is-active', row.dataset.plan === modal.active);
                });
                renderDiff(modal.plans.find((row) => row.name === modal.active));
                return;
            }
            const latest = event.target.closest('[data-latest]');
            if (latest) {
                const name = latest.dataset.latest;
                delete state.versions[name];
                await fetchPlan();
            }
        });
        planList?.addEventListener('change', async (event) => {
            const select = event.target.closest('[data-version]');
            if (!select) return;
            const name = select.dataset.version;
            const value = select.value || '';
            if (value) state.versions[name] = value;
            else delete state.versions[name];
            await fetchPlan();
        });

        el('fleetModalStart')?.addEventListener('click', startUpdate);
        el('fleetModalAgain')?.addEventListener('click', async () => {
            modal.finished = false;
            modal.jobId = '';
            el('fleetModalAgain').hidden = true;
            el('fleetLog').textContent = '';
            el('fleetSteps').innerHTML = '';
            setProgress(0, 'planning');
            await fetchPlan();
        });
        el('fleetModalClose')?.addEventListener('click', closeModal);
        modalEl()?.addEventListener('click', (event) => {
            if (event.target === modalEl()) closeModal();
        });
        document.addEventListener('keydown', (event) => {
            if (event.key === 'Escape' && modal.open) closeModal();
        });
        el('fleetLog')?.addEventListener('scroll', (event) => {
            const pre = event.target;
            modal.autoscroll = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 24;
        });
    };

    // ------------------------------------------------------------------- boot
    const init = () => {
        const aside = el('fleet-sidebar');
        if (!aside) return;

        aside.addEventListener('click', onClick);
        aside.addEventListener('change', onPick);
        el('mobile-fleet-view')?.addEventListener('click', onClick);
        el('mobile-fleet-view')?.addEventListener('change', onPick);

        el('fleet-refresh')?.addEventListener('click', () => load({ force: true }));
        el('fleet-update-btn')?.addEventListener('click', openModal);
        el('fleet-select-all')?.addEventListener('change', (event) => {
            const names = updatable();
            state.picked.clear();
            if (event.target.checked) names.forEach((name) => state.picked.add(name));
            renderList();
            syncSelection();
        });

        // The panel is a dashboard column; the shell hides the dashboard when a
        // host is opened, and the column has to go with it.
        const observer = new MutationObserver(() => {
            syncColumn();
            // Any of the other views becoming visible means the phone's fleet
            // screen is no longer the one being asked for.
            const view = el('mobile-fleet-view');
            if (!view || view.classList.contains('hidden')) return;
            const other = ['dashboard-view', 'mobile-hosts-view', 'mobile-logs-view',
                'logs-view', 'suricata-stats-view'].some((id) => {
                const node = el(id);
                return node && !node.classList.contains('hidden');
            });
            if (other) view.classList.add('hidden');
        });
        ['dashboard-view', 'mobile-hosts-view', 'mobile-logs-view', 'logs-view', 'suricata-stats-view']
            .forEach((id) => {
                const node = el(id);
                if (node) observer.observe(node, { attributes: true, attributeFilter: ['class'] });
            });

        const layout = window.matchMedia('(max-width: 640px)');
        const onLayout = () => {
            if (layout.matches) {
                el('mobile-fleet-view')?.classList.add('hidden');
                movePanelToSlot();
            } else {
                el('mobile-fleet-view')?.classList.add('hidden');
                movePanelToAside();
            }
            syncColumn();
        };
        layout.addEventListener?.('change', onLayout);
        onLayout();

        wireModal();
        syncColumn();
        load();
        schedule();
        // Coming back to the tab after a while: the numbers on screen are old.
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) load();
        });
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
