// Netdata, in the dashboard's right-hand column.
//
// The question this pane answers is "which machine is behaving unusually?", and
// it answers it without SSH: one GET to /api/netdata/fleet covers every node
// with CPU, RAM, disk, load and Netdata's own ML anomaly rate, plus a sparkline
// of each from the last two minutes. The drill-down (capacity, streaming,
// alerts per node) stays on /netdata, which is one click away in the header.
//
// It polls every fifteen seconds: Netdata recomputes the anomaly rate on a
// minute roll, so a faster poll would repaint the same number.
//
// The column only exists while the dashboard is the visible view - a log pane
// needs the width back - which is what `body.nd-on` is for.

(function () {
    const el = (id) => document.getElementById(id);
    const esc = (value) => String(value == null ? '' : value)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');

    const POLL_MS = 15000;
    const SPARK_POINTS = 30;

    const state = {
        nodes: [],
        quality: {},
        available: true,
        error: '',
        stamp: '',
        timer: null,
        busy: false,
    };

    const num = (value) => {
        const n = Number(value);
        return Number.isFinite(n) ? n : 0;
    };

    const fmtPct = (value) => {
        const n = Number(value);
        if (!Number.isFinite(n)) return '–';
        return `${n < 10 ? n.toFixed(1) : Math.round(n)}%`;
    };

    const clock = () => new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

    const isPhone = () => window.matchMedia('(max-width: 640px)').matches;

    const dashboardVisible = () => {
        const view = el('dashboard-view');
        return Boolean(view) && !view.classList.contains('hidden') && !document.hidden;
    };

    // -------------------------------------------------------------- sparkline
    // Two series on one axis, scaled to the pair: a node at 4% CPU and 60% RAM
    // should show the gap between them, not a flat line under a peak.
    const spark = (series) => {
        const cpu = (series.cpu || []).slice(-SPARK_POINTS).map(num);
        const mem = (series.mem || []).slice(-SPARK_POINTS).map(num);
        const all = cpu.concat(mem);
        if (all.length < 2) return '';
        const top = Math.max(1, ...all.filter((v) => Number.isFinite(v)));
        const line = (values) => {
            if (values.length < 2) return '';
            const step = 100 / (values.length - 1);
            return values
                .map((v, i) => `${(i * step).toFixed(2)},${(27 - (Math.max(0, v) / top) * 25).toFixed(2)}`)
                .join(' ');
        };
        const cpuLine = line(cpu);
        const memLine = line(mem);
        return `<svg class="nd-spark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
            ${memLine ? `<polyline class="sp-mem" points="${memLine}"/>` : ''}
            ${cpuLine ? `<polyline class="sp-cpu" points="${cpuLine}"/>` : ''}
        </svg>`;
    };

    // ------------------------------------------------------------------ render
    const nodeRow = (node) => {
        const name = node.name || node.hostname || node.guid || 'node';
        const cpu = node.cpu_percent;
        const mem = node.mem_percent;
        const ar = num(node.anomaly_rate);
        const off = node.online === false || node.reachable === false;
        const alerts = (node.alerts || {}).warning || 0;
        const critical = (node.alerts || {}).critical || 0;
        const tone = off ? 'is-off'
            : (num(critical) ? 'is-bad'
                : (num(alerts) || num(cpu) >= 90 ? 'is-warn' : ''));
        const flags = [];
        if (ar > 0) flags.push(`<span title="Netdata ML anomaly rate">ML ${ar.toFixed(2)}%</span>`);
        if (alerts) flags.push(`<span title="warning alerts">!${alerts}</span>`);
        if (critical) flags.push(`<span title="critical alerts" class="ov-bad">!!${critical}</span>`);
        if (off) flags.push('<span>offline</span>');
        return `
            <div class="nd-node ${tone}" role="listitem">
                <div class="nd-node-top">
                    <span class="nd-node-name" title="${esc(node.hostname || name)}">${esc(name)}</span>
                    <span class="nd-node-flags">${flags.join('')}</span>
                </div>
                <div class="nd-node-metrics">
                    <span class="nd-cpu" title="CPU">cpu <b>${fmtPct(cpu)}</b></span>
                    <span title="RAM">ram <b>${fmtPct(mem)}</b></span>
                    <span title="Docker containers running">dock <b>${num(node.docker_running)}</b></span>
                </div>
                ${spark(node.series || {})}
            </div>`;
    };

    const render = () => {
        const list = el('nd-nodes');
        const chips = el('nd-chips');
        const quality = el('nd-quality');
        const stamp = el('nd-stamp');
        if (!list) return;
        if (stamp) stamp.textContent = state.stamp || '—';

        if (!state.available) {
            // "not configured" is a deliberate state, not a failure: say so, and
            // point at the place that fixes it.
            if (chips) chips.innerHTML = '';
            if (quality) quality.textContent = '';
            list.innerHTML = `<div class="fleet-empty">Netdata is not configured.
                <div style="margin-top:6px"><a class="nd-link" href="/netdata">Settings → Netdata</a></div></div>`;
            list.setAttribute('aria-busy', 'false');
            return;
        }
        if (state.error && !state.nodes.length) {
            if (chips) chips.innerHTML = '';
            if (quality) quality.textContent = '';
            list.innerHTML = `<div class="fleet-empty is-bad">Netdata did not answer:
                <code>${esc(state.error)}</code>
                <div style="margin-top:6px"><a class="nd-link" href="/netdata">Try the Netdata page</a></div></div>`;
            list.setAttribute('aria-busy', 'false');
            return;
        }

        const nodes = state.nodes;
        const online = nodes.filter((n) => n.online !== false && n.reachable !== false);
        const anomalies = nodes.filter((n) => num(n.anomaly_rate) >= 0.5);
        const alerts = nodes.reduce((sum, n) => sum + num((n.alerts || {}).warning) + num((n.alerts || {}).critical), 0);
        const q = state.quality || {};
        const streaming = (q.unstable || []).length + (q.not_streaming || []).length;

        if (chips) {
            chips.innerHTML = `
                <span class="ov-chip ${online.length === nodes.length ? 'is-ok' : 'is-warn'}">${online.length}/${nodes.length} online</span>
                <span class="ov-chip ${anomalies.length ? 'is-warn' : 'is-ok'}">${anomalies.length} anomalous</span>
                <span class="ov-chip ${alerts ? 'is-warn' : 'is-ok'}">${alerts} alert${alerts === 1 ? '' : 's'}</span>
                <span class="ov-chip ${streaming ? 'is-warn' : 'is-ok'}">${streaming ? `${streaming} streaming` : 'streaming ok'}</span>`;
        }
        if (quality) {
            quality.textContent = q.available === false
                ? 'streaming health unavailable'
                : (streaming ? `${streaming} node${streaming === 1 ? '' : 's'} not streaming cleanly` : 'every node streaming');
        }

        const sorted = [...nodes].sort((a, b) => num(b.anomaly_rate) - num(a.anomaly_rate)
            || num(b.cpu_percent) - num(a.cpu_percent));
        list.innerHTML = sorted.map(nodeRow).join('')
            || '<div class="fleet-empty">No nodes reported.</div>';
        list.setAttribute('aria-busy', 'false');
    };

    // ------------------------------------------------------------------- data
    const load = async (options) => {
        const opts = options || {};
        if (state.busy && !opts.force) return;
        if (!opts.force && !dashboardVisible()) return;
        state.busy = true;
        const button = el('nd-refresh');
        if (button) button.classList.add('is-busy');
        try {
            const controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), 8000);
            let res;
            try {
                res = await fetch('/api/netdata/fleet?window=120&points=30',
                    { headers: { Accept: 'application/json' }, signal: controller.signal });
            } finally {
                clearTimeout(timeout);
            }
            const body = await res.json().catch(() => ({}));
            if (!res.ok || body.success === false) {
                const message = String(body.error || `HTTP ${res.status}`);
                if (/not configured/i.test(message)) {
                    state.available = false;
                    state.error = '';
                } else {
                    state.available = true;
                    state.error = message;
                }
            } else {
                state.available = true;
                state.error = '';
                state.nodes = body.nodes || [];
                state.quality = body.quality || {};
            }
            state.stamp = `updated ${clock()}`;
        } catch (error) {
            state.error = String(error && error.message ? error.message : error);
        } finally {
            state.busy = false;
            if (button) button.classList.remove('is-busy');
            render();
        }
    };

    // The column is a dashboard column: it exists while the dashboard is the
    // visible view, and folds away when a host's logs need the width.
    const syncColumn = () => {
        const on = dashboardVisible() && !isPhone();
        document.body.classList.toggle('nd-on', on);
        if (on && !state.stamp) load();
    };

    const schedule = () => {
        if (state.timer) clearInterval(state.timer);
        state.timer = setInterval(() => {
            if (dashboardVisible() && !isPhone()) load();
        }, POLL_MS);
    };

    const init = () => {
        const pane = el('netdata-sidebar');
        if (!pane) return;

        el('nd-refresh')?.addEventListener('click', () => load({ force: true }));

        const observer = new MutationObserver(syncColumn);
        ['dashboard-view'].forEach((id) => {
            const node = el(id);
            if (node) observer.observe(node, { attributes: true, attributeFilter: ['class'] });
        });
        window.matchMedia('(max-width: 640px)').addEventListener?.('change', syncColumn);

        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) load();
        });

        syncColumn();
        // The dashboard is the first screen on a desktop, so the pane is visible
        // before anything else asks for it.
        load({ force: true });
        schedule();
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    // Exported for the command palette: "netdata" jumps to the column.
    window.showNetdata = () => {
        if (isPhone()) {
            window.location.href = '/netdata';
            return;
        }
        el('netdata-sidebar')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        load({ force: true });
    };
})();
