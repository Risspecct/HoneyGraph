/* Session browser: searchable list, behavioural features, timeline, entities and correlations */
(function () {
  'use strict';
  const { api, num, esc, dateTime, duration, catBadge, provBadge, sevBadge, sessionLink, STAGES, debounce } = HG;
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(location.search);
  const PAGE = 60;
  let offset = 0, total = 0, current = params.get('id'), cy = null;

  const toggled = (id) => $(id).classList.contains('active');

  async function load() {
    const q = new URLSearchParams({ limit: PAGE, offset, scope: $('f-scope').value });
    if ($('f-q').value.trim()) q.set('q', $('f-q').value.trim());
    if ($('f-hp').value) q.set('honeypot', $('f-hp').value);
    if ($('f-login').value) q.set('loginSuccess', $('f-login').value);
    if (toggled('f-commands')) q.set('withCommands', 'true');
    if (toggled('f-files')) q.set('withFiles', 'true');
    if (toggled('f-correlated')) q.set('correlatedOnly', 'true');
    let page;
    try { page = await api('/api/v1/sessions/search?' + q); }
    catch (e) { $('list').innerHTML = `<div class="empty"><strong>Could not load sessions</strong>${esc(e.message)}</div>`; return; }
    total = page.total;
    $('s-count').textContent = `${num(total)} sessions`;
    $('range').textContent = total ? `${num(offset + 1)}–${num(offset + page.items.length)} of ${num(total)}` : '';
    $('prev').disabled = offset === 0;
    $('next').disabled = offset + PAGE >= total;
    $('list').innerHTML = page.items.map((s) => `
      <div class="session-item ${s.id === current ? 'active' : ''}" data-id="${esc(s.id)}" tabindex="0">
        <div style="min-width:0">
          <div class="truncate"><span class="mono" style="font-weight:600">${esc(s.sourceIp || 'no source IP')}</span> <span class="muted">→ ${esc(s.honeypot)}</span></div>
          <div class="small muted truncate mono">${esc(s.id)}</div>
          <div class="small muted">${num(s.eventCount)} events · ${num(s.commandCount)} commands${s.fileCount ? ' · <b style="color:var(--copper)">' + s.fileCount + ' file(s)</b>' : ''}${s.loginSuccess ? ' · login ✓' : ''}</div>
        </div>
        <div style="text-align:right">
          ${s.correlationCount ? `<span class="badge badge-amber">${s.correlationCount} correlated</span>` : ''}
          <div class="small muted" style="margin-top:4px">${dateTime(s.firstSeen)}</div>
        </div>
      </div>`).join('') || '<div class="empty"><strong>No sessions match</strong><span class="small">Import a dataset or change the filters.</span></div>';
    return page;
  }

  const values = (list, empty) => list && list.length
    ? `<div class="value-list">${list.map((v) => `<span class="tag">${esc(v)}</span>`).join('')}</div>`
    : `<span class="muted small">${empty || 'Not logged'}</span>`;

  async function show(id) {
    current = id;
    document.querySelectorAll('.session-item').forEach((el) => el.classList.toggle('active', el.dataset.id === id));
    const url = new URLSearchParams({ id });
    if (params.get('compare')) url.set('compare', params.get('compare'));
    history.replaceState(null, '', '/app/sessions?' + url);
    let b, t, c;
    try {
      [b, t, c] = await Promise.all(['behavior', 'timeline', 'correlations?limit=25']
        .map((part) => api(`/api/v1/sessions/${encodeURIComponent(id)}/${part}`)));
    } catch (e) {
      $('detail').innerHTML = `<div class="card"><div class="empty"><strong>Session unavailable</strong>${esc(e.message)}</div></div>`;
      return;
    }
    if (current !== id) return;
    const compare = params.get('compare');
    const length = (new Date(b.lastSeen) - new Date(b.firstSeen)) / 1000;
    $('detail').innerHTML = `
      <div class="card">
        <div class="card-head">
          <div><h3 class="mono">${esc(b.id)}</h3><span class="sub">${esc(b.sourceIp || 'no source IP')} → ${esc(b.honeypot)}${b.honeypotIp ? ' (' + esc(b.honeypotIp) + ')' : ''}</span></div>
          <div class="head-actions">${provBadge(b.provenance)}
            <a class="btn btn-sm" href="/app/correlations?session=${encodeURIComponent(b.id)}"><i data-lucide="git-merge"></i>Correlations</a></div>
        </div>
        <div class="card-body" style="display:grid;gap:13px">
          ${compare ? `<div class="banner"><span class="grow">Comparing with session ${sessionLink(compare)}</span><a class="btn btn-sm" href="/app/sessions?id=${encodeURIComponent(compare)}">Open it</a></div>` : ''}
          <div class="stat-grid">
            <div><b>${num(b.eventCount)}</b><span>events</span></div>
            <div><b>${num(b.commandCount)}</b><span>commands</span></div>
            <div><b>${num(b.loginSuccessCount)} / ${num(b.loginFailureCount)}</b><span>logins ok / failed</span></div>
            <div><b>${duration(length)}</b><span>duration${b.closed ? '' : ' (never closed)'}</span></div>
            <div><b>${num(b.correlationCount)}</b><span>correlations of ${num(b.candidateCount)} candidates</span></div>
          </div>
          <dl class="kv">
            <dt>First seen</dt><dd>${dateTime(b.firstSeen)}</dd>
            <dt>Last seen</dt><dd>${dateTime(b.lastSeen)}</dd>
            <dt>Honeypot session</dt><dd class="mono">${esc(b.sourceSessionId)}</dd>
            <dt>HASSH</dt><dd class="mono">${esc(b.hassh || 'Not logged')}</dd>
            <dt>Client version</dt><dd class="mono">${esc(b.clientVersion || 'Not logged')}</dd>
            <dt>Destination IPs</dt><dd>${values(b.destinationIps)}</dd>
            <dt>Destination ports</dt><dd>${values(b.destinationPorts)}</dd>
            <dt>File hashes</dt><dd>${values(b.fileHashes, 'No file hashed')}</dd>
            <dt>Download URLs</dt><dd>${values(b.downloadUrls)}</dd>
            <dt>Credentials</dt><dd>${values(b.credentials, 'No login attempts')}</dd>
            <dt>ATT&amp;CK</dt><dd>${values(b.techniques.map((x) => x.id + ' ' + x.name), 'No techniques from commands')}</dd>
          </dl>
          ${b.commandSequence.length ? `<div><span class="label">Command sequence</span><div class="terminal">${b.commandSequence.map((x) => `<div class="ln"><span class="ps">$</span><span>${esc(x)}</span></div>`).join('')}</div></div>` : ''}
          <div id="entity-view"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h3>Correlation findings</h3><span class="hint">${num(c.total)} for this session</span></div>
        <div class="card-body flush"><div class="table-wrap"><table class="table"><thead><tr><th>Related session</th><th>Behavioural driver</th><th>Category</th><th class="num">Δ time</th><th class="num">Score</th></tr></thead><tbody>
          ${c.items.map((p) => {
            const other = p.sessionA.id === b.id ? p.sessionB : p.sessionA;
            return `<tr class="clickable" data-pair="${esc(p.id)}"><td class="mono amber">${esc(other.id)}<div class="small muted">${esc(other.sourceIp || '')}</div></td><td>${esc(p.driver)}</td><td>${catBadge(p.category)}</td><td class="num">${duration(p.temporalDistanceSeconds)}</td><td class="num mono">${p.score.toFixed(2)}</td></tr>`;
          }).join('') || '<tr><td colspan="5" class="empty">No behavioural correlations for this session</td></tr>'}
        </tbody></table></div></div>
      </div>

      <div class="card">
        <div class="card-head"><h3>Timeline</h3><span class="hint">${num(t.eventCount)} events, in timestamp order</span></div>
        <div class="card-body"><div class="timeline">
          ${t.events.map((e) => `<div class="tl-row ${e.type === 'cowrie.command.input' ? 'cmd' : e.type.includes('file') ? 'file' : ''}">
            <span class="t">${new Date(e.at).toLocaleTimeString(undefined, { hour12: false })}.${String(new Date(e.at).getMilliseconds()).padStart(3, '0')}</span>
            <span class="type" title="${esc(e.type)}">${esc(e.type)}</span><span class="detail">${esc(e.detail || '')}</span></div>`).join('')}
        </div></div>
      </div>`;
    HG.icons();
    $('detail').querySelectorAll('[data-pair]').forEach((r) => r.addEventListener('click', () => { location.href = '/app/correlations?id=' + encodeURIComponent(r.dataset.pair); }));
    showEntities(id);
  }

  // the entity subgraph and kill chain exist for sessions retained in the entity graph
  const COLUMN = { COUNTRY: 0, ASN: 0, IP: 1, SERVICE: 2, HONEYPOT: 2, CREDENTIAL: 3, TECHNIQUE: 4, MALWARE: 5, URL: 6 };
  async function showEntities(id) {
    let data;
    try { data = await api(`/api/v1/sessions/${encodeURIComponent(id)}/graph`); }
    catch (e) { return; }
    if (current !== id) return;
    const s = data.session;
    $('entity-view').innerHTML = `
      <span class="label">Cyber Kill Chain ${sevBadge(s.severity)}</span>
      <div class="stepper" style="margin-bottom:10px">${STAGES.map(([k, label], i) => `<div class="step ${s.stages.includes(k) ? 'on' : ''}"><span class="n">${i + 1}</span>${label}</div>`).join('')}</div>
      <span class="label">Entities and actions (not behavioural correlations)</span>
      <div class="session-graph"><div class="cy" id="session-cy"></div></div>`;
    const elements = HGGraph.toElements({ nodes: data.nodes, edges: data.edges });
    const columns = {};
    elements.filter((e) => e.group === 'nodes').forEach((e) => {
      const c = COLUMN[e.data.type] ?? 3;
      (columns[c] = columns[c] || []).push(e);
    });
    Object.entries(columns).forEach(([c, list]) => list.forEach((e, i) => {
      e.position = { x: +c * 110, y: (i - (list.length - 1) / 2) * 62 };
    }));
    if (cy) cy.destroy();
    cy = cytoscape({
      container: $('session-cy'), elements, style: HGGraph.style({ arrows: true, edgeLabels: false }),
      layout: { name: 'preset', padding: 24 }, maxZoom: 1.6, wheelSensitivity: 0.25
    });
    HGGraph.bindHighlight(cy);
    cy.on('dbltap', 'node', (e) => { location.href = '/app/graph?focus=' + encodeURIComponent(e.target.id()); });
  }

  const reload = () => { offset = 0; load(); };
  $('f-q').addEventListener('input', debounce(reload, 300));
  ['f-scope', 'f-hp', 'f-login'].forEach((id) => $(id).addEventListener('change', reload));
  ['f-commands', 'f-files', 'f-correlated'].forEach((id) => $(id).addEventListener('click', () => {
    $(id).classList.toggle('active');
    $(id).setAttribute('aria-pressed', toggled(id));
    reload();
  }));
  $('prev').addEventListener('click', () => { offset = Math.max(0, offset - PAGE); load(); });
  $('next').addEventListener('click', () => { offset += PAGE; load(); });
  const open = (e) => { const el = e.target.closest('[data-id]'); if (el) show(el.dataset.id); };
  $('list').addEventListener('click', open);
  $('list').addEventListener('keydown', (e) => { if (e.key === 'Enter') open(e); });

  async function init() {
    const [summary, sensors] = await Promise.all([api('/api/v1/correlations/summary'), api('/api/v1/sensors')]);
    $('f-scope').value = summary.scope;
    $('f-hp').innerHTML += sensors.map((s) => `<option value="${esc(s.sensor.id)}">${esc(s.sensor.id)}</option>`).join('');
    if (params.get('honeypot')) $('f-hp').value = params.get('honeypot');
    if (params.get('ip')) $('f-q').value = params.get('ip');
    if (current) {
      try { $('f-scope').value = (await api(`/api/v1/sessions/${encodeURIComponent(current)}/behavior`)).provenance === 'SYNTHETIC' ? 'SYNTHETIC' : 'REAL'; }
      catch (e) { /* the detail panel reports it */ }
    }
    const page = await load();
    if (current) show(current);
    else if (page && page.items.length) show(page.items[0].id);
  }
  init();
})();
