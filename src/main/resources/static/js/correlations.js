/* Correlation Explorer: pair selection, neighbourhood graph and evidence */
(function () {
  'use strict';
  const { api, num, esc, duration, dateTime, shortId, catBadge, provBadge, cssVar, debounce, toast } = HG;
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(location.search);
  const PAGE = 50;
  let items = [], total = 0, selected = null, anchor = null, layer = 'all', cy = null, listTicket = 0, graphTicket = 0;

  // ------------------------------------------------------------------ list
  function query(offset) {
    const q = new URLSearchParams({ limit: PAGE, offset, scope: $('f-scope').value, minScore: $('f-score').value, hours: $('f-hours').value });
    if ($('f-q').value.trim()) q.set('q', $('f-q').value.trim());
    if ($('f-hp').value) q.set('honeypot', $('f-hp').value);
    if ($('f-category').value) q.set('category', $('f-category').value);
    const evidence = [...document.querySelectorAll('#f-evidence .chip.active')].map((c) => c.dataset.f);
    if (evidence.length) q.set('evidence', evidence.join(','));
    return q;
  }

  async function loadList(append) {
    const ticket = ++listTicket;
    let page;
    try { page = await api('/api/v1/correlations?' + query(append ? items.length : 0)); }
    catch (e) { $('list').innerHTML = `<div class="empty"><strong>Could not load correlations</strong>${esc(e.message)}</div>`; return; }
    if (ticket !== listTicket) return;
    items = append ? items.concat(page.items) : page.items;
    total = page.total;
    $('list-count').textContent = `Correlated pairs (${num(total)})`;
    $('more').hidden = items.length >= total;
    renderList();
    if (!append && !selected && items.length) select(items[0].id);
  }

  function renderList() {
    $('list').innerHTML = items.map((p) => `
      <button class="pair-item ${p.id === selected ? 'active' : ''}" data-id="${esc(p.id)}" role="option" aria-selected="${p.id === selected}">
        <span class="line"><span><b>${esc(shortId(p.sessionA.id))} ↔ ${esc(shortId(p.sessionB.id))}</b></span><span class="score">${p.score.toFixed(2)}</span></span>
        <span class="line"><span>${esc(p.sessionA.sourceIp || '–')} · ${esc(p.sessionB.sourceIp || '–')}</span></span>
        <span class="line"><span>${esc(p.sessionA.honeypot || '')}</span><span>Δ ${duration(p.temporalDistanceSeconds)}</span></span>
      </button>`).join('') || `<div class="empty"><strong>No correlations match</strong>
        <span class="small">Change the filters, or run an analysis from the dashboard after importing data.</span></div>`;
  }

  // ------------------------------------------------------------------ selection
  async function select(id, anchorId) {
    selected = id;
    renderList();
    let detail;
    try { detail = await api('/api/v1/correlations/' + encodeURIComponent(id)); }
    catch (e) {
      $('evidence').innerHTML = `<div class="empty"><i data-lucide="triangle-alert"></i><strong>Evidence unavailable</strong><span class="small">${esc(e.message)}</span></div>`;
      HG.icons();
      return;
    }
    if (selected !== id) return;
    history.replaceState(null, '', '/app/correlations?id=' + encodeURIComponent(id));
    anchor = anchorId || detail.sessionA.id;
    renderEvidence(detail);
    loadGraph();
  }

  const STATE = { MATCH: ['badge-ok', 'Match'], PARTIAL: ['badge-amber', 'Partial'], MISMATCH: ['badge-danger', 'Mismatch'], NOT_COMPARABLE: ['badge-muted', 'Unavailable'] };

  function featureCard(f) {
    const [cls, label] = STATE[f.state];
    if (f.state === 'NOT_COMPARABLE') {
      return `<div class="feature-card NOT_COMPARABLE"><div class="top"><span>${esc(f.label)}</span><span class="badge ${cls}">${label}</span></div>
        <div class="why">${esc(f.explanation || 'Not comparable')}. Neither positive nor negative evidence.</div></div>`;
    }
    const weight = f.bits > 0
      ? `${f.bits.toFixed(1)} bits${f.counted ? '' : ' (not added: a related feature is stronger)'}`
      : f.state === 'MISMATCH' ? 'no evidence' : '';
    return `<div class="feature-card ${f.state}">
      <div class="top"><span>${esc(f.label)}</span><span class="value">${f.similarity.toFixed(2)}</span></div>
      <div class="progress"><i style="width:${Math.round(f.similarity * 100)}%"></i></div>
      <div class="why">${esc((f.explanation || '').replace(f.label + ': ', ''))}</div>
      <div class="top"><span class="small muted">${esc(f.method)}${weight ? ' · ' + weight : ''}</span><span class="badge ${cls}">${label}</span></div>
    </div>`;
  }

  function renderEvidence(d) {
    const a = d.sessionA, b = d.sessionB;
    const order = { MATCH: 0, PARTIAL: 0, MISMATCH: 1, NOT_COMPARABLE: 2 };
    const features = [...d.features].sort((x, y) => order[x.state] - order[y.state] || y.bits - x.bits);
    const command = d.features.find((f) => f.feature === 'COMMAND');
    $('evidence').innerHTML = `
      <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap">
        <span class="mono amber" title="${esc(a.id)} / ${esc(b.id)}">${esc(shortId(a.id))} ↔ ${esc(shortId(b.id))}</span>${catBadge(d.category)}
      </div>
      <div class="score-boxes">
        <div class="score-box accent" title="Share of the strongest evidence the model can observe"><span>Correlation score</span><b>${d.score.toFixed(2)}</b></div>
        <div class="score-box"><span>Temporal distance</span><b>${duration(d.temporalDistanceSeconds)}</b></div>
        <div class="score-box" title="Share of the evidence attainable from the comparable features"><span>Agreement (comparable)</span><b>${d.agreement.toFixed(2)}</b></div>
        <div class="score-box" title="Share of unrelated baseline pairs with at least this much evidence"><span>Unrelated pairs this strong</span><b>${(d.pValue * 100).toFixed(d.pValue < .001 ? 3 : 2)}%</b></div>
      </div>
      <div class="meta-lines">
        ${[['Session A', a], ['Session B', b]].map(([name, s]) => `
          <div><span>${name}</span><span><a href="/app/sessions?id=${encodeURIComponent(s.id)}">${esc(s.id)}</a></span></div>
          <div><span>Source · sensor</span><span>${esc(s.sourceIp || '–')} · ${esc(s.honeypot || '–')}</span></div>
          <div><span>Started</span><span>${dateTime(s.firstSeen)}</span></div>`).join('')}
        <div><span>Candidate signals</span><span>${esc(d.candidateSignals.map((x) => ({ HASSH: 'HASSH', FILE_HASH: 'File hash', COMMAND: 'Command', DOWNLOAD_URL: 'Download URL' }[x] || x)).join(', '))}</span></div>
        <div><span>Provenance</span><span>${provBadge(a.provenance)}</span></div>
      </div>
      <div style="display:flex;justify-content:space-between"><b>Why these sessions connect</b><span class="small muted">${d.coverage}/${d.features.length} comparable</span></div>
      ${features.map(featureCard).join('')}
      ${command && command.shared && command.shared.length ? `<span class="section-label">Supporting command trace (shared)</span>
        <div class="trace">${command.shared.map(esc).join('\n')}</div>` : ''}
      <span class="section-label">Evidence summary</span>
      <ul class="small" style="margin:0;padding-left:16px;color:var(--text-2)">${d.evidence.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>
      <div class="small muted">Shared behaviour is a lead, not proof of a common attacker. Model ${esc(d.modelVersion)}.</div>
      <a class="btn btn-primary" href="/app/sessions?id=${encodeURIComponent(a.id)}&compare=${encodeURIComponent(b.id)}">View full session timeline</a>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:7px">
        <a class="btn btn-sm" href="${a.sourceIp ? '/app/graph?focus=' + encodeURIComponent('IP:' + a.sourceIp) : '/app/graph'}">Pivot to Entity Graph</a>
        <a class="btn btn-sm" href="/api/v1/correlations/${encodeURIComponent(d.id)}/export">Export evidence</a>
      </div>`;
    HG.icons();
  }

  // ------------------------------------------------------------------ graph
  function style() {
    const font = 'Source Code Pro, monospace';
    return [
      { selector: 'node[kind="session"]', style: { shape: 'ellipse', width: 24, height: 24, 'background-color': cssVar('--surface-2'), 'border-width': 2, 'border-color': cssVar('--accent'), label: 'data(label)', color: cssVar('--text-2'), 'font-size': 8, 'font-family': font, 'text-valign': 'bottom', 'text-margin-y': 4, 'min-zoomed-font-size': 6 } },
      { selector: 'node[?anchor]', style: { width: 36, height: 36, 'background-color': cssVar('--accent-container'), 'border-width': 3 } },
      { selector: 'node[kind="entity"]', style: { shape: 'diamond', width: 18, height: 18, 'background-color': cssVar('--canvas'), 'border-width': 1.5, 'border-color': cssVar('--copper'), label: 'data(label)', color: cssVar('--copper'), 'font-size': 7, 'font-family': font, 'text-valign': 'bottom', 'text-margin-y': 3, 'min-zoomed-font-size': 6 } },
      { selector: 'edge[kind="behavioural"]', style: { width: 'mapData(score, 0, 1, 1.2, 5)', 'line-color': cssVar('--accent-container'), 'curve-style': 'bezier', label: 'data(label)', 'font-size': 8, 'font-family': font, color: cssVar('--accent'), 'text-background-color': cssVar('--canvas'), 'text-background-opacity': .9, 'text-background-padding': 2, opacity: .85 } },
      { selector: 'edge[kind="entity"]', style: { width: 1, 'line-style': 'dashed', 'line-color': cssVar('--outline'), 'curve-style': 'bezier', opacity: .5 } },
      { selector: 'edge.secondary', style: { label: '', opacity: .2, width: 1 } },
      { selector: '.chosen', style: { 'line-color': cssVar('--accent'), width: 6, opacity: 1, 'border-color': cssVar('--accent'), 'border-width': 4 } },
      { selector: '.faded', style: { opacity: .12, 'text-opacity': 0 } }
    ];
  }

  async function loadGraph() {
    if (!anchor) return;
    const ticket = ++graphTicket;
    $('loading').classList.add('on');
    try {
      const g = await api(`/api/v1/correlations/graph?sessionId=${encodeURIComponent(anchor)}&layer=${layer}&minScore=${$('f-score').value}`);
      if (ticket !== graphTicket) return;
      draw(g);
    } catch (e) {
      $('graph-empty').hidden = false;
      $('graph-empty').innerHTML = `<i data-lucide="triangle-alert"></i><strong>Graph unavailable</strong><span>${esc(e.message)}</span>`;
      HG.icons();
    } finally {
      if (ticket === graphTicket) $('loading').classList.remove('on');
    }
  }

  /** Anchor in the middle, shared entities on an inner ring, related sessions on an outer ring. */
  function arrange(elements, anchorId) {
    const nodes = elements.filter((e) => e.group === 'nodes' && e.data.id !== anchorId);
    const sessions = nodes.filter((n) => n.data.kind === 'session');
    const entities = nodes.filter((n) => n.data.kind === 'entity');
    // each ring grows with its population so that neighbouring labels do not collide
    const inner = entities.length ? Math.max(110, entities.length * 105 / (2 * Math.PI)) : 0;
    const outer = Math.max(inner + 110, 190, sessions.length * 80 / (2 * Math.PI));
    const ring = (list, radius, offset) => list.forEach((n, i) => {
      const angle = offset + (2 * Math.PI * i) / list.length;
      n.position = { x: radius * Math.cos(angle) * 1.15, y: radius * Math.sin(angle) };
    });
    ring(entities, inner, -Math.PI / 4);
    ring(sessions, outer, -Math.PI / 2);
    elements.forEach((e) => { if (e.data.id === anchorId) e.position = { x: 0, y: 0 }; });
  }

  /** Fits the graph but never magnifies a small graph beyond its natural size. */
  function fit() {
    if (!cy) return;
    cy.fit(undefined, 40);
    if (cy.zoom() > 1.25) { cy.zoom(1.25); cy.center(); }
  }

  function draw(g) {
    $('anchor').textContent = `Anchor: ${shortId(g.anchor)} · ${g.relatedSessions} related sessions, ${g.sharedEntities} shared entities`;
    $('graph-empty').hidden = true;
    $('node-info').hidden = true;
    // entity-only view drops sessions that no shared entity connects
    const linked = new Set(g.edges.flatMap((e) => [e.source, e.target]));
    const nodes = g.nodes.filter((n) => n.anchor || linked.has(n.id));
    const elements = nodes.map((n) => ({ group: 'nodes', data: Object.assign({}, n) }))
      .concat(g.edges.map((e) => ({ group: 'edges', data: Object.assign({}, e) })));
    if (cy) cy.destroy();
    arrange(elements, g.anchor);
    cy = cytoscape({
      container: $('cx-graph'), elements, style: style(), wheelSensitivity: .25, maxZoom: 3, minZoom: .1,
      layout: { name: 'preset' }
    });
    fit();
    cy.edges('[kind="behavioural"]').forEach((e) => {
      if (e.data('source') !== g.anchor && e.data('target') !== g.anchor) e.addClass('secondary');
    });
    cy.getElementById(selected).addClass('chosen');
    cy.on('tap', 'edge[kind="behavioural"]', (e) => {
      const d = e.target.data();
      cy.elements().removeClass('chosen');
      e.target.addClass('chosen');
      select(d.id, d.source === anchor || d.target !== anchor ? anchor : d.target);
    });
    cy.on('tap', 'node', (e) => {
      const d = e.target.data();
      cy.elements().removeClass('faded');
      cy.elements().difference(e.target.closedNeighborhood()).addClass('faded');
      const info = $('node-info');
      info.hidden = false;
      info.innerHTML = d.kind === 'session'
        ? `<a href="/app/sessions?id=${encodeURIComponent(d.id)}">${esc(d.id)}</a> · ${esc(d.sourceIp || '–')} · ${num(d.eventCount)} events` +
          (d.id !== anchor ? ` · <button class="btn btn-sm" id="reanchor">Centre here</button>` : '')
        : `${esc(d.entityType)}: <span class="break">${esc(d.value)}</span>`;
      info.style.pointerEvents = 'auto';
      $('reanchor')?.addEventListener('click', () => { anchor = d.id; loadGraph(); });
    });
    cy.on('tap', (e) => { if (e.target === cy) { cy.elements().removeClass('faded'); $('node-info').hidden = true; } });
  }

  // ------------------------------------------------------------------ controls
  $('list').addEventListener('click', (e) => { const el = e.target.closest('[data-id]'); if (el) select(el.dataset.id); });
  $('more').addEventListener('click', () => loadList(true));
  $('f-q').addEventListener('input', debounce(() => loadList(false), 300));
  ['f-hours', 'f-hp', 'f-category'].forEach((id) => $(id).addEventListener('change', () => loadList(false)));
  $('f-scope').addEventListener('change', () => {
    selected = null; anchor = null;
    if (cy) { cy.destroy(); cy = null; }
    $('graph-empty').hidden = false;
    $('anchor').textContent = 'Select a correlation';
    loadList(false);
  });
  $('f-evidence').addEventListener('click', (e) => {
    const chip = e.target.closest('[data-f]');
    if (!chip) return;
    chip.classList.toggle('active');
    loadList(false);
  });
  $('f-score').addEventListener('input', () => { $('f-score-val').textContent = (+$('f-score').value).toFixed(2); });
  $('f-score').addEventListener('change', () => { loadList(false); loadGraph(); });
  $('layer').addEventListener('click', (e) => {
    const b = e.target.closest('[data-layer]');
    if (!b) return;
    layer = b.dataset.layer;
    $('layer').querySelectorAll('button').forEach((x) => x.classList.toggle('active', x === b));
    loadGraph();
  });
  const zoom = (factor) => cy && cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  $('zoom-in').onclick = () => zoom(1.25);
  $('zoom-out').onclick = () => zoom(0.8);
  $('fit').onclick = fit;
  HG.on('job', (j) => { if (j.status === 'COMPLETED') { toast('Analysis finished', 'The list has been refreshed.'); selected = null; loadList(false); } });

  async function init() {
    const [summary, sensors] = await Promise.all([api('/api/v1/correlations/summary'), api('/api/v1/sensors')]);
    $('f-scope').value = summary.scope;
    $('f-hp').innerHTML += sensors.map((s) => `<option value="${esc(s.sensor.id)}">${esc(s.sensor.id)}</option>`).join('');
    const wantedSession = params.get('session');
    if (params.get('id')) {
      try {
        const d = await api('/api/v1/correlations/' + encodeURIComponent(params.get('id')));
        $('f-scope').value = d.scope;
        selected = d.id;
        anchor = d.sessionA.id;
        renderEvidence(d);
        loadGraph();
      } catch (e) { toast('Correlation not found', 'It may belong to an earlier analysis.', 'MEDIUM'); }
    } else if (wantedSession) {
      $('f-q').value = wantedSession;
    }
    await loadList(false);
  }
  init();
})();
