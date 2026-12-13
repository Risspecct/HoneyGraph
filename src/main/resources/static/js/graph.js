/* Graph Explorer - interactive exploration of the global attack graph */
(function () {
  'use strict';
  const { api, num, esc, timeAgo, flag, riskColor, toast, NODE_TYPES, on } = HG;
  const params = new URLSearchParams(location.search);
  const DEFAULT_TYPES = ['IP', 'HONEYPOT', 'MALWARE', 'URL', 'TECHNIQUE'];
  let selectedTypes = new Set(DEFAULT_TYPES);
  let liveGrowth = false;
  let cy;

  const $ = (id) => document.getElementById(id);
  const loading = (on) => $('loading').classList.toggle('on', on);

  // ------------------------------------------------------------------ filters UI
  async function initFilters() {
    const [overview, sensors, comm] = await Promise.all([
      api('/api/v1/stats/overview'), api('/api/v1/sensors'), api('/api/v1/analytics/communities')
    ]);
    $('type-toggles').innerHTML = Object.entries(NODE_TYPES).map(([k, t]) => `
      <label class="type-toggle">
        <input type="checkbox" value="${k}" ${selectedTypes.has(k) ? 'checked' : ''}>
        <span class="sw" style="background:${t.color}"></span>${t.label}
        <span class="cnt">${num(overview.nodeTypes[k] || 0)}</span>
      </label>`).join('');
    $('type-toggles').addEventListener('change', (e) => {
      if (e.target.checked) selectedTypes.add(e.target.value); else selectedTypes.delete(e.target.value);
    });
    $('f-honeypot').innerHTML += sensors.map((s) => `<option value="${esc(s.sensor.id)}">${esc(s.sensor.name)}</option>`).join('');
    $('f-community').innerHTML += comm.communities.map((c) => `<option value="${c.id}">${esc(c.name)} · ${c.size} IPs</option>`).join('');
    if (params.get('community')) $('f-community').value = params.get('community');
    if (params.get('honeypot')) $('f-honeypot').value = params.get('honeypot');
    $('f-limit').addEventListener('input', () => { $('f-limit-val').textContent = $('f-limit').value; });
    $('f-risk').addEventListener('input', () => { $('f-risk-val').textContent = $('f-risk').value; });
  }

  function query() {
    const q = new URLSearchParams();
    selectedTypes.forEach((t) => q.append('types', t));
    q.set('limit', $('f-limit').value);
    if ($('f-honeypot').value) q.set('honeypot', $('f-honeypot').value);
    if (+$('f-since').value) q.set('sinceHours', $('f-since').value);
    if (+$('f-risk').value) q.set('minRisk', $('f-risk').value);
    if ($('f-community').value) q.set('community', $('f-community').value);
    return q;
  }

  // ------------------------------------------------------------------ cytoscape
  function opts() {
    return { labels: $('f-labels').checked, communityColor: $('f-community-color').checked, sizeBy: $('f-size').value };
  }

  function initCy() {
    cy = cytoscape({
      container: $('cy'), wheelSensitivity: 0.25, minZoom: 0.08, maxZoom: 3.5,
      style: HGGraph.style(opts()), elements: []
    });
    HGGraph.bindHighlight(cy);
    cy.on('tap', 'node', (e) => inspect(e.target.id()));
    cy.on('dbltap', 'node', (e) => expand(e.target.id()));
    cy.on('tap', (e) => { if (e.target === cy) cy.elements().removeClass('path match'); });
    HGGraph.legend($('legend'));
  }

  function layout(name, fit = true) {
    const n = cy.nodes().length;
    const conf = {
      cose: { name: 'cose', animate: n < 400 ? 'end' : false, animationDuration: 600, idealEdgeLength: () => 110, nodeRepulsion: () => 60000,
        nodeOverlap: 20, gravity: 0.08, edgeElasticity: () => 60, numIter: n > 600 ? 700 : 1200, padding: 40, fit, randomize: true, componentSpacing: 60 },
      concentric: { name: 'concentric', concentric: (node) => node.data('raw').pageRank * 10 + (node.data('type') === 'HONEYPOT' ? 10 : 0),
        levelWidth: () => 1.2, minNodeSpacing: 12, padding: 30, fit, animate: true, animationDuration: 500 },
      breadthfirst: { name: 'breadthfirst', directed: true, spacingFactor: 1.1, padding: 30, fit, animate: true, animationDuration: 500,
        roots: cy.nodes('[type="IP"]').length ? cy.nodes('[type="IP"]') : undefined },
      circle: { name: 'circle', padding: 30, fit, animate: true, animationDuration: 500, sort: (a, b) => a.data('type').localeCompare(b.data('type')) }
    }[name];
    cy.layout(conf).run();
  }

  function render(view, meta) {
    cy.batch(() => {
      cy.elements().remove();
      cy.add(HGGraph.toElements(view, opts()));
    });
    cy.style(HGGraph.style(Object.assign(opts(), { haystack: view.edges.length > 1500 })));
    layout($('f-layout').value);
    updateStats(meta);
  }

  function updateStats(extra) {
    const ips = cy.nodes('[type="IP"]').length;
    $('canvas-stats').textContent = `${num(cy.nodes().length)} nodes · ${num(cy.edges().length)} edges · ${num(ips)} attackers${extra ? ' · ' + extra : ''}`;
  }

  async function load() {
    loading(true);
    try {
      const q = query();
      const view = await api('/api/v1/graph?' + q);
      render(view);
      $('export-gexf').href = '/api/v1/graph/export?format=gexf&' + q;
      $('export-json').href = '/api/v1/graph/export?format=json&' + q;
      if (!view.nodes.length) toast('Nothing to show', 'No attackers match these filters.');
    } catch (e) {
      toast('Could not load graph', e.message, 'HIGH');
    } finally { loading(false); }
  }

  async function focus(id) {
    loading(true);
    try {
      const view = await api('/api/v1/graph/ego?depth=1&limit=220&id=' + encodeURIComponent(id)); // one hop; double-click expands further
      render(view, 'ego network');
      const n = cy.getElementById(id);
      if (n.nonempty()) { n.select(); inspect(id); }
    } finally { loading(false); }
  }

  async function expand(id) {
    const node = cy.getElementById(id);
    const view = await api('/api/v1/graph/ego?depth=1&limit=80&id=' + encodeURIComponent(id));
    const els = HGGraph.toElements(view, opts()).filter((el) => cy.getElementById(el.data.id).empty());
    if (!els.length) { toast('Fully expanded', 'All neighbours of this entity are already on the canvas.'); return; }
    const p = node.position();
    const fresh = els.filter((e) => e.group === 'nodes');
    fresh.forEach((e, i) => {
      const a = (2 * Math.PI * i) / fresh.length;
      e.position = { x: p.x + Math.cos(a) * 120, y: p.y + Math.sin(a) * 120 };
    });
    const added = cy.add(els);
    added.nodes().addClass('new');
    setTimeout(() => added.removeClass('new'), 1800);
    cy.layout({ name: 'cose', animate: 'end', randomize: false, fit: false, numIter: 400, idealEdgeLength: () => 70, nodeRepulsion: () => 9000 }).run();
    updateStats();
  }

  // ------------------------------------------------------------------ inspector
  function associatedSessions(list) {
    return `<div class="panel-section"><h4>Associated sessions</h4><div class="nb-list">${(list || []).map((s) => `
      <a class="nb-item" style="color:inherit;text-decoration:none" href="/app/sessions?id=${encodeURIComponent(s.id)}">
        <span class="mono">${esc(s.id.slice(0, 14))} · ${esc(s.srcIp)}</span><span class="muted small">${s.provenance === 'SYNTHETIC' ? 'synthetic' : esc(s.honeypot)}</span></a>`).join('')
      || '<span class="small muted">No retained session observed this entity.</span>'}</div></div>`;
  }

  async function inspect(id) {
    const d = await api('/api/v1/graph/node?id=' + encodeURIComponent(id));
    const t = NODE_TYPES[d.type];
    const props = Object.entries(d.props || {}).filter(([k, v]) => v !== null && v !== '' && !['lat', 'lon'].includes(k));
    const groups = Object.entries(d.neighbours || {});
    const actorLink = d.type === 'IP' ? `<a class="btn btn-sm btn-primary" href="/app/actors/${encodeURIComponent(d.key)}"><i data-lucide="user-search"></i>Actor profile</a>` : '';
    $('inspector').innerHTML = `
      <div class="panel-section">
        <div class="inspector-head">
          <span class="type-badge" style="background:${t.color}"><i data-lucide="${t.icon}"></i></span>
          <div style="min-width:0">
            <div class="small muted">${esc(t.label)}</div>
            <h3>${d.type === 'IP' ? flag(d.props.countryCode) + ' ' : ''}${esc(d.label)}</h3>
          </div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:12px">
          ${actorLink}
          <button class="btn btn-sm" id="ins-expand"><i data-lucide="git-fork"></i>Expand</button>
          <button class="btn btn-sm" id="ins-focus"><i data-lucide="crosshair"></i>Focus</button>
          <button class="btn btn-sm btn-ghost" id="ins-copy" title="Copy indicator"><i data-lucide="copy"></i></button>
        </div>
      </div>
      <div class="panel-section">
        <dl class="kv">
          ${d.risk !== undefined ? `<dt>Risk score</dt><dd><b style="color:${riskColor(d.risk)}">${d.risk}</b> / 100</dd>` : ''}
          <dt>PageRank</dt><dd>${d.pageRank}</dd>
          <dt>Connections</dt><dd>${num(d.degree)}</dd>
          <dt>Observations</dt><dd>${num(d.hits)}</dd>
          ${d.community ? `<dt>Community</dt><dd><a href="/app/graph?community=${d.community}">Campaign C-${String(d.community).padStart(2, '0')}</a></dd>` : ''}
          <dt>First seen</dt><dd>${HG.dateTime(d.firstSeen)}</dd>
          <dt>Last seen</dt><dd>${timeAgo(d.lastSeen)}</dd>
          ${props.map(([k, v]) => `<dt>${esc(k)}</dt><dd class="${String(v).length > 30 ? 'mono small' : ''}">${esc(v)}</dd>`).join('')}
        </dl>
      </div>
      <div class="panel-section">
        <h4>Connections</h4>
        ${groups.map(([type, list]) => `
          <details class="nb-group" ${list.length <= 8 ? 'open' : ''}>
            <summary><span class="sw" style="width:9px;height:9px;border-radius:50%;background:${NODE_TYPES[type].color}"></span>${esc(NODE_TYPES[type].label)} <span class="muted">(${list.length})</span></summary>
            <div class="nb-list">
              ${list.slice(0, 40).map((n) => `<div class="nb-item" data-id="${esc(n.id)}" title="${esc(n.relation)} · ${n.count}×"><span>${esc(n.label)}</span><span class="muted small">${n.count}×</span></div>`).join('')}
            </div>
          </details>`).join('')}
      </div>`;
    HG.icons();
    $('ins-expand').onclick = () => expand(id);
    $('ins-focus').onclick = () => focus(id);
    $('ins-copy').onclick = () => HG.copy(d.key);
    $('inspector').insertAdjacentHTML('beforeend', associatedSessions(d.sessions));
    $('inspector').querySelectorAll('.nb-item[data-id]').forEach((el) => el.addEventListener('click', () => {
      const target = cy.getElementById(el.dataset.id);
      if (target.nonempty()) { cy.animate({ center: { eles: target }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 300 }); target.select(); inspect(el.dataset.id); }
      else focus(el.dataset.id);
    }));
  }

  // ------------------------------------------------------------------ path finder
  async function resolve(text) {
    const t = text.trim();
    if (!t) return null;
    if (/^[A-Z]+:/.test(t)) return t;
    const hits = await api('/api/v1/graph/search?limit=1&q=' + encodeURIComponent(t));
    return hits.length ? hits[0].id : null;
  }

  async function tracePath() {
    const [from, to] = await Promise.all([resolve($('path-from').value), resolve($('path-to').value)]);
    if (!from || !to) { toast('Unknown indicator', 'Both ends must match an entity in the graph.', 'MEDIUM'); return; }
    loading(true);
    try {
      const view = await api(`/api/v1/graph/path?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
      if (!view.nodes.length) { toast('No connection found', 'These entities are not linked within 8 hops.'); return; }
      render(view, `${view.meta.hops}-hop connection`);
      cy.style(HGGraph.style(Object.assign(opts(), { arrows: false, edgeLabels: true })));
      cy.layout({ name: 'breadthfirst', directed: false, roots: cy.getElementById(from), spacingFactor: 1.3, padding: 50, animate: true }).run();
      cy.elements().addClass('path');
      toast('Hidden link traced', `${view.meta.hops} hops between the two indicators.`);
    } finally { loading(false); }
  }

  // ------------------------------------------------------------------ live growth
  on('attack', async (e) => {
    if (!liveGrowth || !cy) return;
    const id = 'IP:' + e.srcIp;
    if (cy.getElementById(id).nonempty()) {
      cy.getElementById(id).addClass('new');
      setTimeout(() => cy.getElementById(id).removeClass('new'), 1500);
      return;
    }
    const view = await api('/api/v1/graph/ego?depth=1&limit=40&id=' + encodeURIComponent(id));
    const els = HGGraph.toElements(view, opts()).filter((el) => cy.getElementById(el.data.id).empty()
      && (el.group === 'edges' || selectedTypes.has(el.data.type)));
    const valid = els.filter((el) => el.group === 'nodes' || (
      (cy.getElementById(el.data.source).nonempty() || els.some((n) => n.data.id === el.data.source)) &&
      (cy.getElementById(el.data.target).nonempty() || els.some((n) => n.data.id === el.data.target))));
    const added = cy.add(valid);
    added.nodes().addClass('new');
    setTimeout(() => added.removeClass('new'), 2500);
    cy.layout({ name: 'cose', animate: 'end', randomize: false, fit: false, numIter: 250, idealEdgeLength: () => 70, nodeRepulsion: () => 9000 }).run();
    updateStats('live');
  });

  // ------------------------------------------------------------------ wiring
  function wire() {
    $('apply').onclick = load;
    $('reset').onclick = () => {
      selectedTypes = new Set(DEFAULT_TYPES);
      document.querySelectorAll('#type-toggles input').forEach((i) => { i.checked = selectedTypes.has(i.value); });
      ['f-honeypot', 'f-community'].forEach((id) => { $(id).value = ''; });
      $('f-since').value = '0'; $('f-risk').value = 0; $('f-risk-val').textContent = '0';
      $('f-limit').value = 30; $('f-limit-val').textContent = '30';
      load();
    };
    $('f-layout').onchange = () => layout($('f-layout').value);
    $('f-size').onchange = $('f-labels').onchange = $('f-community-color').onchange = () => {
      const o = opts();
      cy.nodes().forEach((n) => {
        const fresh = HGGraph.toElements({ nodes: [n.data('raw')], edges: [] }, o)[0];
        n.data('size', fresh.data.size);
      });
      cy.style(HGGraph.style(o));
    };
    $('fit').onclick = () => cy.animate({ fit: { padding: 30 } }, { duration: 300 });
    $('zoom-in').onclick = () => cy.zoom({ level: cy.zoom() * 1.25, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
    $('zoom-out').onclick = () => cy.zoom({ level: cy.zoom() / 1.25, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
    $('relayout').onclick = () => layout($('f-layout').value);
    $('path-btn').onclick = tracePath;
    $('find').addEventListener('input', (e) => {
      const q = e.target.value.trim().toLowerCase();
      cy.nodes().removeClass('match');
      if (q.length < 2) return;
      const m = cy.nodes().filter((n) => (n.data('full') || '').toLowerCase().includes(q) || n.id().toLowerCase().includes(q));
      m.addClass('match');
      if (m.length) cy.animate({ fit: { eles: m, padding: 120 } }, { duration: 300 });
    });
    $('export-png').onclick = () => {
      const png = cy.png({ full: true, scale: 2, bg: HG.cssVar('--surface') });
      const a = document.createElement('a');
      a.href = png; a.download = 'honeygraph-attack-graph.png'; a.click();
    };
    $('live-grow').onclick = () => {
      liveGrowth = !liveGrowth;
      $('live-grow').classList.toggle('btn-primary', liveGrowth);
      $('live-grow').querySelector('span').textContent = 'Live growth: ' + (liveGrowth ? 'on' : 'off');
      if (liveGrowth) toast('Live growth enabled', 'New attackers will appear on the canvas as sensors report them.');
    };
  }

  (async function init() {
    initCy();
    wire();
    await initFilters();
    if (params.get('focus')) focus(params.get('focus')); else load();
  })();
})();
