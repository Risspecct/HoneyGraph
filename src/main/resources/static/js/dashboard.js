/* Dashboard: pipeline figures, activity, sensor health, findings, jobs and the threat landscape */
(function () {
  'use strict';
  const { api, post, num, compact, esc, timeAgo, time, flag, riskCell, ipLink, cssVar, on, toast,
    catBadge, provBadge, shortId, debounce } = HG;
  const $ = (id) => document.getElementById(id);
  const set = (id, v) => { $(id).textContent = v; };
  let hours = 0;
  const charts = {};

  // ------------------------------------------------------------------ headline figures
  async function loadOverview() {
    const o = await api('/api/v1/stats/overview');
    const c = o.correlation;
    const dash = (v) => v === null ? '–' : num(v);
    set('k-events', num(c.eventsIngested));
    set('k-events-foot', c.scope === 'SYNTHETIC' ? 'synthetic data' : 'real data');
    set('k-sessions', num(c.sessionsReconstructed));
    set('k-sessions-foot', c.syntheticSessions && c.realSessions
      ? `+ ${compact(c.syntheticSessions)} synthetic, kept apart` : `${compact(o.uniqueAttackers)} source IPs in graph`);
    set('k-candidates', dash(c.candidatePairs));
    set('k-correlated', dash(c.correlatedPairs));
    set('k-correlated-foot', c.analysed ? `${num(c.highCorrelations)} high category` : 'not analysed yet');
    set('k-alerts', num(o.openAlerts));
    set('k-alerts-foot', `${num(o.criticalSessions24h)} critical sessions in 24h`);
    set('k-sensors', `${o.sensorsOnline} / ${o.sensorsTotal}`);
    set('k-sensors-foot', o.sensorsHistorical ? `${o.sensorsHistorical} dataset-only sensors` : 'live sensors');

    const banner = $('banner');
    const analyze = $('analyze-btn');
    let text, warn = false, offer = false;
    if (!c.sessionsReconstructed) {
      text = 'No data yet. Import a Cowrie JSONL dataset under Dataset Imports, or connect a sensor.';
    } else if (!c.analysed) {
      text = 'Sessions are stored but have not been correlated yet.'; offer = true; warn = true;
    } else if (c.stale) {
      text = 'New sessions arrived after the last analysis. Correlation figures do not include them yet.'; offer = true; warn = true;
    } else {
      text = `Correlation figures are from the analysis of ${new Date(c.analyzedAt).toLocaleString()}. Candidate pairs are only comparisons; correlated pairs are findings.`;
    }
    if (c.scope === 'SYNTHETIC') { text = 'SYNTHETIC DATA: these figures come from the built-in simulator, not from real attacks. ' + text; warn = true; }
    if (c.analysed && !c.calibrated) { text += ' The data set is too small to calibrate the scoring model reliably.'; warn = true; }
    if (o.storage.healthy === false) { text = o.storage.status + ' — ' + text; warn = true; }
    $('banner-text').textContent = text;
    banner.classList.toggle('warn', warn);
    analyze.hidden = !offer;
    analyze.dataset.scope = c.scope;
  }

  // ------------------------------------------------------------------ activity
  async function loadActivity() {
    const a = await api('/api/v1/stats/activity?hours=' + hours);
    const span = a.from ? (new Date(a.to) - new Date(a.from)) / 3600000 : 0;
    const labels = a.labels.map((l) => new Date(l).toLocaleString(undefined, span > 48
      ? { month: 'short', day: 'numeric' } : { hour: '2-digit', minute: '2-digit' }));
    set('activity-sub', a.from
      ? `Sessions vs. correlated pairs · ${new Date(a.from).toLocaleDateString()} – ${new Date(a.to).toLocaleDateString()}`
      : 'No sessions yet');
    const datasets = [
      { label: 'Sessions', data: a.sessions, borderColor: cssVar('--accent'), backgroundColor: 'rgba(255,189,92,.10)', fill: true, tension: .3, borderWidth: 1.6, pointRadius: 0, yAxisID: 'y' },
      { label: 'Correlated pairs', data: a.correlatedPairs, borderColor: cssVar('--copper'), borderDash: [4, 3], tension: .3, borderWidth: 1.6, pointRadius: 0, yAxisID: 'y1' }
    ];
    if (charts.activity) {
      charts.activity.data = { labels, datasets };
      charts.activity.update('none');
      return;
    }
    charts.activity = new Chart($('activity-chart'), {
      type: 'line', data: { labels, datasets },
      options: {
        maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
        scales: {
          x: { grid: { display: false }, ticks: { maxTicksLimit: 8 } },
          y: { beginAtZero: true, title: { display: true, text: 'sessions' }, grid: { color: cssVar('--border') } },
          y1: { beginAtZero: true, position: 'right', title: { display: true, text: 'pairs' }, grid: { display: false } }
        },
        plugins: { legend: { align: 'start' } }
      }
    });
  }

  // ------------------------------------------------------------------ sensors, findings, jobs
  const STATUS = { ONLINE: 'Online', IDLE: 'Idle', OFFLINE: 'Offline', HISTORICAL: 'Dataset' };
  async function loadSensors() {
    const list = await api('/api/v1/sensors');
    $('sensor-health').innerHTML = list.map(({ sensor: s, status, demo }) => `
      <a class="row-box" href="/app/sessions?honeypot=${encodeURIComponent(s.id)}" style="color:inherit;text-decoration:none">
        <div class="grow">
          <div class="name truncate">${esc(s.id)}</div>
          <div class="small muted truncate">${demo ? 'Demo sensor · ' : ''}${esc(s.type)} · ${num(s.events)} events</div>
        </div>
        <span class="badge status-${status}"><span class="dot"></span>${STATUS[status]}</span>
      </a>`).join('') || '<div class="empty">No sensors registered</div>';
  }

  async function loadFindings() {
    const page = await api('/api/v1/correlations?limit=6');
    $('findings').innerHTML = page.items.map((p) => `
      <tr class="clickable" data-href="/app/correlations?id=${encodeURIComponent(p.id)}">
        <td class="mono amber nowrap">${esc(shortId(p.sessionA.id))} ↔ ${esc(shortId(p.sessionB.id))}</td>
        <td>${esc(p.driver)}</td>
        <td>${provBadge(p.sessionA.provenance)}</td>
        <td>${catBadge(p.category)}</td>
        <td class="num mono">${p.score.toFixed(2)}</td>
      </tr>`).join('') || '<tr><td colspan="5" class="empty">No correlations yet</td></tr>';
    $('findings').querySelectorAll('[data-href]').forEach((r) => r.addEventListener('click', () => { location.href = r.dataset.href; }));
  }

  const JOB_BADGE = { RUNNING: 'badge-amber', QUEUED: 'badge-muted', COMPLETED: 'badge-ok', FAILED: 'badge-danger' };
  async function loadJobs() {
    const jobs = await api('/api/v1/jobs');
    const active = jobs.filter((j) => j.status === 'RUNNING' || j.status === 'QUEUED').length;
    set('queue', `Queue: ${active} active`);
    $('jobs').innerHTML = jobs.slice(0, 5).map((j) => `
      <a class="row-box" href="/app/jobs#${j.id}" style="color:inherit;text-decoration:none">
        <div class="grow">
          <div class="name truncate">${esc(j.fileName || 'Correlation analysis (' + j.scope.toLowerCase() + ')')}</div>
          <div class="small muted truncate">${j.status === 'FAILED' ? esc(j.failure)
            : j.status === 'COMPLETED' ? `${j.type === 'IMPORT' ? num(j.events) + ' events · ' : ''}${timeAgo(j.finishedAt)}`
              : esc(j.stage.toLowerCase()) + (j.progress !== null ? ' · ' + Math.round(j.progress) + '%' : '')}</div>
        </div>
        <span class="badge ${JOB_BADGE[j.status]}"><span class="dot"></span>${j.status.charAt(0) + j.status.slice(1).toLowerCase()}</span>
      </a>`).join('') || '<div class="empty">No jobs yet<br><a href="/app/datasets">Import a dataset</a></div>';
  }

  // ------------------------------------------------------------------ threat landscape
  async function loadLandscape() {
    const [kill, actors, tech] = await Promise.all([
      api('/api/v1/stats/killchain'), api('/api/v1/actors?limit=6'), api('/api/v1/stats/techniques')]);
    const max = Math.max(1, ...kill.map((s) => s.count));
    $('killchain').innerHTML = kill.map((s, i) => `
      <div class="kc-row" title="${esc(s.description)}">
        <span class="kc-name">${i + 1}. ${esc(s.label)}</span>
        <span class="kc-bar"><i style="width:${(s.count / max * 100).toFixed(1)}%"></i></span>
        <span class="kc-num">${num(s.count)}</span>
      </div>`).join('');
    $('top-actors').innerHTML = actors.map((a) => `
      <tr class="clickable" data-href="/app/actors/${encodeURIComponent(a.ip)}">
        <td>${ipLink(a.ip)}<div class="small muted truncate" style="max-width:170px">${esc(a.asnOrg || a.country)}</div></td>
        <td>${riskCell(a.risk)}</td>
        <td class="num">${num(a.sessions)}</td>
      </tr>`).join('') || '<tr><td colspan="3" class="empty">No attackers yet</td></tr>';
    $('top-actors').querySelectorAll('[data-href]').forEach((r) => r.addEventListener('click', () => { location.href = r.dataset.href; }));

    const top = tech.filter((t) => t.observations > 0).sort((a, b) => b.attackers - a.attackers).slice(0, 8);
    const data = {
      labels: top.map((t) => t.id), datasets: [{ label: 'Attackers', data: top.map((t) => t.attackers), backgroundColor: 'rgba(229,160,50,.75)', borderRadius: 2, maxBarThickness: 16 }]
    };
    if (charts.tech) { charts.tech.data = data; charts.tech.update('none'); return; }
    charts.tech = new Chart($('tech-chart'), {
      type: 'bar', data,
      options: {
        indexAxis: 'y', maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { callbacks: { title: (items) => { const t = top[items[0].dataIndex]; return t ? t.id + ' ' + t.name : ''; } } } },
        scales: { x: { beginAtZero: true, grid: { color: cssVar('--border') } }, y: { grid: { display: false } } }
      }
    });
  }

  // ------------------------------------------------------------------ map and live feed
  let map, arcLayer;
  async function initMap() {
    if (!window.L) return;
    map = L.map('map', { worldCopyJump: true, scrollWheelZoom: false }).setView([22, 40], 2);
    L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', { attribution: '&copy; OpenStreetMap contributors', maxZoom: 8 }).addTo(map);
    arcLayer = L.layerGroup().addTo(map);
    const geo = await api('/api/v1/stats/geo');
    const located = geo.origins.filter((o) => o.lat !== undefined);
    const max = Math.max(1, ...located.map((o) => o.sessions));
    located.forEach((o) => {
      L.circleMarker([o.lat, o.lon], { radius: 4 + 16 * Math.sqrt(o.sessions / max), color: '#ffb597', weight: 1, fillColor: '#ffb597', fillOpacity: .25 })
        .bindPopup(`<b>${esc(o.country)}</b><br>${num(o.sessions)} sessions · ${num(o.attackers)} attackers`).addTo(map);
    });
    geo.sensors.filter((s) => s.lat || s.lon).forEach((s) => {
      L.marker([s.lat, s.lon], { icon: L.divIcon({ className: '', html: '<div class="sensor-marker"></div>', iconSize: [12, 12] }) })
        .bindPopup(`<b>${esc(s.name)}</b><br>${esc(s.location)}`).addTo(map);
    });
  }

  function arc(from, to, color) {
    if (!map) return;
    const [lat1, lon1] = from; const [lat2, lon2] = to;
    const midLat = (lat1 + lat2) / 2 + Math.abs(lon2 - lon1) * 0.18;
    const midLon = (lon1 + lon2) / 2;
    const points = [];
    for (let t = 0; t <= 1.0001; t += 0.05) {
      points.push([(1 - t) * (1 - t) * lat1 + 2 * (1 - t) * t * midLat + t * t * lat2,
        (1 - t) * (1 - t) * lon1 + 2 * (1 - t) * t * midLon + t * t * lon2]);
    }
    const line = L.polyline(points, { color, weight: 1.6, opacity: .9, dashArray: '6 6', className: 'attack-arc' }).addTo(arcLayer);
    setTimeout(() => arcLayer.removeLayer(line), 4000);
  }

  const feed = $('feed');
  let recent = [];
  function addFeed(e) {
    const div = document.createElement('div');
    div.className = 'feed-item';
    div.innerHTML = `
      <span class="sev-bar ${esc(e.severity)}"></span>
      <div style="min-width:0">
        <div class="truncate">${flag(e.countryCode)} ${ipLink(e.srcIp)} <span class="muted">→</span> <b>${esc(e.honeypot)}</b></div>
        <div class="small muted truncate">${e.provenance === 'SYNTHETIC' ? 'SYNTHETIC · ' : ''}${esc(e.service)} · ${esc((e.techniques || []).slice(0, 3).join(', '))}</div>
      </div>
      <span class="t">${time(e.ts)}</span>`;
    feed.prepend(div);
    while (feed.children.length > 40) feed.lastChild.remove();
    recent.push(Date.now());
  }

  async function seedFeed() {
    const sessions = await api('/api/v1/sessions?limit=12');
    sessions.reverse().forEach((s) => addFeed({
      srcIp: s.srcIp, countryCode: s.countryCode, honeypot: s.honeypotId, service: s.service,
      techniques: s.techniques, severity: s.severity, ts: s.timestamp, provenance: s.provenance
    }));
    recent = [];
    if (!feed.children.length) feed.innerHTML = '<div class="empty">No sessions yet</div>';
  }

  setInterval(() => {
    const cutoff = Date.now() - 60000;
    recent = recent.filter((t) => t > cutoff);
    set('feed-rate', recent.length ? `${recent.length} sessions in the last minute` : 'waiting for live events…');
  }, 2000);

  on('attack', (e) => {
    feed.querySelector('.empty')?.remove();
    addFeed(e);
    if (e.lat !== undefined && e.lat !== null && e.hpLat !== undefined) arc([e.lat, e.lon], [e.hpLat, e.hpLon], '#ffbd5c');
  });
  const refreshFindings = debounce(() => { loadOverview(); loadActivity(); loadFindings(); loadJobs(); loadSensors(); }, 600);
  on('job', refreshFindings);

  // ------------------------------------------------------------------ controls
  $('range-tabs').addEventListener('click', (e) => {
    const b = e.target.closest('[data-h]');
    if (!b) return;
    document.querySelectorAll('#range-tabs .tab').forEach((t) => t.classList.toggle('active', t === b));
    hours = +b.dataset.h;
    loadActivity();
  });
  $('analyze-btn').addEventListener('click', async () => {
    await post('/api/v1/correlations/analyze?scope=' + $('analyze-btn').dataset.scope);
    toast('Analysis started', 'Figures update when the job finishes.');
    $('analyze-btn').hidden = true;
    loadJobs();
  });
  $('burst-btn')?.addEventListener('click', async () => {
    await post('/api/v1/simulator/burst?count=40');
    toast('Synthetic wave injected', '40 synthetic sessions are being ingested.');
  });

  loadOverview(); loadActivity(); loadSensors(); loadFindings(); loadJobs(); loadLandscape(); initMap(); seedFeed();
  setInterval(() => { loadOverview(); loadJobs(); }, 5000);
  setInterval(() => { loadActivity(); loadSensors(); loadFindings(); loadLandscape(); }, 20000);
})();
