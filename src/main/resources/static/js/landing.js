/* Landing page: animated attack-graph hero, live counters, reveal-on-scroll */
(function () {
  'use strict';
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const TYPES = [
    ['Attacker IP', '#ffb4ab'], ['Honeypot', '#ffbd5c'], ['Service', '#c2a878'], ['ATT&CK Technique', '#d3a6c4'],
    ['Malware', '#ee7259'], ['Distribution URL', '#ffb597'], ['Country', '#a4d4b0'], ['ASN', '#7fa886'], ['Credential', '#e0d3bd']
  ];

  if (window.lucide) lucide.createIcons();
  document.getElementById('model-types').innerHTML = TYPES.map(([n, c]) => `<div class="mt"><i style="background:${c}"></i>${n}</div>`).join('');

  // nav border on scroll
  const nav = document.getElementById('nav');
  const onScroll = () => nav.classList.toggle('scrolled', window.scrollY > 8);
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();

  // reveal on scroll
  const io = 'IntersectionObserver' in window ? new IntersectionObserver((entries) => {
    entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } });
  }, { threshold: 0.12 }) : null;
  document.querySelectorAll('.reveal').forEach((el, i) => {
    el.style.transitionDelay = (i % 4) * 60 + 'ms';
    if (io && !reduced) io.observe(el); else el.classList.add('in');
  });

  // live counters
  fetch('/api/v1/public/stats').then((r) => r.json()).then((s) => {
    document.querySelectorAll('[data-count]').forEach((el) => countUp(el, s[el.dataset.count] || 0));
  }).catch(() => { /* counters stay at 0 */ });

  function countUp(el, target) {
    const fmt = new Intl.NumberFormat();
    if (reduced) { el.textContent = fmt.format(target); return; }
    const start = performance.now();
    const dur = 1400;
    const tick = (now) => {
      const p = Math.min(1, (now - start) / dur);
      el.textContent = fmt.format(Math.round(target * (1 - Math.pow(1 - p, 3))));
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  // ------------------------------------------------------------------ hero graph
  const canvas = document.getElementById('hero-canvas');
  const ctx = canvas.getContext('2d');
  let W = 0, H = 0, dpr = 1;
  const nodes = [];
  const edges = [];
  const pulses = [];

  function resize() {
    const r = canvas.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = r.width; H = r.height;
    canvas.width = W * dpr; canvas.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function build() {
    nodes.length = 0; edges.length = 0;
    const cx = W / 2, cy = H / 2;
    const hp = [];
    for (let i = 0; i < 5; i++) {
      const a = (i / 5) * Math.PI * 2 - Math.PI / 2;
      hp.push(add('#ffbd5c', cx + Math.cos(a) * W * 0.17, cy + Math.sin(a) * H * 0.17, 9, true));
    }
    const malware = [];
    for (let i = 0; i < 4; i++) malware.push(add('#ee7259', cx + (Math.random() - .5) * W * .5, cy + (Math.random() - .5) * H * .5, 5.5));
    const urls = malware.map((m) => add('#ffb597', m.x + (Math.random() - .5) * 60, m.y + (Math.random() - .5) * 60, 4.5));
    malware.forEach((m, i) => link(m, urls[i]));
    const techs = [];
    for (let i = 0; i < 5; i++) techs.push(add('#d3a6c4', Math.random() * W, Math.random() * H, 4.5));
    // attackers grouped in clusters (botnets) around the edge
    for (let c = 0; c < 4; c++) {
      const a = (c / 4) * Math.PI * 2 + 0.6;
      const gx = cx + Math.cos(a) * W * 0.36, gy = cy + Math.sin(a) * H * 0.34;
      for (let i = 0; i < 7; i++) {
        const ip = add('#ffb4ab', gx + (Math.random() - .5) * 90, gy + (Math.random() - .5) * 80, 3.6);
        link(ip, hp[(c + (i % 2)) % hp.length]);
        if (Math.random() < .6) link(ip, malware[c]);
        if (Math.random() < .4) link(ip, techs[(c + i) % techs.length]);
        if (Math.random() < .25) link(ip, add('#e0d3bd', ip.x + (Math.random() - .5) * 40, ip.y + (Math.random() - .5) * 40, 2.6));
      }
    }
    for (let i = 0; i < 10; i++) { // lone scanners
      const ip = add('#ffb4ab', Math.random() * W, Math.random() * H, 3);
      link(ip, hp[i % hp.length]);
    }
  }

  function add(color, x, y, r, fixed) {
    const n = { color, x, y, ox: x, oy: y, r, fixed, ph: Math.random() * Math.PI * 2 };
    nodes.push(n);
    return n;
  }
  function link(a, b) { edges.push({ a, b }); }

  function draw(t) {
    ctx.clearRect(0, 0, W, H);
    const dark = getComputedStyle(document.documentElement).colorScheme === 'dark';
    for (const n of nodes) {
      if (!n.fixed) {
        n.x = n.ox + Math.sin(t / 1800 + n.ph) * 6;
        n.y = n.oy + Math.cos(t / 2200 + n.ph) * 6;
      }
    }
    ctx.lineWidth = 1;
    ctx.strokeStyle = dark ? 'rgba(148,163,184,.16)' : 'rgba(15,23,42,.12)';
    ctx.beginPath();
    for (const e of edges) { ctx.moveTo(e.a.x, e.a.y); ctx.lineTo(e.b.x, e.b.y); }
    ctx.stroke();

    // attack pulses travelling along edges
    if (!reduced && Math.random() < 0.18 && pulses.length < 26) {
      const e = edges[Math.floor(Math.random() * edges.length)];
      pulses.push({ e, p: 0, speed: 0.008 + Math.random() * 0.012 });
    }
    for (let i = pulses.length - 1; i >= 0; i--) {
      const pl = pulses[i];
      pl.p += pl.speed;
      if (pl.p >= 1) { pulses.splice(i, 1); continue; }
      const x = pl.e.a.x + (pl.e.b.x - pl.e.a.x) * pl.p;
      const y = pl.e.a.y + (pl.e.b.y - pl.e.a.y) * pl.p;
      ctx.strokeStyle = 'rgba(245,181,68,.5)';
      ctx.beginPath(); ctx.moveTo(pl.e.a.x, pl.e.a.y); ctx.lineTo(x, y); ctx.stroke();
      ctx.fillStyle = '#ffc65c';
      ctx.beginPath(); ctx.arc(x, y, 2.2, 0, Math.PI * 2); ctx.fill();
    }

    for (const n of nodes) {
      if (n.fixed) {
        const glow = 14 + Math.sin(t / 500 + n.ph) * 4;
        ctx.fillStyle = 'rgba(245,158,11,.14)';
        ctx.beginPath(); ctx.arc(n.x, n.y, glow, 0, Math.PI * 2); ctx.fill();
        hexagon(n.x, n.y, n.r, n.color);
      } else {
        ctx.fillStyle = n.color;
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2); ctx.fill();
      }
    }
  }

  function hexagon(x, y, r, color) {
    ctx.fillStyle = color;
    ctx.beginPath();
    for (let i = 0; i < 6; i++) {
      const a = Math.PI / 3 * i - Math.PI / 2;
      ctx.lineTo(x + Math.cos(a) * r, y + Math.sin(a) * r);
    }
    ctx.closePath(); ctx.fill();
  }

  function loop(t) { draw(t); if (!reduced) requestAnimationFrame(loop); }

  resize(); build();
  requestAnimationFrame(loop);
  let rt;
  window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => { resize(); build(); if (reduced) draw(0); }, 150); });
})();
