/* Shared Cytoscape styling and element conversion for every graph view */
(function () {
  'use strict';
  const SHAPES = {
    IP: 'ellipse', HONEYPOT: 'round-hexagon', SERVICE: 'round-rectangle', TECHNIQUE: 'round-diamond',
    MALWARE: 'round-octagon', URL: 'round-triangle', COUNTRY: 'ellipse', ASN: 'barrel', CREDENTIAL: 'round-tag'
  };
  const COMMUNITY_COLORS = ['#ffbd5c', '#ffb597', '#a4d4b0', '#ee7259', '#d3a6c4', '#c2a878', '#e5a032', '#7fa886',
    '#ffdad6', '#b5651d', '#d9c27e', '#a8756a', '#cbd8a6', '#e8935c', '#8f9779', '#c98aa0'];

  function shortLabel(n) {
    let l = n.label || n.key || n.id;
    if (n.type === 'TECHNIQUE') l = n.key;
    if (n.type === 'MALWARE') l = (n.props && n.props.filename) || l;
    if (n.type === 'URL') { try { const u = new URL(n.key); l = u.host + u.pathname; } catch (e) { /* keep */ } }
    return l.length > 26 ? l.slice(0, 24) + '…' : l;
  }

  function toElements(view, opts = {}) {
    const sizeBy = opts.sizeBy || 'pageRank';
    const degree = {};
    (view.edges || []).forEach((e) => { degree[e.source] = (degree[e.source] || 0) + 1; degree[e.target] = (degree[e.target] || 0) + 1; });
    const nodes = (view.nodes || []).map((n) => {
      let metric = sizeBy === 'hits' ? Math.log2(1 + n.hits) / 10 : sizeBy === 'degree' ? Math.log2(1 + (degree[n.id] || 0)) / 6 : Math.sqrt(n.pageRank || 0);
      metric = Math.max(0, Math.min(1, metric));
      const base = n.type === 'HONEYPOT' ? 34 : n.type === 'IP' ? 18 : 16;
      const cc = n.community ? COMMUNITY_COLORS[(n.community - 1) % COMMUNITY_COLORS.length] : '#9c9183';
      return {
        group: 'nodes',
        data: {
          id: n.id, type: n.type, label: shortLabel(n), full: n.label, color: n.color, ccolor: n.type === 'IP' ? cc : n.color,
          size: base + metric * 34, risk: n.risk, raw: n
        }
      };
    });
    const max = Math.max(1, ...(view.edges || []).map((e) => e.count));
    const edges = (view.edges || []).map((e) => ({
      group: 'edges',
      data: { id: e.id, source: e.source, target: e.target, type: e.type, count: e.count, w: 0.8 + 4 * Math.log1p(e.count) / Math.log1p(max) }
    }));
    return nodes.concat(edges);
  }

  function style(opts = {}) {
    const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
    const colorKey = opts.communityColor ? 'data(ccolor)' : 'data(color)';
    return [
      {
        selector: 'node',
        style: {
          'background-color': colorKey, 'width': 'data(size)', 'height': 'data(size)',
          'shape': (ele) => SHAPES[ele.data('type')] || 'ellipse',
          'label': opts.labels === false ? '' : 'data(label)',
          'font-family': 'Commissioner, sans-serif', 'font-size': 9, 'font-weight': 600,
          'color': css('--text-2'), 'text-valign': 'bottom', 'text-margin-y': 4,
          'text-background-color': css('--surface'), 'text-background-opacity': 0.75, 'text-background-padding': 1.5,
          'text-background-shape': 'roundrectangle', 'min-zoomed-font-size': 7,
          'border-width': 2, 'border-color': css('--surface'), 'border-opacity': 0.9,
          'overlay-opacity': 0, 'transition-property': 'opacity, border-width', 'transition-duration': '150ms'
        }
      },
      { selector: 'node[type="HONEYPOT"]', style: { 'border-width': 3, 'border-color': '#ffe3b5', 'font-size': 11, 'font-weight': 800 } },
      { selector: 'node[risk >= 75]', style: { 'border-color': css('--sev-critical'), 'border-width': 3 } },
      {
        selector: 'edge',
        style: {
          'width': 'data(w)', 'line-color': css('--border-strong'), 'opacity': 0.55,
          'curve-style': opts.haystack ? 'haystack' : 'bezier', 'haystack-radius': 0.4,
          'target-arrow-shape': opts.arrows ? 'triangle' : 'none', 'target-arrow-color': css('--border-strong'), 'arrow-scale': 0.7,
          'label': opts.edgeLabels ? 'data(type)' : '', 'font-size': 7, 'color': css('--muted'), 'text-rotation': 'autorotate',
          'text-background-color': css('--surface'), 'text-background-opacity': 0.8
        }
      },
      { selector: 'edge[type="DOWNLOADED"], edge[type="HOSTED_ON"]', style: { 'line-color': '#ee7259', 'target-arrow-color': '#ee7259', 'opacity': 0.75 } },
      { selector: 'edge[type="ATTACKED"]', style: { 'line-color': '#e5a032', 'target-arrow-color': '#e5a032', 'opacity': 0.6 } },
      { selector: 'node:selected', style: { 'border-width': 4, 'border-color': css('--accent'), 'z-index': 99 } },
      { selector: '.faded', style: { 'opacity': 0.1, 'text-opacity': 0 } },
      { selector: '.hl', style: { 'opacity': 1, 'z-index': 50 } },
      { selector: 'edge.hl', style: { 'line-color': css('--accent'), 'target-arrow-color': css('--accent'), 'opacity': 0.95 } },
      { selector: '.path', style: { 'border-color': css('--accent'), 'border-width': 4, 'line-color': css('--accent'), 'width': 4, 'opacity': 1 } },
      { selector: '.match', style: { 'border-color': css('--link'), 'border-width': 5 } },
      { selector: '.new', style: { 'border-color': '#a4d4b0', 'border-width': 5 } }
    ];
  }

  function legend(el, types) {
    el.innerHTML = Object.entries(HG.NODE_TYPES)
      .filter(([k]) => !types || types.includes(k))
      .map(([, t]) => `<span><i style="background:${t.color}"></i>${t.label}</span>`).join('');
  }

  /** Neighbourhood highlight on hover/select. */
  function bindHighlight(cy) {
    const clear = () => cy.elements().removeClass('faded hl');
    cy.on('mouseover', 'node', (e) => {
      const nb = e.target.closedNeighborhood();
      cy.elements().addClass('faded');
      nb.removeClass('faded').addClass('hl');
    });
    cy.on('mouseout', 'node', clear);
  }

  window.HGGraph = { toElements, style, legend, bindHighlight, SHAPES, COMMUNITY_COLORS };
})();
