// Network map: the internet, your router (or Postern, in gateway mode) and
// each network as a box with its devices inside, grouped by kind. Click a
// device for a popup with its details and everything you can change; the
// map fades the devices it can't reach. Drag a device onto another network
// to move it. Lines under the networks say which can reach which.
(function () {
  'use strict';
  var M = window.NETMAP;
  if (!M) return;
  var NS = 'http://www.w3.org/2000/svg';
  var svg = document.getElementById('nm-svg');
  var wrap = document.getElementById('nm-wrap');
  var canvas = document.getElementById('nm-canvas');
  var pop = document.getElementById('nm-pop');
  var detail = document.getElementById('nm-detail');
  var toast = document.getElementById('nm-toast');
  var find = document.getElementById('nm-find');

  var CARD_W = 200, CARD_H = 50, GAP = 10, PAD = 16, HEAD = 56, GROUP_H = 26, BOX_GAP = 36, SIDE = 24, TOP = 18;
  var zoom = 1, filter = 'all', query = '';
  try { zoom = parseFloat(localStorage.getItem('nm-zoom')) || 1; } catch (e) {}

  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function text(parent, x, y, s, cls, anchor) {
    var t = el('text', { x: x, y: y, 'class': cls || '', 'text-anchor': anchor || 'start', 'dominant-baseline': 'central' }, parent);
    t.textContent = s;
    return t;
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function short(s, n) { s = String(s || ''); return s.length > n ? s.slice(0, Math.max(1, n - 1)) + '…' : s; }
  function zoneByID(id) { for (var i = 0; i < M.zones.length; i++) if (M.zones[i].id === id) return M.zones[i]; return null; }
  function groupOf(id) { for (var i = 0; i < M.groups.length; i++) if (M.groups[i].id === id) return M.groups[i]; return M.groups[M.groups.length - 1]; }
  function linked(a, b) { return M.links.some(function (l) { return l[0] === a && l[1] === b; }); }
  function modeOf(a, b) {
    var ab = linked(a.id, b.id), ba = linked(b.id, a.id);
    return ab && ba ? 'both' : ab ? 'out' : ba ? 'in' : 'apart';
  }
  function isNew(d) { return !d.ownerID && !d.catID && !d.custom && !d.router && !d.self; }
  function say(msg) {
    toast.textContent = msg;
    toast.classList.add('show');
    clearTimeout(say.t);
    say.t = setTimeout(function () { toast.classList.remove('show'); }, 4500);
  }
  function post(url, params) {
    return fetch(url, { method: 'POST', body: params instanceof FormData ? params : new URLSearchParams(params), credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (r) {
        return r.json().catch(function () { return { ok: r.ok }; }).then(function (j) {
          if (!r.ok || j.ok === false) throw new Error(j.msg || 'That didn’t save. Try again.');
          return j;
        });
      });
  }

  // The device the top of the map hangs from: your router (or Postern itself in gateway mode).
  function hubIndex() {
    for (var i = 0; i < M.devices.length; i++) if (M.gateway ? M.devices[i].self : M.devices[i].router) return i;
    return -1;
  }

  // ---- layout ----
  var boxes, cards, cardEls, pairs, linkLayer, hub, hubEl;
  function layout() {
    boxes = []; cards = []; pairs = [];
    hub = hubIndex();
    var avail = Math.max(320, (wrap.clientWidth || 900) / zoom);
    M.zones.forEach(function (z) {
      var devs = [];
      M.devices.forEach(function (d, i) { if (d.zone === z.id && i !== hub) devs.push(i); });
      var groups = [];
      M.groups.forEach(function (g) {
        var inG = devs.filter(function (i) { return (M.devices[i].kind || 'other') === g.id; });
        inG.sort(function (a, b) { return (M.devices[b].online - M.devices[a].online) || M.devices[a].name.localeCompare(M.devices[b].name); });
        if (inG.length) groups.push({ g: g, devs: inG });
      });
      boxes.push({ z: z, devs: devs, groups: groups, cols: 1, partners: [] });
    });
    // Give columns to the tallest networks until the row fills the screen.
    function widthOf(b) { return b.cols * CARD_W + (b.cols - 1) * GAP + 2 * PAD; }
    function rowsOf(b, cols) {
      var r = 0;
      b.groups.forEach(function (g) { r += Math.ceil(g.devs.length / cols); });
      return r + b.groups.length * (GROUP_H / (CARD_H + GAP));
    }
    function total() { return boxes.reduce(function (s, b) { return s + widthOf(b); }, 0) + (boxes.length - 1) * BOX_GAP + 2 * SIDE; }
    for (var guard = 0; guard < 60; guard++) {
      var best = null, gain = 0;
      boxes.forEach(function (b) {
        var biggest = b.groups.reduce(function (m, g) { return Math.max(m, g.devs.length); }, 0);
        if (b.cols >= Math.max(1, biggest)) return;
        var g2 = rowsOf(b, b.cols) - rowsOf(b, b.cols + 1);
        if (g2 > gain) { gain = g2; best = b; }
      });
      if (!best || total() + CARD_W + GAP > avail) break;
      best.cols++;
    }
    var x = 0, maxH = 0;
    boxes.forEach(function (b) {
      b.w = widthOf(b);
      var h = HEAD;
      b.groups.forEach(function (g) { h += GROUP_H + Math.ceil(g.devs.length / b.cols) * (CARD_H + GAP); });
      b.h = h + PAD - (b.groups.length ? GAP : 0) + (b.devs.length ? 0 : CARD_H + 10);
      b.x = x;
      x += b.w + BOX_GAP;
      maxH = Math.max(maxH, b.h);
    });
    var rowW = x - BOX_GAP;
    var W = Math.max(rowW + 2 * SIDE, Math.min(avail, 720));
    var off = (W - rowW) / 2;
    var hubY = TOP + 66, busY = hubY + 60 + 24, boxY = busY + 24;
    boxes.forEach(function (b, bi) {
      b.x += off; b.y = boxY; b.i = bi;
      var y = b.y + HEAD;
      b.groups.forEach(function (g) {
        g.y = y;
        y += GROUP_H;
        g.devs.forEach(function (di, k) {
          var col = k % b.cols, row = Math.floor(k / b.cols);
          cards[di] = { x: b.x + PAD + col * (CARD_W + GAP), y: y + row * (CARD_H + GAP), box: b };
        });
        y += Math.ceil(g.devs.length / b.cols) * (CARD_H + GAP);
      });
    });
    var base = boxY + maxH + 20, maxDepth = 0;
    if (M.vlans) {
      for (var i = 0; i < boxes.length; i++) for (var j = i + 1; j < boxes.length; j++) {
        var depth = 34 + (j - i - 1) * 44;
        maxDepth = Math.max(maxDepth, depth);
        var p = { a: boxes[i], b: boxes[j], depth: depth };
        pairs.push(p);
        boxes[i].partners.push({ p: p, other: j });
        boxes[j].partners.push({ p: p, other: i });
      }
      boxes.forEach(function (b) {
        b.partners.sort(function (u, v) { return u.other - v.other; });
        var n = b.partners.length;
        b.partners.forEach(function (q, k) {
          var px = b.x + b.w / 2 + (k - (n - 1) / 2) * 22;
          if (q.p.a === b) q.p.ax = px; else q.p.bx = px;
        });
      });
      pairs.forEach(function (p) { p.y = base + p.depth; });
    }
    return { W: W, H: base + (pairs.length ? maxDepth + 34 : 0) + 8, hubY: hubY, busY: busY };
  }

  // ---- drawing ----
  function draw() {
    svg.innerHTML = '';
    cardEls = [];
    var L = layout();
    svg.setAttribute('viewBox', '0 0 ' + L.W + ' ' + L.H);
    svg.style.width = Math.round(L.W * zoom) + 'px';
    svg.style.margin = L.W * zoom < wrap.clientWidth ? '0 auto' : '0';
    var cx = L.W / 2;

    var defs = el('defs', {}, svg);
    var mk = el('marker', { id: 'nm-arrow', viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' }, defs);
    el('path', { d: 'M1 1L9 5L1 9z', 'class': 'nm-arrowhead' }, mk);

    var net = el('g', { 'class': 'nm-node' }, svg);
    el('rect', { x: cx - 64, y: TOP, width: 128, height: 36, rx: 18 }, net);
    text(net, cx, TOP + 18, '🌐 Internet', 'nm-title', 'middle');
    el('line', { x1: cx, y1: TOP + 36, x2: cx, y2: L.hubY, 'class': 'nm-wire' }, svg);

    // the hub: your router, or Postern when it is the gateway
    var hd = hub >= 0 ? M.devices[hub] : null;
    hubEl = el('g', { 'class': 'nm-node gw' + (hd ? ' nm-hub' : ''), tabindex: hd ? 0 : -1, role: hd ? 'button' : 'img',
      'aria-label': hd ? hd.name + ', ' + hd.ip : 'Router' }, svg);
    el('rect', { x: cx - 120, y: L.hubY, width: 240, height: 60, rx: 12 }, hubEl);
    var hubTitle = M.gateway ? '🛡️ Postern (your gateway)' : '📡 ' + (hd ? hd.name : 'Your router');
    text(hubEl, cx, L.hubY + 22, short(hubTitle, 30), 'nm-title', 'middle');
    text(hubEl, cx, L.hubY + 41, M.gateway ? 'Enforcing the rules' : (hd ? hd.ip + ' · ' : '') + 'Postern is planning only', 'nm-sub', 'middle');
    if (hd) {
      cards[hub] = { x: cx - 120, y: L.hubY, w: 240, h: 60, hub: true };
      cardEls[hub] = hubEl;
      hubEl.addEventListener('click', function (e) { e.stopPropagation(); selectDevice(hub); });
      hubEl.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectDevice(hub); } });
    }
    el('line', { x1: cx, y1: L.hubY + 60, x2: cx, y2: L.busY, 'class': 'nm-wire' }, svg);
    if (boxes.length > 1) {
      el('line', { x1: boxes[0].x + boxes[0].w / 2, y1: L.busY, x2: boxes[boxes.length - 1].x + boxes[boxes.length - 1].w / 2, y2: L.busY, 'class': 'nm-wire' }, svg);
    }
    boxes.forEach(function (b) {
      var bx = boxes.length === 1 ? cx : b.x + b.w / 2;
      el('line', { x1: bx, y1: L.busY, x2: bx, y2: b.y, 'class': 'nm-wire' }, svg);
    });

    var connLayer = el('g', { 'class': 'nm-conns' }, svg);
    pairs.forEach(function (p) { drawPair(connLayer, p); });
    boxes.forEach(function (b) { drawBox(b); });
    linkLayer = el('g', { 'class': 'nm-links' }, svg);
    M.devices.forEach(function (d, i) { if (i !== hub) drawCard(d, i); });
    pairs.forEach(function (p) { drawPill(p); });
    applyFilter();
    counts();
  }

  function counts() {
    var on = 0, nw = 0;
    M.devices.forEach(function (d) { if (d.online) on++; if (isNew(d)) nw++; });
    document.getElementById('nm-count-all').textContent = M.devices.length;
    document.getElementById('nm-count-on').textContent = on;
    document.getElementById('nm-count-new').textContent = nw;
  }

  function drawPair(layer, p) {
    var mode = modeOf(p.a.z, p.b.z);
    var ay = p.a.y + p.a.h, by = p.b.y + p.b.h;
    var d = 'M' + p.ax + ' ' + ay + ' C' + p.ax + ' ' + p.y + ' ' + p.bx + ' ' + p.y + ' ' + p.bx + ' ' + by;
    if (mode === 'in') d = 'M' + p.bx + ' ' + by + ' C' + p.bx + ' ' + p.y + ' ' + p.ax + ' ' + p.y + ' ' + p.ax + ' ' + ay;
    var attrs = { d: d, 'class': 'nm-conn ' + mode };
    if (mode !== 'apart') attrs['marker-end'] = 'url(#nm-arrow)';
    if (mode === 'both') attrs['marker-start'] = 'url(#nm-arrow)';
    el('path', attrs, layer);
    p.mx = (p.ax + p.bx) / 2;
    p.my = 0.125 * ay + 0.75 * p.y + 0.125 * by;
    p.mode = mode;
  }
  function pillLabel(p) {
    return { both: '⇄ both ways', out: '→ one way', 'in': '← one way' }[p.mode] || '✕ apart';
  }
  function pairWords(p, mode) {
    var a = p.a.z.name, b = p.b.z.name;
    switch (mode) {
      case 'both': return [a + ' ⇄ ' + b, 'Devices on both can reach each other.'];
      case 'out': return [a + ' → ' + b, a + ' devices can reach ' + b + ' devices. ' + b + ' devices can only answer.'];
      case 'in': return [b + ' → ' + a, b + ' devices can reach ' + a + ' devices. ' + a + ' devices can only answer.'];
    }
    return ['Keep apart', 'Neither can reach the other.'];
  }
  function drawPill(p) {
    var label = pillLabel(p);
    var w = 26 + label.length * 6.6, h = 26;
    var g = el('g', { 'class': 'nm-pill ' + p.mode, tabindex: 0, role: 'button', 'aria-haspopup': 'true',
      'aria-label': p.a.z.name + ' and ' + p.b.z.name + ': ' + pairWords(p, p.mode)[1] + ' Change' }, svg);
    el('rect', { x: p.mx - w / 2, y: p.my - h / 2, width: w, height: h, rx: h / 2 }, g);
    text(g, p.mx, p.my + 0.5, label, 'nm-pilltext', 'middle');
    el('title', {}, g).textContent = pairWords(p, p.mode)[1] + ' Click to change.';
    g.addEventListener('click', function (e) { e.stopPropagation(); openPop(p, g); });
    g.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openPop(p, g); } });
  }

  function drawBox(b) {
    var g = el('g', { 'class': 'nm-zone zc-' + (b.z.color || 'slate') }, svg);
    b.g = g;
    el('rect', { x: b.x, y: b.y, width: b.w, height: b.h, rx: 14, 'class': 'zbox' }, g);
    var head = el('g', { 'class': 'zhead', tabindex: 0, role: 'button', 'aria-label': 'Network ' + b.z.name + ': details' }, g);
    el('rect', { x: b.x, y: b.y, width: b.w - (M.vlans && !b.z.main ? 100 : 0), height: HEAD - 10, rx: 14, 'class': 'zhit' }, head);
    var title = b.z.name + (b.z.vlan ? ' · VLAN ' + b.z.vlan : '');
    text(head, b.x + PAD, b.y + 20, short(title, Math.floor((b.w - 2 * PAD - (M.vlans && !b.z.main ? 92 : 0)) / 8)), 'nm-title');
    var on = b.devs.filter(function (i) { return M.devices[i].online; }).length;
    var sub = (b.z.subnet || (b.z.main ? 'your network' : 'no address range yet')) + ' · ' + b.devs.length + (b.devs.length === 1 ? ' device' : ' devices') + ', ' + on + ' online';
    text(head, b.x + PAD, b.y + 38, short(sub, Math.floor((b.w - 2 * PAD) / 6.2)), 'nm-sub');
    var openZone = function (e) { e.stopPropagation(); selectZone(b.z, head); };
    head.addEventListener('click', openZone);
    head.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openZone(e); } });
    b.groups.forEach(function (gr) {
      text(g, b.x + PAD, gr.y + GROUP_H / 2 - 2, gr.g.icon + '  ' + gr.g.label + ' · ' + gr.devs.length, 'nm-group');
    });
    if (!b.devs.length) {
      el('rect', { x: b.x + PAD, y: b.y + HEAD, width: b.w - 2 * PAD, height: CARD_H, rx: 8, 'class': 'nm-empty' }, g);
      text(g, b.x + b.w / 2, b.y + HEAD + CARD_H / 2, M.vlans ? 'Drag devices here' : 'No devices found yet', 'nm-sub', 'middle');
    }
    if (M.vlans && !b.z.main) {
      var talk = !b.z.isolated, label = talk ? '⇄ talk' : '✕ apart';
      var pw = 82, ph = 24, px = b.x + b.w - PAD - pw, py = b.y + 10;
      var t = el('g', { 'class': 'nm-inside ' + (talk ? 'on' : 'off'), tabindex: 0, role: 'switch', 'aria-checked': talk,
        'aria-label': 'Devices on ' + b.z.name + ' can reach each other' }, g);
      el('rect', { x: px, y: py, width: pw, height: ph, rx: 12 }, t);
      text(t, px + pw / 2, py + ph / 2 + 0.5, label, 'nm-pilltext', 'middle');
      el('title', {}, t).textContent = talk
        ? 'Devices on ' + b.z.name + ' can reach each other. Click to keep them apart (like guest Wi-Fi).'
        : 'Devices on ' + b.z.name + ' are kept apart. Click to let them reach each other.';
      var flip = function (e) {
        e.stopPropagation();
        post('/admin/network/links', { from: b.z.id, to: b.z.id, allow: talk ? '0' : '1' })
          .then(refresh)
          .then(function () { say(talk ? 'Devices on ' + b.z.name + ' are kept apart now.' : 'Devices on ' + b.z.name + ' can reach each other now.'); })
          .catch(function (err) { say(err.message); });
      };
      t.addEventListener('click', flip);
      t.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(e); } });
    }
  }

  function drawCard(d, i) {
    var c = cards[i];
    var g = el('g', { 'class': 'nm-card' + (d.online ? '' : ' off'), tabindex: 0, role: 'button', 'aria-haspopup': 'dialog',
      'aria-label': d.name + ', ' + d.ip + (d.online ? ', online' : ', not seen lately') }, svg);
    el('rect', { x: c.x, y: c.y, width: CARD_W, height: CARD_H, rx: 9, 'class': 'cbox' }, g);
    text(g, c.x + 20, c.y + CARD_H / 2, groupOf(d.kind).icon, 'nm-icon', 'middle');
    el('circle', { cx: c.x + 31, cy: c.y + CARD_H / 2 + 11, r: 4.5, 'class': 'dot' + (d.online ? ' on' : '') }, g);
    text(g, c.x + 42, c.y + 17, short(d.name, 21), 'nm-name');
    var sub = d.ip + (d.owner ? ' · ' + d.owner : d.category ? ' · ' + d.category : d.vendor && d.vendor !== 'Private address' && d.name.indexOf(d.vendor) < 0 ? ' · ' + d.vendor : '');
    text(g, c.x + 42, c.y + 34, short(sub, 27), 'nm-sub');
    var bx = c.x + CARD_W - 12;
    function badge(sym, cls, tip) {
      var bg = el('g', { 'class': 'badge ' + cls }, g);
      el('circle', { cx: bx, cy: c.y + 13, r: 7.5 }, bg);
      text(bg, bx, c.y + 13.5, sym, 'bsym', 'middle');
      el('title', {}, bg).textContent = tip;
      bx -= 18;
    }
    if (isNew(d)) badge('•', 'new', 'Not set up yet: give it an owner or a category');
    if (!d.onNetwork) badge('!', 'warn', 'Its address is outside this network’s range');
    if (d.paused) badge('II', 'paused', 'Internet paused');
    if (d.only && d.only.length) badge('L', 'limited', 'Limited to chosen devices');
    el('title', {}, g).textContent = d.name + ' · ' + d.ip + (d.vendor ? ' · ' + d.vendor : '');
    cardEls[i] = g;
    wireCard(g, i);
  }

  // ---- search and filters ----
  function matches(d) {
    if (filter === 'online' && !d.online) return false;
    if (filter === 'new' && !isNew(d)) return false;
    if (!query) return true;
    var hay = [d.name, d.ip, d.mac, d.vendor, d.model, d.owner, d.category].concat(d.aka || []).join(' ').toLowerCase();
    return query.split(/\s+/).every(function (w) { return hay.indexOf(w) >= 0; });
  }
  function applyFilter() {
    var any = filter !== 'all' || query;
    cardEls.forEach(function (g, i) {
      if (!g || i === hub) return;
      g.classList.toggle('hidden-f', any && !matches(M.devices[i]));
      g.classList.toggle('hit', !!query && matches(M.devices[i]));
    });
  }
  find.addEventListener('input', function () { query = find.value.trim().toLowerCase(); applyFilter(); });
  find.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    var idx = M.devices.findIndex(function (d, i) { return i !== hub && matches(d); });
    if (idx >= 0) { cardEls[idx].scrollIntoView({ block: 'center', inline: 'center', behavior: 'smooth' }); selectDevice(idx); }
  });
  document.querySelectorAll('.nm-filter [data-filter]').forEach(function (b) {
    b.addEventListener('click', function () {
      filter = b.dataset.filter;
      document.querySelectorAll('.nm-filter [data-filter]').forEach(function (x) { x.setAttribute('aria-pressed', x === b ? 'true' : 'false'); });
      applyFilter();
    });
  });
  document.querySelectorAll('.nm-zoom [data-zoom]').forEach(function (b) {
    b.addEventListener('click', function () {
      var z = +b.dataset.zoom;
      zoom = z === 0 ? 1 : Math.max(0.5, Math.min(1.6, Math.round((zoom + z * 0.15) * 100) / 100));
      try { localStorage.setItem('nm-zoom', zoom); } catch (e) {}
      draw(); reselect();
    });
  });

  // ---- the connection menu (between networks) ----
  var popFor = null;
  function place(box, anchor, prefer) {
    var cr = canvas.getBoundingClientRect(), ar = anchor.getBoundingClientRect();
    box.hidden = false;
    if (window.innerWidth < 640) { box.classList.add('sheet'); box.style.left = box.style.top = ''; return; }
    box.classList.remove('sheet');
    var w = box.offsetWidth, h = box.offsetHeight;
    var left, top;
    if (prefer === 'side') {
      left = ar.right - cr.left + 12;
      if (left + w > cr.width - 8) left = ar.left - cr.left - w - 12;
      top = ar.top - cr.top - 20;
    } else {
      left = ar.left - cr.left + ar.width / 2 - w / 2;
      top = ar.top - cr.top - h - 10;
      if (top < 8) top = ar.bottom - cr.top + 10;
    }
    left = Math.max(8, Math.min(left, cr.width - w - 8));
    // keep it on screen vertically
    var minTop = Math.max(8, -cr.top + 70), maxTop = Math.max(minTop, window.innerHeight - cr.top - h - 12);
    top = Math.max(minTop, Math.min(top, maxTop));
    box.style.left = left + 'px';
    box.style.top = top + 'px';
  }
  function openPop(p, anchor) {
    if (popFor && popFor.a.z.id === p.a.z.id && popFor.b.z.id === p.b.z.id && !pop.hidden) { closePop(); return; }
    closeDetail();
    popFor = p;
    pop.innerHTML = '<div class="pophead"><b>' + esc(p.a.z.name) + '</b> and <b>' + esc(p.b.z.name) + '</b></div>' +
      ['apart', 'out', 'in', 'both'].map(function (m) {
        var w = pairWords(p, m);
        return '<button type="button" class="popopt' + (m === p.mode ? ' on' : '') + '" data-mode="' + m + '"' + (m === p.mode ? ' aria-current="true"' : '') + '>' +
          '<b>' + esc(w[0]) + '</b><span>' + esc(w[1]) + '</span></button>';
      }).join('');
    place(pop, anchor);
    pop.querySelectorAll('.popopt').forEach(function (b) {
      b.addEventListener('click', function (e) {
        e.stopPropagation();
        var m = b.dataset.mode;
        closePop();
        if (m === p.mode) return;
        post('/admin/network/links', { from: p.a.z.id, to: p.b.z.id, mode: m })
          .then(refresh)
          .then(function () { say(pairWords(p, m)[1]); })
          .catch(function (err) { say(err.message); });
      });
    });
    pop.querySelector('.popopt.on, .popopt').focus();
  }
  function closePop() { popFor = null; pop.hidden = true; }

  // ---- selecting a device ----
  var selMAC = null, selZone = null, selAnchor = null;
  function clearMarks() {
    linkLayer.innerHTML = '';
    cardEls.forEach(function (g) { if (g) g.classList.remove('sel', 'seen', 'faded'); });
    boxes.forEach(function (b) { b.g.classList.remove('sel'); });
  }
  function centerOf(i) {
    var c = cards[i];
    return c.hub ? [c.x + c.w / 2, c.y + c.h] : [c.x + CARD_W / 2, c.y + CARD_H / 2];
  }
  function curve(i, j, cls) {
    var a = centerOf(i), b = centerOf(j);
    var lift = Math.min(90, 26 + Math.abs(b[0] - a[0]) / 6);
    el('path', { d: 'M' + a[0] + ' ' + a[1] + ' Q' + (a[0] + b[0]) / 2 + ' ' + (Math.min(a[1], b[1]) - lift) + ' ' + b[0] + ' ' + b[1], 'class': cls }, linkLayer);
  }
  function reachOf(i) {
    var can = [], cant = [], onlyIn = [];
    M.devices.forEach(function (o, j) {
      if (j === i) return;
      if (M.reach[i][j].c) can.push(j);
      else { cant.push(j); if (M.reach[j][i].c) onlyIn.push(j); }
    });
    return { can: can, cant: cant, onlyIn: onlyIn };
  }
  function selectDevice(i, push) {
    var d = M.devices[i];
    selMAC = d.mac; selZone = null;
    closePop();
    clearMarks();
    cardEls[i].classList.add('sel');
    var r = reachOf(i);
    r.cant.forEach(function (j) { cardEls[j].classList.add(r.onlyIn.indexOf(j) >= 0 ? 'seen' : 'faded'); });
    // Lines only when they say something: a short list of what it can reach.
    if (r.can.length && r.can.length <= 12) r.can.forEach(function (j) { curve(i, j, 'lk reach'); });
    if (i !== hub) {
      var firstPill = svg.querySelector('.nm-pill');
      if (firstPill) svg.insertBefore(cardEls[i], firstPill); else svg.appendChild(cardEls[i]);
    }
    if (push !== false) history.replaceState(null, '', '?device=' + encodeURIComponent(d.mac));
    deviceDetail(i, r);
  }
  function selectZone(z, anchor, push) {
    selMAC = null; selZone = z.id;
    closePop();
    clearMarks();
    boxes.forEach(function (b) { if (b.z.id === z.id) b.g.classList.add('sel'); });
    if (push !== false) history.replaceState(null, '', '?network=' + encodeURIComponent(z.id || 'main'));
    zoneDetail(z, anchor);
  }
  function clearSelection() {
    selMAC = null; selZone = null;
    clearMarks();
    closeDetail();
    history.replaceState(null, '', location.pathname);
  }
  function reselect() {
    var idx = M.devices.findIndex(function (d) { return d.mac === selMAC; });
    if (idx >= 0) return selectDevice(idx, false);
    var z = selZone !== null ? zoneByID(selZone) : null;
    if (z) { var b = boxes.find(function (x) { return x.z.id === z.id; }); return selectZone(z, b && b.g.querySelector('.zhead'), false); }
    closeDetail();
  }
  function closeDetail() { detail.hidden = true; detail.innerHTML = ''; }

  function refresh() {
    return fetch('/admin/network/map.json', { credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('Couldn’t reload the map.'); return r.json(); })
      .then(function (data) { M = window.NETMAP = data; draw(); reselect(); });
  }

  // ---- the device popup ----
  function options(list, current, none) {
    return '<option value="">' + esc(none) + '</option>' + list.map(function (o) {
      return '<option value="' + esc(o.id) + '"' + (o.id === current ? ' selected' : '') + '>' + esc(o.label) + '</option>';
    }).join('');
  }
  function zoneOptions(current) {
    return M.zones.map(function (z) { return '<option value="' + esc(z.id) + '"' + (z.id === current ? ' selected' : '') + '>' + esc(z.name) + '</option>'; }).join('');
  }
  function deviceDetail(i, r) {
    var d = M.devices[i], z = zoneByID(d.zone) || M.zones[0], g = groupOf(d.kind);
    var others = M.devices.length - 1;
    var reachLine = r.cant.length === 0 ? 'It can reach <b>every</b> device on your network.' :
      'It can reach <b>' + r.can.length + '</b> of ' + others + ' devices.';
    var blocked = r.cant.slice(0, 8).map(function (j) {
      var o = M.devices[j];
      return '<li><span class="mk">✕</span> ' + esc(o.name) + ' <span class="muted small">' + esc(M.reach[i][j].w || '') + '</span></li>';
    }).join('');
    var only = d.only || [];
    var seeList = M.devices.map(function (o, j) {
      if (j === i) return '';
      return '<label class="check" data-name="' + esc((o.name + ' ' + o.ip).toLowerCase()) + '"><input type="checkbox" name="see" value="' + esc(o.mac) + '"' + (only.indexOf(o.mac) >= 0 ? ' checked' : '') + '> ' +
        groupOf(o.kind).icon + ' ' + esc(o.name) + ' <span class="muted small">' + esc(o.ip) + '</span></label>';
    }).join('');
    var facts = [
      ['Address', esc(d.ip)], ['MAC', '<code>' + esc(d.mac) + '</code>'],
      d.vendor ? ['Made by', esc(d.vendor)] : null, d.model ? ['Model', esc(d.model)] : null,
      ['Network', esc(z.name)], ['Rule', esc(d.policy)],
      ['First seen', esc(d.first)],
      d.aka && d.aka.length ? ['Also calls itself', esc(d.aka.join(', '))] : null,
    ].filter(Boolean).map(function (f) { return '<dt>' + f[0] + '</dt><dd>' + f[1] + '</dd>'; }).join('');

    detail.innerHTML =
      '<div class="dhead"><span class="dicon" aria-hidden="true">' + g.icon + '</span><div class="grow"><h2>' + esc(d.name) + '</h2>' +
      '<p class="small"><span class="dot2' + (d.online ? ' on' : '') + '"></span> ' + (d.online ? 'Online' : 'Last seen ' + esc(d.seen)) +
      ' · ' + esc(g.label.replace(/s$/, '').replace(/ and .*/, '')) + (d.paused ? ' · <b class="bad">internet paused</b>' : '') + '</p></div>' +
      '<button type="button" class="ghost small nm-close" aria-label="Close">✕</button></div>' +
      (!d.onNetwork ? '<p class="flash err small">Its address is outside ' + esc(z.name) + '’s range. Connect it to that network’s Wi-Fi or switch port to move it for real.</p>' : '') +
      '<div class="dtabs" role="tablist">' +
      '<button type="button" role="tab" data-tab="about" aria-selected="true">About</button>' +
      '<button type="button" role="tab" data-tab="edit" aria-selected="false">Change</button>' +
      '<button type="button" role="tab" data-tab="reach" aria-selected="false">Reach</button></div>' +

      '<section data-pane="about"><dl class="dfacts">' + facts + '</dl>' +
      '<div class="dacts">' +
      (d.paused ? '<button type="button" class="small primary" data-act="resume">▶ Resume internet</button>'
        : '<span class="pausepick"><select data-for aria-label="Pause for"><option value="30">30 min</option><option value="60" selected>1 hour</option><option value="120">2 hours</option><option value="morning">Until 7:00</option><option value="forever">Until I turn it back on</option></select><button type="button" class="small" data-act="pause">⏸ Pause internet</button></span>') +
      '<button type="button" class="small" data-act="wake" title="Send a Wake-on-LAN packet">⏻ Wake</button>' +
      (M.dns ? '<a class="button small" href="/admin/traffic/device/' + esc(d.ip) + '">Lookups →</a>' : '') +
      '</div></section>' +

      '<section data-pane="edit" hidden><form class="dform" data-form="save">' +
      '<label>Name<input name="name" maxlength="40" value="' + esc(d.custom) + '" placeholder="' + esc(d.name) + '"></label>' +
      '<label>Owner<select name="owner">' + options(M.people, d.ownerID, 'Nobody / shared') + '</select></label>' +
      '<label>Category<select name="category">' + options(M.categories, d.catID, 'No category') + '</select></label>' +
      '<button class="primary small">Save</button></form>' +
      (M.vlans ? '<form class="dform inline" data-form="move"><label>Network<select name="zone">' + zoneOptions(d.zone) + '</select></label><button class="small">Move</button></form>' : '') +
      '<label class="check"><input type="checkbox" data-act="wakebutton"' + (d.wake ? ' checked' : '') + '> Wake button on my home page</label>' +
      '<div class="dacts"><a class="small" href="/admin/devices/' + esc(d.mac) + '">Full device page</a>' +
      '<button type="button" class="small link danger" data-act="forget">Forget this device</button></div></section>' +

      '<section data-pane="reach" hidden><p>' + reachLine + '</p>' +
      (r.onlyIn.length ? '<p class="small muted">' + r.onlyIn.length + ' more can reach it, but it can’t reach them.</p>' : '') +
      (blocked ? '<p class="small"><b>Can’t reach:</b></p><ul class="dblocked">' + blocked + (r.cant.length > 8 ? '<li class="muted small">and ' + (r.cant.length - 8) + ' more (faded on the map)</li>' : '') + '</ul>' : '') +
      '<form class="dform" data-form="onlysee"><p class="small"><b>What it may see</b></p>' +
      '<label class="check"><input type="radio" name="mode" value="all"' + (only.length ? '' : ' checked') + '> Whatever its network allows</label>' +
      '<label class="check"><input type="radio" name="mode" value="some"' + (only.length ? ' checked' : '') + '> Only the devices I tick:</label>' +
      '<input type="search" class="seefind" placeholder="Filter…" aria-label="Filter devices">' +
      '<div class="seelist">' + seeList + '</div><button class="primary small">Save</button></form></section>';

    var anchor = cardEls[i];
    place(detail, anchor, 'side');
    var tab = detail.dataset.tab || 'about';
    showTab(tab);
    detail.querySelectorAll('[data-tab]').forEach(function (b) { b.addEventListener('click', function () { showTab(b.dataset.tab); }); });
    detail.querySelector('.nm-close').addEventListener('click', clearSelection);
    var act = function (name, extra) {
      var params = Object.assign({ mac: d.mac, action: name }, extra || {});
      return post('/admin/network/device', params).then(function (j) { say(j.msg); return refresh(); }).catch(function (err) { say(err.message); });
    };
    detail.querySelectorAll('button[data-act]').forEach(function (b) {
      b.addEventListener('click', function () {
        var a = b.dataset.act;
        if (a === 'forget' && !confirm('Forget ' + d.name + '? It comes back on the next scan if it’s still on the network.')) return;
        if (a === 'forget') { act(a).then(clearSelection); return; }
        var extra = a === 'pause' ? { 'for': detail.querySelector('[data-for]').value } : null;
        act(a, extra);
      });
    });
    var wb = detail.querySelector('input[data-act="wakebutton"]');
    wb.addEventListener('change', function () { act('wakebutton', { on: wb.checked ? '1' : '0' }); });
    detail.querySelectorAll('form[data-form]').forEach(function (f) {
      f.addEventListener('submit', function (e) {
        e.preventDefault();
        var fd = new FormData(f);
        fd.set('mac', d.mac);
        var kind = f.dataset.form;
        var p = kind === 'move' ? post('/admin/network/move', fd) : (fd.set('action', kind), post('/admin/network/device', fd));
        p.then(function (j) { say(j.msg || 'Saved.'); return refresh(); }).catch(function (err) { say(err.message); });
      });
    });
    var sf = detail.querySelector('.seefind');
    sf.addEventListener('input', function () {
      var q = sf.value.trim().toLowerCase();
      detail.querySelectorAll('.seelist .check').forEach(function (l) { l.hidden = q && l.dataset.name.indexOf(q) < 0; });
    });
  }
  function showTab(t) {
    detail.dataset.tab = t;
    detail.querySelectorAll('[data-tab]').forEach(function (b) { b.setAttribute('aria-selected', b.dataset.tab === t ? 'true' : 'false'); });
    detail.querySelectorAll('[data-pane]').forEach(function (p) { p.hidden = p.dataset.pane !== t; });
  }

  // ---- the network popup ----
  function zoneDetail(z, anchor) {
    var count = M.devices.filter(function (d) { return d.zone === z.id; }).length;
    var html = '<div class="dhead"><span class="zsw zc-' + esc(z.color || 'slate') + '"></span><div class="grow"><h2>' + esc(z.name) + '</h2>' +
      '<p class="muted small">' + (z.vlan ? 'VLAN ' + z.vlan + ' · ' : '') + esc(z.subnet || 'no address range') + ' · ' + count + (count === 1 ? ' device' : ' devices') + '</p></div>' +
      '<button type="button" class="ghost small nm-close" aria-label="Close">✕</button></div>';
    if (z.main) {
      html += '<p class="small">' + (M.vlans ? 'Devices that aren’t on any other network live here, and they always reach each other. The buttons on the lines under the map choose which networks reach it.'
        : 'All your devices are on one network, so they can all reach each other. Turn on VLANs in Settings to split it into separate networks, like IoT or Guests.') + '</p>' +
        (M.vlans ? '' : '<a class="button small" href="/admin/settings#features">Set up VLANs</a>');
    } else {
      html += '<form method="post" action="/admin/network/zones/' + esc(z.id) + '" class="dform">' +
        '<label>Name<input name="name" value="' + esc(z.name) + '" required maxlength="30"></label>' +
        '<div class="timerow"><label>VLAN<input name="vlan" value="' + (z.vlan || '') + '" inputmode="numeric"></label>' +
        '<label>Range<input name="subnet" value="' + esc(z.subnet || '') + '" placeholder="192.168.20.0/24"></label></div>' +
        '<label>Colour<select name="color">' + M.colors.map(function (c) { return '<option' + (c === z.color ? ' selected' : '') + '>' + c + '</option>'; }).join('') + '</select></label>' +
        (z.isolated ? '<input type="hidden" name="isolated" value="1">' : '') +
        '<div class="dacts"><button class="small primary">Save</button>' +
        '<button class="small danger" formaction="/admin/network/zones/' + esc(z.id) + '/delete" data-confirm="Delete ' + esc(z.name) + '? Its devices go back to the main network.">Delete network</button></div></form>' +
        '<p class="muted small">To make it real: create VLAN ' + (z.vlan || '(pick a number)') + ' on your router with ' + esc(z.subnet || 'its own address range') +
        ', give it its own Wi-Fi network or tag the switch ports its devices plug into, and route it through Postern.</p>';
    }
    detail.innerHTML = html;
    delete detail.dataset.tab;
    place(detail, anchor || svg, 'below');
    detail.querySelector('.nm-close').addEventListener('click', clearSelection);
  }

  // ---- dragging a device onto another network ----
  function svgPoint(evt) {
    var p = svg.createSVGPoint();
    p.x = evt.clientX; p.y = evt.clientY;
    return p.matrixTransform(svg.getScreenCTM().inverse());
  }
  function boxAt(pt) {
    for (var k = 0; k < boxes.length; k++) {
      var b = boxes[k];
      if (pt.x >= b.x && pt.x <= b.x + b.w && pt.y >= b.y && pt.y <= b.y + b.h) return b;
    }
    return null;
  }
  function wireCard(g, i) {
    var start = null, dragging = false, ghost = null, over = null;
    g.addEventListener('pointerdown', function (e) {
      if (e.button !== 0) return;
      start = svgPoint(e);
      dragging = false;
      g.setPointerCapture(e.pointerId);
    });
    g.addEventListener('pointermove', function (e) {
      if (!start) return;
      var p = svgPoint(e);
      if (!dragging && M.vlans && M.zones.length > 1 && Math.hypot(p.x - start.x, p.y - start.y) > 6) {
        dragging = true;
        closeDetail();
        ghost = g.cloneNode(true);
        ghost.classList.add('ghost');
        svg.appendChild(ghost);
        g.classList.add('dragging');
      }
      if (dragging) {
        ghost.setAttribute('transform', 'translate(' + (p.x - start.x) + ' ' + (p.y - start.y) + ')');
        var b = boxAt(p);
        if (over && over !== b) over.g.classList.remove('dropover');
        over = b;
        if (b && b !== cards[i].box) b.g.classList.add('dropover');
      }
    });
    g.addEventListener('pointerup', function (e) {
      if (!start) return;
      e.stopPropagation();
      var wasDrag = dragging;
      start = null; dragging = false;
      if (!wasDrag) { if (selMAC === M.devices[i].mac && !detail.hidden) clearSelection(); else selectDevice(i); return; }
      g.classList.remove('dragging');
      if (ghost) ghost.remove();
      if (over) over.g.classList.remove('dropover');
      var target = over; over = null;
      if (!target || target === cards[i].box) return;
      var d = M.devices[i];
      g.classList.add('moving');
      post('/admin/network/move', { mac: d.mac, zone: target.z.id })
        .then(function () { selMAC = d.mac; selZone = null; return refresh(); })
        .then(function () {
          var nd = M.devices.find(function (x) { return x.mac === d.mac; });
          say('Moved ' + d.name + ' to ' + target.z.name + '.' + (nd && !nd.onNetwork ? ' Connect it to that network’s Wi-Fi or switch port to move it for real.' : ''));
        })
        .catch(function (err) { say(err.message); g.classList.remove('moving'); });
    });
    g.addEventListener('click', function (e) { e.stopPropagation(); });
    g.addEventListener('pointercancel', function () { start = null; dragging = false; if (ghost) ghost.remove(); g.classList.remove('dragging'); });
    g.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectDevice(i); } });
  }

  // ---- closing popups ----
  document.addEventListener('click', function (e) {
    if (!pop.hidden && !pop.contains(e.target)) closePop();
    if (!detail.hidden && !detail.contains(e.target) && !e.target.closest('.nm-card, .zhead, .nm-hub')) clearSelection();
  });
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    if (!pop.hidden) closePop(); else if (!detail.hidden) clearSelection();
  });
  var resizeT;
  window.addEventListener('resize', function () { clearTimeout(resizeT); resizeT = setTimeout(function () { draw(); reselect(); }, 150); });

  draw();
  var q = new URLSearchParams(location.search);
  var want = q.get('device'), net = q.get('network');
  var idx = M.devices.findIndex(function (d) { return d.mac === want; });
  if (idx >= 0) { setTimeout(function () { cardEls[idx].scrollIntoView({ block: 'center', inline: 'center' }); selectDevice(idx, false); }, 0); }
  else if (net) {
    var z0 = zoneByID(net === 'main' ? '' : net);
    if (z0) { var b0 = boxes.find(function (x) { return x.z.id === z0.id; }); selectZone(z0, b0 && b0.g.querySelector('.zhead'), false); }
  }
})();
