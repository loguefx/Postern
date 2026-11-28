// Network map: the internet, the Postern gateway and each network as a box
// with its devices inside. Lines under the networks show which can reach
// which; click a line's button to change it. Click a device to see what it
// can reach; drag it onto another network to move it. Changes apply at once.
(function () {
  'use strict';
  var M = window.NETMAP;
  if (!M) return;
  var NS = 'http://www.w3.org/2000/svg';
  var svg = document.getElementById('nm-svg');
  var wrap = document.getElementById('nm-wrap');
  var canvas = document.querySelector('.nm-canvas');
  var panel = document.getElementById('nm-panel');
  var pop = document.getElementById('nm-pop');
  var toast = document.getElementById('nm-toast');

  var CARD_W = 184, CARD_H = 46, GAP = 10, PAD = 16, HEAD = 58, BOX_GAP = 36, SIDE = 28, TOP = 20;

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
  function short(s, n) { return s.length > n ? s.slice(0, Math.max(1, n - 1)) + '…' : s; }
  function zoneByID(id) { for (var i = 0; i < M.zones.length; i++) if (M.zones[i].id === id) return M.zones[i]; return null; }
  function linked(a, b) { return M.links.some(function (l) { return l[0] === a && l[1] === b; }); }
  function modeOf(a, b) {
    var ab = linked(a.id, b.id), ba = linked(b.id, a.id);
    return ab && ba ? 'both' : ab ? 'out' : ba ? 'in' : 'apart';
  }
  function say(msg) {
    toast.textContent = msg;
    toast.classList.add('show');
    clearTimeout(say.t);
    say.t = setTimeout(function () { toast.classList.remove('show'); }, 4500);
  }
  function post(url, params) {
    return fetch(url, { method: 'POST', body: new URLSearchParams(params), credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error('save failed'); });
  }

  // ---- layout ----
  var boxes, cards, cardEls, pairs, linkLayer;
  function layout() {
    boxes = []; cards = []; pairs = [];
    var x = 0, maxH = 0;
    M.zones.forEach(function (z) {
      var devs = [];
      M.devices.forEach(function (d, i) { if (d.zone === z.id) devs.push(i); });
      var cols = devs.length > 6 ? 2 : 1;
      var rows = Math.max(1, Math.ceil(devs.length / cols));
      var w = cols * CARD_W + (cols - 1) * GAP + 2 * PAD;
      var h = HEAD + rows * (CARD_H + GAP) - GAP + PAD + (devs.length ? 0 : 10);
      boxes.push({ z: z, devs: devs, cols: cols, w: w, h: h, x: x, y: 0, partners: [] });
      x += w + BOX_GAP;
      maxH = Math.max(maxH, h);
    });
    var rowW = x - BOX_GAP;
    var W = Math.max(rowW + 2 * SIDE, 720);
    var off = (W - rowW) / 2;
    var gwY = TOP + 72, busY = gwY + 56 + 30, boxY = busY + 28;
    boxes.forEach(function (b, bi) {
      b.x += off; b.y = boxY; b.i = bi;
      b.devs.forEach(function (di, k) {
        var col = k % b.cols, row = Math.floor(k / b.cols);
        cards[di] = { x: b.x + PAD + col * (CARD_W + GAP), y: b.y + HEAD + row * (CARD_H + GAP), box: b };
      });
    });
    // connections between networks, drawn as arcs under the boxes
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
          var x = b.x + b.w / 2 + (k - (n - 1) / 2) * 22;
          if (q.p.a === b) q.p.ax = x; else q.p.bx = x;
        });
      });
      pairs.forEach(function (p) { p.y = base + p.depth; });
    }
    return { W: W, H: base + (pairs.length ? maxDepth + 34 : 0) + 12, gwY: gwY, busY: busY };
  }

  // ---- drawing ----
  function draw() {
    svg.innerHTML = '';
    cardEls = [];
    var L = layout();
    svg.setAttribute('viewBox', '0 0 ' + L.W + ' ' + L.H);
    var avail = wrap.clientWidth || L.W;
    svg.style.margin = '';
    if (L.W <= avail) { svg.style.width = L.W + 'px'; svg.style.margin = '0 auto'; }
    else if (L.W * 0.8 <= avail) svg.style.width = '100%';
    else svg.style.width = Math.round(L.W * 0.8) + 'px';
    var cx = L.W / 2;

    var defs = el('defs', {}, svg);
    var mk = el('marker', { id: 'nm-arrow', viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' }, defs);
    el('path', { d: 'M1 1L9 5L1 9z', 'class': 'nm-arrowhead' }, mk);

    // internet and gateway
    var net = el('g', { 'class': 'nm-node' }, svg);
    el('rect', { x: cx - 70, y: TOP, width: 140, height: 40, rx: 20 }, net);
    text(net, cx, TOP + 20, 'Internet', 'nm-title', 'middle');
    el('line', { x1: cx, y1: TOP + 40, x2: cx, y2: L.gwY, 'class': 'nm-wire' }, svg);
    var gw = el('g', { 'class': 'nm-node gw' }, svg);
    el('rect', { x: cx - 110, y: L.gwY, width: 220, height: 56, rx: 10 }, gw);
    text(gw, cx, L.gwY + 20, 'Postern', 'nm-title', 'middle');
    text(gw, cx, L.gwY + 38, M.gateway ? 'Gateway: enforcing rules' : 'Not the gateway: planning', 'nm-sub', 'middle');
    el('line', { x1: cx, y1: L.gwY + 56, x2: cx, y2: L.busY, 'class': 'nm-wire' }, svg);
    if (boxes.length > 1) {
      el('line', { x1: boxes[0].x + boxes[0].w / 2, y1: L.busY, x2: boxes[boxes.length - 1].x + boxes[boxes.length - 1].w / 2, y2: L.busY, 'class': 'nm-wire' }, svg);
    }
    boxes.forEach(function (b) {
      var bx = boxes.length === 1 ? cx : b.x + b.w / 2;
      el('line', { x1: bx, y1: L.busY, x2: bx, y2: b.y, 'class': 'nm-wire' }, svg);
    });

    // connections between networks (under the boxes)
    var connLayer = el('g', { 'class': 'nm-conns' }, svg);
    pairs.forEach(function (p) { drawPair(connLayer, p); });

    // network boxes
    boxes.forEach(function (b) { drawBox(b); });
    linkLayer = el('g', { 'class': 'nm-links' }, svg);
    M.devices.forEach(function (d, i) { drawCard(d, i); });
    // pills on top of everything
    pairs.forEach(function (p) { drawPill(p); });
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
    switch (p.mode) {
      case 'both': return '⇄ both ways';
      case 'out': return '→ one way';
      case 'in': return '← one way';
    }
    return '✕ apart';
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
    var g = el('g', { 'class': 'nm-zone zc-' + (b.z.color || 'slate'), tabindex: 0, role: 'button', 'aria-label': 'Network ' + b.z.name }, svg);
    b.g = g;
    el('rect', { x: b.x, y: b.y, width: b.w, height: b.h, rx: 14, 'class': 'zbox' }, g);
    el('rect', { x: b.x, y: b.y, width: b.w, height: HEAD - 8, rx: 14, 'class': 'zhit' }, g);
    var room = b.w - 2 * PAD - (b.z.main || !M.vlans ? 0 : 92);
    var title = b.z.name + (b.z.vlan ? ' · VLAN ' + b.z.vlan : '');
    text(g, b.x + PAD, b.y + 20, short(title, Math.floor(room / 8)), 'nm-title');
    var sub = (b.z.subnet || (b.z.main ? 'your current network' : 'no address range yet')) + ' · ' + b.devs.length + (b.devs.length === 1 ? ' device' : ' devices');
    text(g, b.x + PAD, b.y + 38, short(sub, Math.floor((b.w - 2 * PAD) / 6.4)), 'nm-sub');
    if (!b.devs.length) {
      el('rect', { x: b.x + PAD, y: b.y + HEAD, width: b.w - 2 * PAD, height: CARD_H, rx: 8, 'class': 'nm-empty' }, g);
      text(g, b.x + b.w / 2, b.y + HEAD + CARD_H / 2, M.vlans ? 'Drag devices here' : 'No devices found yet', 'nm-sub', 'middle');
    }
    g.addEventListener('click', function (e) { if (!e.target.closest('.nm-card, .nm-inside')) selectZone(b.z); });
    g.addEventListener('keydown', function (e) { if (e.target === g && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); selectZone(b.z); } });
    // inside the network: can its devices reach each other?
    if (M.vlans && !b.z.main) {
      var on = !b.z.isolated, label = on ? '⇄ talk' : '✕ apart';
      var pw = 82, ph = 24, px = b.x + b.w - PAD - pw, py = b.y + 10;
      var t = el('g', { 'class': 'nm-inside ' + (on ? 'on' : 'off'), tabindex: 0, role: 'switch', 'aria-checked': on,
        'aria-label': 'Devices on ' + b.z.name + ' can reach each other' }, g);
      el('rect', { x: px, y: py, width: pw, height: ph, rx: 12 }, t);
      text(t, px + pw / 2, py + ph / 2 + 0.5, label, 'nm-pilltext', 'middle');
      el('title', {}, t).textContent = on
        ? 'Devices on ' + b.z.name + ' can reach each other. Click to keep them apart (like guest Wi-Fi).'
        : 'Devices on ' + b.z.name + ' are kept apart. Click to let them reach each other.';
      var flip = function (e) {
        e.stopPropagation();
        post('/admin/network/links', { from: b.z.id, to: b.z.id, allow: on ? '0' : '1' })
          .then(function () { return refresh(); })
          .then(function () { say(on ? 'Devices on ' + b.z.name + ' are kept apart now.' : 'Devices on ' + b.z.name + ' can reach each other now.'); })
          .catch(function () { say('That didn’t save. Try again.'); });
      };
      t.addEventListener('click', flip);
      t.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(e); } });
    }
  }

  function drawCard(d, i) {
    var c = cards[i];
    var g = el('g', { 'class': 'nm-card', tabindex: 0, role: 'button', 'aria-label': d.name + ', ' + d.ip }, svg);
    el('rect', { x: c.x, y: c.y, width: CARD_W, height: CARD_H, rx: 8, 'class': 'cbox' }, g);
    el('circle', { cx: c.x + 14, cy: c.y + CARD_H / 2, r: 5, 'class': 'dot' + (d.online ? ' on' : '') }, g);
    text(g, c.x + 26, c.y + 16, short(d.name, 19), 'nm-name');
    text(g, c.x + 26, c.y + 32, short(d.ip + (d.category ? ' · ' + d.category : ''), 26), 'nm-sub');
    var bx = c.x + CARD_W - 12;
    function badge(sym, cls, tip) {
      var bg = el('g', { 'class': 'badge ' + cls }, g);
      el('circle', { cx: bx, cy: c.y + 15, r: 8 }, bg);
      text(bg, bx, c.y + 15.5, sym, 'bsym', 'middle');
      el('title', {}, bg).textContent = tip;
      bx -= 20;
    }
    if (!d.onNetwork) badge('!', 'warn', 'Its address is outside this network’s range: connect it to that network’s Wi-Fi or switch port');
    if (d.paused) badge('II', 'paused', 'Internet paused');
    if (d.only && d.only.length) badge('L', 'limited', 'Limited to chosen devices');
    cardEls[i] = g;
    wireCard(g, i);
  }

  // ---- the connection menu ----
  var popFor = null;
  function openPop(p, anchor) {
    if (popFor && popFor.a.z.id === p.a.z.id && popFor.b.z.id === p.b.z.id && !pop.hidden) { closePop(); return; }
    popFor = p;
    var opts = ['apart', 'out', 'in', 'both'];
    pop.innerHTML = '<div class="pophead"><b>' + esc(p.a.z.name) + '</b> and <b>' + esc(p.b.z.name) + '</b></div>' +
      opts.map(function (m) {
        var w = pairWords(p, m);
        return '<button type="button" class="popopt' + (m === p.mode ? ' on' : '') + '" data-mode="' + m + '"' + (m === p.mode ? ' aria-current="true"' : '') + '>' +
          '<b>' + esc(w[0]) + '</b><span>' + esc(w[1]) + '</span></button>';
      }).join('');
    var cr = canvas.getBoundingClientRect(), ar = anchor.getBoundingClientRect();
    pop.hidden = false;
    var left = ar.left - cr.left + ar.width / 2 - pop.offsetWidth / 2;
    left = Math.max(8, Math.min(left, cr.width - pop.offsetWidth - 8));
    var top = ar.top - cr.top - pop.offsetHeight - 10;
    if (top < 8) top = ar.bottom - cr.top + 10;
    pop.style.left = left + 'px';
    pop.style.top = top + 'px';
    pop.querySelectorAll('.popopt').forEach(function (b) {
      b.addEventListener('click', function (e) {
        e.stopPropagation();
        var m = b.dataset.mode;
        closePop();
        if (m === p.mode) return;
        post('/admin/network/links', { from: p.a.z.id, to: p.b.z.id, mode: m })
          .then(function () { return refresh(); })
          .then(function () { say(pairWords(p, m)[1]); })
          .catch(function () { say('That didn’t save. Try again.'); });
      });
    });
    pop.querySelector('.popopt.on, .popopt').focus();
  }
  function closePop() { popFor = null; pop.hidden = true; }
  document.addEventListener('click', function (e) { if (!pop.hidden && !pop.contains(e.target)) closePop(); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closePop(); });

  // ---- selecting ----
  var selMAC = null, selZone = null;
  function clearMarks() {
    linkLayer.innerHTML = '';
    cardEls.forEach(function (g) { g.classList.remove('sel', 'reach', 'seen', 'faded'); });
    boxes.forEach(function (b) { b.g.classList.remove('sel'); });
  }
  function curve(i, j, cls) {
    var a = cards[i], b = cards[j];
    var x1 = a.x + CARD_W / 2, y1 = a.y + CARD_H / 2, x2 = b.x + CARD_W / 2, y2 = b.y + CARD_H / 2;
    var lift = Math.min(90, 26 + Math.abs(x2 - x1) / 6);
    el('path', { d: 'M' + x1 + ' ' + y1 + ' Q' + (x1 + x2) / 2 + ' ' + (Math.min(y1, y2) - lift) + ' ' + x2 + ' ' + y2, 'class': cls }, linkLayer);
  }
  function selectDevice(i, push) {
    var d = M.devices[i];
    selMAC = d.mac; selZone = null;
    clearMarks();
    cardEls[i].classList.add('sel');
    M.devices.forEach(function (o, j) {
      if (j === i) return;
      var out = M.reach[i][j], inn = M.reach[j][i];
      if (out.c) { cardEls[j].classList.add('reach'); curve(i, j, 'lk reach'); }
      else if (inn.c) { cardEls[j].classList.add('seen'); curve(j, i, 'lk seen'); }
      else cardEls[j].classList.add('faded');
    });
    var firstPill = svg.querySelector('.nm-pill');
    if (firstPill) svg.insertBefore(cardEls[i], firstPill); else svg.appendChild(cardEls[i]);
    if (push !== false) history.replaceState(null, '', '?device=' + encodeURIComponent(d.mac));
    devicePanel(i);
  }
  function selectZone(z) {
    selMAC = null; selZone = z.id;
    clearMarks();
    boxes.forEach(function (b) { if (b.z.id === z.id) b.g.classList.add('sel'); });
    history.replaceState(null, '', '?network=' + encodeURIComponent(z.id || 'main'));
    zonePanel(z);
  }
  function clearSelection() {
    selMAC = null; selZone = null;
    clearMarks();
    history.replaceState(null, '', location.pathname);
    overviewPanel();
  }
  function reselect() {
    var idx = M.devices.findIndex(function (d) { return d.mac === selMAC; });
    if (idx >= 0) return selectDevice(idx, false);
    var z = selZone !== null ? zoneByID(selZone) : null;
    if (z) return selectZone(z);
    overviewPanel();
  }

  // ---- live updates ----
  function refresh() {
    return fetch('/admin/network/map.json', { credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('load failed'); return r.json(); })
      .then(function (data) { M = window.NETMAP = data; draw(); reselect(); });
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
    g.addEventListener('pointerup', function () {
      if (!start) return;
      var wasDrag = dragging;
      start = null; dragging = false;
      if (!wasDrag) { selectDevice(i); return; }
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
          history.replaceState(null, '', '?device=' + encodeURIComponent(d.mac));
        })
        .catch(function () { say('That didn’t save. Try again.'); g.classList.remove('moving'); });
    });
    g.addEventListener('pointercancel', function () { start = null; dragging = false; if (ghost) ghost.remove(); g.classList.remove('dragging'); });
    g.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectDevice(i); } });
  }

  // ---- side panel ----
  function zoneOptions(current) {
    return M.zones.map(function (z) { return '<option value="' + esc(z.id) + '"' + (z.id === current ? ' selected' : '') + '>' + esc(z.name) + '</option>'; }).join('');
  }
  function devicePanel(i) {
    var d = M.devices[i], z = zoneByID(d.zone) || M.zones[0];
    var yes = 0, rows = '';
    M.devices.forEach(function (o, j) {
      if (j === i) return;
      var r = M.reach[i][j], back = M.reach[j][i];
      if (r.c) yes++;
      rows += '<li class="' + (r.c ? 'yes' : 'no') + '"><span class="mk">' + (r.c ? '✓' : '✕') + '</span><div><b>' + esc(o.name) + '</b>' +
        (back.c && !r.c ? ' <span class="muted">(can reach it)</span>' : '') +
        (!r.c && !r.e ? ' <span class="planned" title="Not enforced: they share a network segment, or Postern isn’t the gateway">planned</span>' : '') +
        '<div class="muted small">' + esc(r.w) + '</div></div></li>';
    });
    var back = location.pathname + '?device=' + encodeURIComponent(d.mac);
    var only = d.only || [];
    var checks = M.devices.map(function (o, j) {
      if (j === i) return '';
      return '<label class="check"><input type="checkbox" name="see" value="' + esc(o.mac) + '"' + (only.indexOf(o.mac) >= 0 ? ' checked' : '') + '> ' + esc(o.name) + '</label>';
    }).join('');
    panel.innerHTML =
      '<div class="ph"><span class="dot2' + (d.online ? ' on' : '') + '"></span><div><h2>' + esc(d.name) + '</h2>' +
      '<p class="muted small">' + esc(d.ip) + ' · ' + esc(z.name) + (d.category ? ' · ' + esc(d.category) : '') + (d.owner ? ' · ' + esc(d.owner) + '’s' : '') + '</p></div>' +
      '<button type="button" class="ghost small nm-close" aria-label="Close">✕</button></div>' +
      (!d.onNetwork ? '<p class="flash err small">Its address is outside ' + esc(z.name) + '’s range. Connect it to that network’s Wi-Fi or switch port to move it for real.</p>' : '') +
      '<div class="pstat"><b>' + yes + '</b> of ' + (M.devices.length - 1) + ' devices it can reach</div>' +
      '<div class="pactions">' +
      '<form method="post" action="/admin/devices/' + esc(d.mac) + '/pause"><input type="hidden" name="back" value="' + esc(back) + '">' +
      (d.paused ? '<input type="hidden" name="for" value=""><button class="small primary">Resume internet</button>' : '<input type="hidden" name="for" value="60"><button class="small">Pause 1 hour</button>') + '</form>' +
      '<a class="button small" href="/admin/devices/' + esc(d.mac) + '">Settings</a>' +
      '<a class="button small" href="/admin/traffic/device/' + esc(d.ip) + '">Lookups</a></div>' +
      (M.vlans ? '<form method="post" action="/admin/network/move" class="pmove"><input type="hidden" name="mac" value="' + esc(d.mac) + '"><input type="hidden" name="back" value="' + esc(back) + '">' +
        '<label>Network<select name="zone">' + zoneOptions(d.zone) + '</select></label><button class="small">Move</button></form>' : '') +
      '<h3>What it can reach</h3><ul class="preach">' + (rows || '<li class="muted small">No other devices yet.</li>') + '</ul>' +
      '<details class="plimit"' + (only.length ? ' open' : '') + '><summary>Limit what it can see</summary>' +
      '<form method="post" action="/admin/devices/' + esc(d.mac) + '/onlysee">' +
      '<label class="check"><input type="radio" name="mode" value="all"' + (only.length ? '' : ' checked') + '> Whatever its network allows</label>' +
      '<label class="check"><input type="radio" name="mode" value="some"' + (only.length ? ' checked' : '') + '> Only these devices:</label>' +
      '<div class="seelist">' + checks + '</div><button class="small primary">Save</button></form></details>';
    panel.querySelector('.nm-close').addEventListener('click', clearSelection);
  }
  function zonePanel(z) {
    var count = M.devices.filter(function (d) { return d.zone === z.id; }).length;
    var html = '<div class="ph"><span class="zsw zc-' + esc(z.color || 'slate') + '"></span><div><h2>' + esc(z.name) + '</h2>' +
      '<p class="muted small">' + (z.vlan ? 'VLAN ' + z.vlan + ' · ' : '') + esc(z.subnet || 'no address range') + ' · ' + count + (count === 1 ? ' device' : ' devices') + '</p></div>' +
      '<button type="button" class="ghost small nm-close" aria-label="Close">✕</button></div>';
    if (z.main) {
      html += '<p class="small">' + (M.vlans ? 'Devices that aren’t on any other network live here. They always reach each other. Use the buttons on the lines under the map to choose which networks reach it.' : 'All your devices are on one network, so they can all reach each other. Turn on VLANs in Settings to split it into separate networks.') + '</p>';
    } else {
      html += '<p class="muted small">Which networks it reaches is set on the lines under the map. Whether its devices reach each other is the “talk / apart” button on its box.</p>' +
        '<form method="post" action="/admin/network/zones/' + esc(z.id) + '" class="netform gap">' +
        '<label>Name<input name="name" value="' + esc(z.name) + '" required maxlength="30"></label>' +
        '<div class="timerow"><label>VLAN<input name="vlan" value="' + (z.vlan || '') + '" inputmode="numeric"></label>' +
        '<label>Range<input name="subnet" value="' + esc(z.subnet || '') + '" placeholder="192.168.20.0/24"></label></div>' +
        '<label>Colour<select name="color">' + M.colors.map(function (c) { return '<option' + (c === z.color ? ' selected' : '') + '>' + c + '</option>'; }).join('') + '</select></label>' +
        (z.isolated ? '<input type="hidden" name="isolated" value="1">' : '') +
        '<div class="actions left"><button class="small primary">Save</button>' +
        '<button class="small danger" formaction="/admin/network/zones/' + esc(z.id) + '/delete" data-confirm="Delete ' + esc(z.name) + '? Its devices go back to the main network.">Delete</button></div></form>' +
        '<p class="muted small">To make it real: create VLAN ' + (z.vlan || '(pick a number)') + ' on your router with ' + esc(z.subnet || 'its own address range') +
        ', give it its own Wi-Fi network or tag the switch ports its devices plug into, and route it through Postern.</p>';
    }
    panel.innerHTML = html;
    panel.querySelector('.nm-close').addEventListener('click', clearSelection);
  }
  function overviewPanel() {
    var online = M.devices.filter(function (d) { return d.online; }).length;
    panel.innerHTML = '<h2>' + M.devices.length + ' devices</h2><p class="muted small">' + online + ' online now' +
      (M.vlans ? ' · ' + M.zones.length + (M.zones.length === 1 ? ' network' : ' networks') : '') + '</p>' +
      '<ul class="howto small">' +
      '<li><b>Click a device</b> to see what it can reach.</li>' +
      (M.vlans && M.zones.length > 1 ? '<li><b>Click a button on a line</b> under the networks to choose which can reach which.</li>' : '') +
      (M.vlans && M.zones.length > 1 ? '<li><b>Click “talk” or “apart”</b> on a network to choose whether its devices reach each other.</li>' : '') +
      (M.vlans ? '<li><b>Drag a device</b> onto another network to move it.</li>' : '') +
      '<li><b>Click a network’s name</b> to rename it' + (M.vlans ? ', change its VLAN or delete it.' : '.') + '</li></ul>';
  }

  // ---- list view ----
  var viewBtn = document.getElementById('nm-viewbtn');
  viewBtn.addEventListener('click', function () {
    var list = document.getElementById('nm-list'), diagram = document.getElementById('nm-diagram');
    var showList = list.hidden;
    list.hidden = !showList; diagram.hidden = showList;
    viewBtn.textContent = showList ? 'Map view' : 'List view';
    viewBtn.setAttribute('aria-pressed', showList ? 'true' : 'false');
  });

  draw();
  svg.addEventListener('click', function (e) { if (e.target === svg) clearSelection(); });
  var q = new URLSearchParams(location.search);
  var want = q.get('device'), net = q.get('network');
  var idx = M.devices.findIndex(function (d) { return d.mac === want; });
  if (idx >= 0) selectDevice(idx, false);
  else if (net) { var z0 = zoneByID(net === 'main' ? '' : net); if (z0) selectZone(z0); else overviewPanel(); }
  else overviewPanel();
})();
