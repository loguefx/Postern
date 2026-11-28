// Network map: draws the internet, the Postern gateway and each network as a
// box with its devices inside. Click a device to see what it can reach;
// drag it onto another network to move it (with VLANs on).
(function () {
  'use strict';
  var M = window.NETMAP;
  if (!M) return;
  var NS = 'http://www.w3.org/2000/svg';
  var svg = document.getElementById('nm-svg');
  var wrap = document.getElementById('nm-wrap');
  var panel = document.getElementById('nm-panel');

  var CARD_W = 184, CARD_H = 46, GAP = 10, PAD = 16, HEAD = 58, BOX_GAP = 28, SIDE = 28, TOP = 20;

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
  function short(s, n) { return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  function zoneByID(id) { for (var i = 0; i < M.zones.length; i++) if (M.zones[i].id === id) return M.zones[i]; return null; }
  function linked(a, b) { return M.links.some(function (l) { return l[0] === a && l[1] === b; }); }

  // ---- layout ----
  var boxes = [], cards = [];
  function layout() {
    var x = 0, maxH = 0;
    M.zones.forEach(function (z) {
      var devs = [];
      M.devices.forEach(function (d, i) { if (d.zone === z.id) devs.push(i); });
      var cols = devs.length > 6 ? 2 : 1;
      var rows = Math.max(1, Math.ceil(devs.length / cols));
      var w = cols * CARD_W + (cols - 1) * GAP + 2 * PAD;
      var h = HEAD + rows * (CARD_H + GAP) - GAP + PAD + (devs.length ? 0 : 10);
      boxes.push({ z: z, devs: devs, cols: cols, w: w, h: h, x: x, y: 0 });
      x += w + BOX_GAP;
      maxH = Math.max(maxH, h);
    });
    var rowW = x - BOX_GAP;
    var W = Math.max(rowW + 2 * SIDE, 720);
    var off = (W - rowW) / 2;
    var gwY = TOP + 72, busY = gwY + 56 + 30, boxY = busY + 28;
    boxes.forEach(function (b) {
      b.x += off; b.y = boxY;
      b.devs.forEach(function (di, k) {
        var col = k % b.cols, row = Math.floor(k / b.cols);
        cards[di] = { x: b.x + PAD + col * (CARD_W + GAP), y: b.y + HEAD + row * (CARD_H + GAP), box: b };
      });
    });
    return { W: W, H: boxY + maxH + 24, gwY: gwY, busY: busY };
  }

  // ---- drawing ----
  var linkLayer, cardEls = [];
  function draw() {
    var L = layout();
    svg.setAttribute('viewBox', '0 0 ' + L.W + ' ' + L.H);
    // Fit the width: shrink up to 20% before scrolling sideways, never grow.
    var avail = wrap.clientWidth || L.W;
    if (L.W <= avail) { svg.style.width = L.W + 'px'; svg.style.margin = '0 auto'; }
    else if (L.W * 0.8 <= avail) svg.style.width = '100%';
    else svg.style.width = Math.round(L.W * 0.8) + 'px';
    var cx = L.W / 2;

    // internet and gateway
    var net = el('g', { 'class': 'nm-node' }, svg);
    el('rect', { x: cx - 70, y: TOP, width: 140, height: 40, rx: 20 }, net);
    text(net, cx, TOP + 20, 'Internet', 'nm-title', 'middle');
    el('line', { x1: cx, y1: TOP + 40, x2: cx, y2: L.gwY, 'class': 'nm-wire' }, svg);
    var gw = el('g', { 'class': 'nm-node gw' }, svg);
    el('rect', { x: cx - 110, y: L.gwY, width: 220, height: 56, rx: 10 }, gw);
    text(gw, cx, L.gwY + 20, 'Postern', 'nm-title', 'middle');
    text(gw, cx, L.gwY + 38, M.gateway ? 'Gateway: enforcing rules' : 'Not the gateway: planning', 'nm-sub', 'middle');

    // trunk to each network
    el('line', { x1: cx, y1: L.gwY + 56, x2: cx, y2: L.busY, 'class': 'nm-wire' }, svg);
    if (boxes.length > 1) {
      el('line', { x1: boxes[0].x + boxes[0].w / 2, y1: L.busY, x2: boxes[boxes.length - 1].x + boxes[boxes.length - 1].w / 2, y2: L.busY, 'class': 'nm-wire' }, svg);
    }
    boxes.forEach(function (b) {
      var bx = b.x + b.w / 2;
      if (boxes.length === 1) bx = cx;
      el('line', { x1: bx, y1: L.busY, x2: bx, y2: b.y, 'class': 'nm-wire' }, svg);
    });

    // network boxes
    boxes.forEach(function (b) {
      var g = el('g', { 'class': 'nm-zone zc-' + (b.z.color || 'slate'), tabindex: 0, role: 'button', 'aria-label': 'Network ' + b.z.name }, svg);
      b.g = g;
      b.rect = el('rect', { x: b.x, y: b.y, width: b.w, height: b.h, rx: 14, 'class': 'zbox' }, g);
      el('rect', { x: b.x, y: b.y, width: b.w, height: HEAD - 8, rx: 14, 'class': 'zhit' }, g);
      var title = b.z.name + (b.z.vlan ? ' · VLAN ' + b.z.vlan : '');
      text(g, b.x + PAD, b.y + 20, short(title, Math.floor((b.w - 2 * PAD) / 8)), 'nm-title');
      var sub = (b.z.subnet || (b.z.main ? 'your current network' : 'no address range yet')) + ' · ' + b.devs.length + (b.devs.length === 1 ? ' device' : ' devices');
      if (b.z.isolated) sub += ' · kept apart';
      text(g, b.x + PAD, b.y + 38, short(sub, Math.floor((b.w - 2 * PAD) / 6.4)), 'nm-sub');
      if (!b.devs.length) {
        el('rect', { x: b.x + PAD, y: b.y + HEAD, width: b.w - 2 * PAD, height: CARD_H, rx: 8, 'class': 'nm-empty' }, g);
        text(g, b.x + b.w / 2, b.y + HEAD + CARD_H / 2, M.vlans ? 'Drag devices here' : 'No devices found yet', 'nm-sub', 'middle');
      }
      g.addEventListener('click', function (e) { if (!e.target.closest('.nm-card')) selectZone(b.z); });
      g.addEventListener('keydown', function (e) { if (e.target === g && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); selectZone(b.z); } });
    });

    linkLayer = el('g', { 'class': 'nm-links' }, svg);

    // device cards
    M.devices.forEach(function (d, i) {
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
    });
  }

  // ---- selecting ----
  var selected = -1;
  function clearMarks() {
    linkLayer.innerHTML = '';
    cardEls.forEach(function (g) { g.classList.remove('sel', 'reach', 'seen', 'faded'); });
    boxes.forEach(function (b) { b.g.classList.remove('sel'); });
  }
  function curve(i, j, cls) {
    var a = cards[i], b = cards[j];
    var x1 = a.x + CARD_W / 2, y1 = a.y + CARD_H / 2, x2 = b.x + CARD_W / 2, y2 = b.y + CARD_H / 2;
    var lift = Math.min(90, 26 + Math.abs(x2 - x1) / 6);
    var my = Math.min(y1, y2) - lift;
    el('path', { d: 'M' + x1 + ' ' + y1 + ' Q' + (x1 + x2) / 2 + ' ' + my + ' ' + x2 + ' ' + y2, 'class': cls }, linkLayer);
  }
  function selectDevice(i, push) {
    selected = i;
    clearMarks();
    var d = M.devices[i];
    cardEls[i].classList.add('sel');
    M.devices.forEach(function (o, j) {
      if (j === i) return;
      var out = M.reach[i][j], inn = M.reach[j][i];
      if (out.c) { cardEls[j].classList.add('reach'); curve(i, j, 'lk reach'); }
      else if (inn.c) { cardEls[j].classList.add('seen'); curve(j, i, 'lk seen'); }
      else cardEls[j].classList.add('faded');
    });
    // keep the selected card on top of the lines
    svg.appendChild(cardEls[i]);
    if (push !== false) history.replaceState(null, '', '?device=' + encodeURIComponent(d.mac));
    devicePanel(i);
  }
  function selectZone(z) {
    selected = -1;
    clearMarks();
    boxes.forEach(function (b) { if (b.z === z) b.g.classList.add('sel'); });
    history.replaceState(null, '', '?network=' + encodeURIComponent(z.id || 'main'));
    zonePanel(z);
  }
  function clearSelection() {
    selected = -1;
    clearMarks();
    history.replaceState(null, '', location.pathname);
    overviewPanel();
  }

  // ---- dragging ----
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
    function end(e) {
      if (!start) return;
      var wasDrag = dragging;
      start = null; dragging = false;
      if (!wasDrag) { selectDevice(i); return; }
      g.classList.remove('dragging');
      if (ghost) ghost.remove();
      if (over) over.g.classList.remove('dropover');
      var target = over; over = null;
      if (!target || target === cards[i].box) return;
      g.classList.add('moving');
      var body = new URLSearchParams({ mac: M.devices[i].mac, zone: target.z.id });
      fetch('/admin/network/move', { method: 'POST', body: body, credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
        .then(function () { location.href = location.pathname + '?device=' + encodeURIComponent(M.devices[i].mac); });
    }
    g.addEventListener('pointerup', end);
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
    if (M.vlans && M.zones.length > 1) {
      html += '<h3>How it connects to other networks</h3><div class="pairs">' +
        M.zones.filter(function (o) { return o.id !== z.id; }).map(function (o) { return pairRow(z, o); }).join('') + '</div>';
    }
    if (z.main) {
      html += '<p class="muted small">' + (M.vlans ? 'Devices that aren’t on any other network live here. They always see each other.' : 'All your devices are on one network, so they can all see each other. Turn on VLANs in Settings to split it into separate networks.') + '</p>';
    } else {
      html += insideSwitch(z) +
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
    wireChips(panel);
  }
  function overviewPanel() {
    var online = M.devices.filter(function (d) { return d.online; }).length;
    panel.innerHTML = '<h2>' + M.devices.length + ' devices</h2><p class="muted small">' + online + ' online now' +
      (M.vlans ? ' · ' + M.zones.length + (M.zones.length === 1 ? ' network' : ' networks') : '') + '</p>' +
      '<p class="small">Click a device to see what it can reach, with a line to each one.' + (M.vlans ? ' Drag it onto another network to move it.' : '') + '</p>' +
      '<p class="small">Click a network’s name to change it' + (M.vlans ? ' or choose how it connects to the others.' : '.') + '</p>';
  }

  // ---- rules between networks ----
  // One row per pair of networks, with four plain choices. Replies always
  // come back, so all that matters is which side may start a connection.
  function dotName(z) {
    return '<span class="zdot zc-' + esc(z.color || 'slate') + '"></span>' + esc(z.name);
  }
  function pairMode(a, b) {
    var ab = linked(a.id, b.id), ba = linked(b.id, a.id);
    return ab && ba ? 'both' : ab ? 'out' : ba ? 'in' : 'apart';
  }
  function pairSentence(a, b, mode) {
    switch (mode) {
      case 'both': return 'Devices on ' + esc(a.name) + ' and ' + esc(b.name) + ' can reach each other.';
      case 'out': return esc(a.name) + ' devices can reach ' + esc(b.name) + ' devices. ' + esc(b.name) + ' devices can only answer, never start a connection.';
      case 'in': return esc(b.name) + ' devices can reach ' + esc(a.name) + ' devices. ' + esc(a.name) + ' devices can only answer, never start a connection.';
    }
    return esc(a.name) + ' and ' + esc(b.name) + ' can’t reach each other at all.';
  }
  function pairRow(a, b) {
    var mode = pairMode(a, b);
    var opts = [
      ['apart', 'Keep apart'],
      ['out', esc(a.name) + ' → ' + esc(b.name) + ' only'],
      ['in', esc(b.name) + ' → ' + esc(a.name) + ' only'],
      ['both', 'Both ways'],
    ];
    return '<div class="pair">' +
      '<div class="pairhead">' + dotName(a) + ' <span class="muted">and</span> ' + dotName(b) + '</div>' +
      '<div class="pairopts" role="radiogroup" aria-label="' + esc(a.name) + ' and ' + esc(b.name) + '">' +
      opts.map(function (o) {
        var on = o[0] === mode;
        return '<button type="button" role="radio" aria-checked="' + on + '" class="popt ' + o[0] + (on ? ' on' : '') + '"' +
          ' data-from="' + esc(a.id) + '" data-to="' + esc(b.id) + '" data-mode="' + o[0] + '">' + o[1] + '</button>';
      }).join('') +
      '</div><p class="pairsays ' + mode + '">' + pairSentence(a, b, mode) + '</p></div>';
  }
  function insideSwitch(z) {
    var on = !z.isolated;
    return '<div class="inside"><button type="button" class="switch' + (on ? ' on' : '') + '" role="switch" aria-checked="' + on + '"' +
      ' data-from="' + esc(z.id) + '" data-to="' + esc(z.id) + '" data-allow="' + (on ? '0' : '1') + '" aria-label="Devices on ' + esc(z.name) + ' can reach each other"><i></i></button>' +
      '<div><b>Devices on ' + esc(z.name) + ' can reach each other</b><div class="muted small">' +
      (on ? 'Like a normal home network.' : 'Off: like guest Wi-Fi, each device only reaches the internet and the networks allowed above.') + '</div></div></div>';
  }
  function wireChips(root) {
    root.querySelectorAll('.popt, .inside .switch').forEach(function (b) {
      b.addEventListener('click', function () {
        if (b.classList.contains('on') && b.classList.contains('popt')) return;
        b.disabled = true;
        var body = b.dataset.mode
          ? new URLSearchParams({ from: b.dataset.from, to: b.dataset.to, mode: b.dataset.mode })
          : new URLSearchParams({ from: b.dataset.from, to: b.dataset.to, allow: b.dataset.allow });
        fetch('/admin/network/links', { method: 'POST', body: body, credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
          .then(function () { location.reload(); });
      });
    });
  }
  function rulesStrip() {
    var strip = document.getElementById('nm-rules');
    if (!strip || M.zones.length < 2) { if (strip) strip.hidden = true; return; }
    var html = '<h2>How your networks connect</h2><p class="muted small">For each pair of networks, choose who can start a connection. ' +
      'The other side can always answer, so a phone on the main network can control a smart plug on IoT without the plug being able to reach the phone.</p><div class="pairs">';
    for (var i = 0; i < M.zones.length; i++) for (var j = i + 1; j < M.zones.length; j++) html += pairRow(M.zones[i], M.zones[j]);
    html += '</div><div class="insides">';
    M.zones.forEach(function (z) { if (!z.main) html += insideSwitch(z); });
    strip.innerHTML = html + '</div>';
    wireChips(strip);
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
  rulesStrip();
  svg.addEventListener('click', function (e) { if (e.target === svg) clearSelection(); });
  var q = new URLSearchParams(location.search);
  var want = q.get('device'), net = q.get('network');
  var idx = M.devices.findIndex(function (d) { return d.mac === want; });
  if (idx >= 0) selectDevice(idx, false);
  else if (net) { var z = zoneByID(net === 'main' ? '' : net); if (z) selectZone(z); else overviewPanel(); }
  else overviewPanel();
})();
