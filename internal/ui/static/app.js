// The page of connverifier ui. Every text it shows comes from the server, which
// renders the catalogs; anything a node or a result supplies is set as text,
// never parsed as markup.

const S = {
  token: null,
  lang: null,
  text: {},
  state: null,     // GET /api/state
  plan: null,      // the plan awaiting confirmation, with its command
  run: null,       // the run being followed
  editingNode: false,
  forms: {
    check: { family: '', mlab: false, cloudflare: false, librespeed: false, ookla: false, iperf3: '', inbound: false, lan: false },
    capacity: { max: 20000, only: '', family: '' },
    ports: { only: '', family: '', ports: '' },
    stability: { duration_min: 32, family: '', idle: true, timeline: true },
  },
};

const TRACE_SPAN = 60e3; // ms of readings a trace shows
const FRESH = 2500; // ms a reading stays current; rates come once a second

// ---- text -----------------------------------------------------------------

function t(key, params) {
  let s = S.text[key];
  if (s === undefined) return key;
  if (params) s = s.replace(/\{([a-z0-9_]+)\}/g, (m, k) => (k in params ? String(params[k]) : m));
  return s;
}

function applyStatic() {
  document.documentElement.lang = S.lang;
  for (const el of document.querySelectorAll('[data-t]')) el.textContent = t(el.dataset.t);
  document.querySelector('.tabs').setAttribute('aria-label', t('ui.nav.label'));
  document.querySelector('[data-lang]').textContent = t('ui.lang.other');
  document.querySelector('[data-version]').textContent = S.state ? 'ConnVerifier ' + S.state.version : '';
}

// ---- DOM ------------------------------------------------------------------

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') Object.assign(el.style, v); // an object: the CSP refuses style attributes
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'checked' || k === 'disabled' || k === 'value') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

// add appends children to el, skipping null, undefined and false.
function add(el, ...children) {
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) el.append(c);
  return el;
}

function button(label, kind, onclick, attrs) {
  return h('button', { type: 'button', class: 'btn ' + kind, onclick, ...attrs }, label);
}

function statusChip(status, word) {
  return h('span', { class: 'chip s-' + status }, h('i', { 'aria-hidden': 'true' }), word);
}

function toast(msg) {
  const el = document.querySelector('.toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { el.hidden = true; }, 2600);
}

function showError(el, err) {
  el.textContent = err.message;
  el.hidden = false;
}

// ---- server ---------------------------------------------------------------

class TokenError extends Error {}

function url(path, params) {
  const u = new URL(path, location.origin);
  u.searchParams.set('lang', S.lang);
  for (const [k, v] of Object.entries(params || {})) u.searchParams.set(k, v);
  return u;
}

async function request(path, opts = {}) {
  const headers = { Authorization: 'Bearer ' + S.token };
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(url(path, opts.params), {
      method: opts.method || 'GET', headers, signal: opts.signal,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    });
  } catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new Error(t('ui.error.network'));
  }
  if (res.status === 401) throw new TokenError();
  if (!res.ok) {
    let msg = t('ui.error.http', { code: res.status });
    try { msg = (await res.json()).error || msg; } catch { /* not JSON */ }
    throw new Error(msg);
  }
  return res;
}

async function api(path, opts) {
  const res = await request(path, opts);
  return res.status === 204 ? null : res.json();
}

async function loadText() {
  const res = await fetch(url('/api/text'));
  S.text = await res.json();
  applyStatic();
}

async function refreshState() {
  S.state = await api('/api/state');
  document.querySelector('[data-version]').textContent = 'ConnVerifier ' + S.state.version;
  const live = document.querySelector('.live-pill');
  live.hidden = !(S.state.run && S.state.run.running) || route().name === 'run';
}

// ---- routes ---------------------------------------------------------------

function route() {
  const [name, ...rest] = location.hash.replace(/^#\/?/, '').split('/');
  return { name: name || 'check', arg: rest.join('/') };
}

const views = { check: viewCheck, more: viewMore, stability: viewStability, run: viewRun, result: viewResult, history: viewHistory, compare: viewCompare };

let renderSeq = 0;

async function render() {
  const seq = ++renderSeq;
  const r = route();
  const view = views[r.name] || viewCheck;
  for (const a of document.querySelectorAll('.tabs a')) {
    a.classList.toggle('on', a.dataset.route === r.name || ((r.name === 'result' || r.name === 'compare') && a.dataset.route === 'history'));
  }
  if (r.name !== 'run') stopTicker();
  let node;
  try {
    node = await view(r.arg);
  } catch (e) {
    if (e instanceof TokenError) return tokenScreen();
    node = page('', h('section', { class: 'panel' }, h('p', { class: 'error' }, e.message)));
  }
  if (seq !== renderSeq) return; // a later navigation won
  const main = document.getElementById('view');
  main.replaceChildren(node);
  document.querySelector('.live-pill').hidden = !(S.state && S.state.run && S.state.run.running) || r.name === 'run';
  if (r.name === 'run') drawRun();
}

function page(kind, ...children) {
  return h('div', { class: 'page ' + kind }, ...children);
}

function hero(kicker, title, lede) {
  return h('header', { class: 'hero' },
    h('div', { class: 'kicker' }, kicker),
    h('h1', {}, title),
    lede ? h('p', { class: 'lede' }, lede) : null);
}

function busy() {
  return S.state && S.state.run && S.state.run.running;
}

// ---- token ----------------------------------------------------------------

// readToken takes the token from the address, where ConnVerifier puts it, into
// this tab's storage and off the address bar. It reports whether there was one.
function readToken() {
  const m = location.hash.match(/(?:^#|&)t=([A-Za-z0-9_-]+)/);
  if (m) {
    sessionStorage.setItem('cv.token', m[1]);
    history.replaceState(null, '', location.pathname + '#/');
  }
  S.token = sessionStorage.getItem('cv.token');
  return !!m;
}

function tokenScreen() {
  document.querySelector('.tabs').hidden = true;
  document.getElementById('view').replaceChildren(page('token',
    h('section', { class: 'panel lock' },
      h('div', { class: 'kicker' }, t('ui.token.kicker')),
      h('h1', {}, t('ui.token.title')),
      h('p', { class: 'lede' }, t('ui.token.body')))));
}

// ---- node -----------------------------------------------------------------

function nodePanel(required) {
  const n = S.state.node;
  const box = h('section', { class: 'panel node' }, h('div', { class: 'label' }, t('ui.node.title')));
  if (n && !S.editingNode) {
    add(box, 
      h('div', { class: 'node-id' },
        h('span', { class: 'node-name' }, n.label),
        h('span', { class: 'tag' }, t('ui.node.source.' + n.source))),
      h('div', { class: 'row' },
        button(t('ui.node.change'), 'ghost', () => { S.editingNode = true; render(); }),
        n.source === 'env' ? null : button(t('ui.node.forget'), 'ghost', forgetInvite)));
    if (n.source === 'env') add(box, h('p', { class: 'hint' }, t('ui.node.env')));
    return box;
  }
  const area = h('textarea', { rows: '3', spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off', placeholder: 'cvi1_…', 'aria-label': t('ui.node.paste') });
  const remember = h('input', { type: 'checkbox', checked: true });
  const err = h('p', { class: 'error', role: 'alert', hidden: true });
  const use = async () => {
    err.hidden = true;
    try {
      S.state.node = await api('/api/invite', { method: 'PUT', body: { invite: area.value.trim(), remember: remember.checked } });
      S.editingNode = false;
      S.plan = null;
      render();
    } catch (e) {
      if (e instanceof TokenError) return tokenScreen();
      showError(err, e);
    }
  };
  add(box, 
    h('p', { class: 'hint' }, t(required ? 'ui.node.required' : 'ui.node.optional')),
    area,
    h('label', { class: 'tick' }, remember, h('span', {}, t('ui.node.remember'))),
    h('div', { class: 'row' },
      button(t('ui.node.use'), 'solid', use),
      S.editingNode ? button(t('ui.cancel'), 'ghost', () => { S.editingNode = false; render(); }) : null),
    err);
  return box;
}

async function forgetInvite() {
  try {
    const r = await api('/api/invite', { method: 'DELETE' });
    S.state.node = r && r.label ? r : null;
    S.plan = null;
    toast(t('ui.node.forgotten'));
    render();
  } catch (e) {
    if (e instanceof TokenError) return tokenScreen();
    toast(e.message);
  }
}

// ---- forms ----------------------------------------------------------------

function radios(name, value, options, onchange) {
  return h('div', { class: 'seg', role: 'radiogroup' }, options.map(([v, label]) =>
    h('label', {},
      h('input', { type: 'radio', name, value: v, checked: v === value, onchange: () => onchange(v) }),
      h('span', {}, label))));
}

function tick(label, checked, onchange, note) {
  return h('label', { class: 'tick' },
    h('input', { type: 'checkbox', checked, onchange: (e) => onchange(e.target.checked) }),
    h('span', {}, label, note ? h('small', {}, note) : null));
}

function field(label, input, note) {
  return h('label', { class: 'field' }, h('span', { class: 'label' }, label), input, note ? h('small', {}, note) : null);
}

function familyRadios(form) {
  return radios('family-' + Math.random().toString(36).slice(2), form.family, [
    ['', t('ui.family.both')], ['4', t('ui.family.v4')], ['6', t('ui.family.v6')],
  ], (v) => { form.family = v; });
}

// planBody is what /api/plan takes for command, from its form.
function planBody(command) {
  const f = S.forms[command];
  if (command !== 'stability') return { command, ...f };
  const only = [f.idle ? 'tcp-idle,udp-idle' : '', f.timeline ? 'stability' : ''].filter(Boolean).join(',');
  return { command, family: f.family, duration_s: Math.round(f.duration_min * 60), only };
}

async function makePlan(command, err) {
  err.hidden = true;
  try {
    const body = planBody(command);
    const p = await api('/api/plan', { method: 'POST', body });
    S.plan = { ...p, command };
    render();
  } catch (e) {
    if (e instanceof TokenError) return tokenScreen();
    showError(err, e);
  }
}

function confirmPanel() {
  const p = S.plan;
  const consent = h('input', { type: 'checkbox' });
  const err = h('p', { class: 'error', role: 'alert', hidden: true });
  const go = async (ev) => {
    ev.target.disabled = true;
    err.hidden = true;
    try {
      await api('/api/start', { method: 'POST', body: { plan_id: p.plan_id, mlab: consent.checked } });
      S.plan = null;
      S.run = newRun(p.command);
      S.run.duration = p.duration_ms || 0;
      await refreshState();
      location.hash = '#/run';
      follow(0);
    } catch (e) {
      ev.target.disabled = false;
      if (e instanceof TokenError) return tokenScreen();
      showError(err, e);
    }
  };
  const box = h('section', { class: 'panel confirm' },
    h('div', { class: 'label' }, t('ui.confirm.kicker')),
    h('h2', {}, t('ui.confirm.title.' + p.command)),
    p.steps ? h('p', { class: 'count' }, t('ui.confirm.steps', { steps: p.steps })) : null);
  if (p.notices && p.notices.length) {
    add(box, h('div', { class: 'notice' + (p.stress ? ' stress' : '') }, p.notices.map((n) => h('p', {}, n))));
  }
  if (p.mlab && p.mlab.offered) {
    add(box, h('div', { class: 'consent' },
      h('div', { class: 'label' }, t('ui.confirm.mlab')),
      (p.mlab.notice || []).map((n) => h('p', {}, n)),
      h('label', { class: 'tick' }, consent, h('span', {}, t('ui.confirm.mlab.agree')))));
  }
  add(box, 
    h('div', { class: 'row' },
      button(t('ui.confirm.start'), 'go', go, { disabled: busy() }),
      button(t('ui.confirm.back'), 'ghost', () => { S.plan = null; render(); })),
    busy() ? h('p', { class: 'hint' }, t('ui.busy')) : null,
    err);
  return box;
}

// ---- check ----------------------------------------------------------------

async function viewCheck() {
  await refreshState();
  document.title = t('ui.check.title') + ' · ConnVerifier';
  const f = S.forms.check;
  const head = hero(t('ui.check.kicker'), t('ui.check.title'), t('ui.check.lede'));
  if (S.plan && S.plan.command === 'check') return page('check', head, h('div', { class: 'cols' }, nodePanel(false), confirmPanel()));

  const err = h('p', { class: 'error', role: 'alert', hidden: true });
  const more = h('details', { class: 'more' },
    h('summary', {}, t('ui.check.options')),
    h('div', { class: 'opts' },
      field(t('ui.family.label'), familyRadios(f)),
      h('div', { class: 'label' }, t('ui.check.open')),
      S.state.node ? tick(t('ui.check.mlab'), f.mlab, (v) => { f.mlab = v; }, t('ui.check.mlab.note')) : null,
      tick(t('ui.check.cloudflare'), f.cloudflare, (v) => { f.cloudflare = v; }, t('ui.check.cloudflare.note')),
      tick(t('ui.check.librespeed'), f.librespeed, (v) => { f.librespeed = v; }),
      h('div', { class: 'label' }, t('ui.check.tools')),
      tick(t('ui.check.ookla'), f.ookla, (v) => { f.ookla = v; }, t('ui.check.ookla.note')),
      field(t('ui.check.iperf3'), h('input', { type: 'text', value: f.iperf3, placeholder: 'iperf.example:5201', spellcheck: 'false', oninput: (e) => { f.iperf3 = e.target.value.trim(); } })),
      h('div', { class: 'label' }, t('ui.check.reach')),
      S.state.node ? tick(t('ui.check.inbound'), f.inbound, (v) => { f.inbound = v; }, t('ui.check.inbound.note')) : null,
      tick(t('ui.check.lan'), f.lan, (v) => { f.lan = v; }, t('ui.check.lan.note'))));
  const form = h('section', { class: 'panel plan' },
    h('div', { class: 'label' }, t('ui.check.what')),
    h('ol', { class: 'seq' },
      ['ui.check.seq.local', 'ui.check.seq.idle', 'ui.check.seq.nat', 'ui.check.seq.load', 'ui.check.seq.open'].map((k) => h('li', {}, t(k)))),
    more,
    h('div', { class: 'row' }, button(t('ui.check.prepare'), 'go', () => makePlan('check', err), { disabled: busy() })),
    busy() ? h('p', { class: 'hint' }, t('ui.busy')) : null,
    err);
  return page('check', head, h('div', { class: 'cols' }, nodePanel(false), form));
}

// ---- more -----------------------------------------------------------------

async function viewMore() {
  await refreshState();
  document.title = t('ui.more.title') + ' · ConnVerifier';
  const head = hero(t('ui.more.kicker'), t('ui.more.title'), t('ui.more.lede'));
  const pane = (command, body) => {
    if (S.plan && S.plan.command === command) return confirmPanel();
    const err = h('p', { class: 'error', role: 'alert', hidden: true });
    return h('section', { class: 'panel plan' },
      h('div', { class: 'label' }, t('ui.' + command + '.kicker')),
      h('h2', {}, t('ui.' + command + '.title')),
      h('p', { class: 'hint' }, t('ui.' + command + '.what')),
      body,
      h('div', { class: 'row' }, button(t('ui.check.prepare'), 'go', () => makePlan(command, err), { disabled: busy() || !S.state.node })),
      S.state.node ? null : h('p', { class: 'hint' }, t('ui.more.needs_node')),
      err);
  };
  const c = S.forms.capacity;
  const num = (form, key, min) => h('input', { type: 'number', min: String(min), step: '1', inputmode: 'numeric', value: String(form[key]), oninput: (e) => { form[key] = Number(e.target.value) || 0; } });
  const capacity = pane('capacity', h('div', { class: 'opts' },
    field(t('ui.ports.protocols'), radios('capacity-only', c.only, [['', t('ui.ports.both')], ['tcp-capacity', 'TCP'], ['udp-capacity', 'UDP']], (v) => { c.only = v; })),
    field(t('ui.family.label'), familyRadios(c)),
    field(t('ui.capacity.max'), num(c, 'max', 1), t('ui.capacity.max.note'))));
  const p = S.forms.ports;
  const ports = pane('ports', h('div', { class: 'opts' },
    field(t('ui.ports.protocols'), radios('ports-only', p.only, [['', t('ui.ports.both')], ['tcp-ports', 'TCP'], ['udp-ports', 'UDP']], (v) => { p.only = v; })),
    field(t('ui.family.label'), familyRadios(p)),
    field(t('ui.ports.range'), h('input', { type: 'text', value: p.ports, placeholder: t('ui.ports.range.all'), spellcheck: 'false', oninput: (e) => { p.ports = e.target.value.trim(); } }), t('ui.ports.range.note'))));
  return page('more', head, nodePanel(true), h('div', { class: 'cols' }, capacity, ports));
}

// ---- stability ------------------------------------------------------------

async function viewStability() {
  await refreshState();
  document.title = t('ui.stability.title') + ' · ConnVerifier';
  const head = hero(t('ui.stability.kicker'), t('ui.stability.title'), t('ui.stability.lede'));
  if (S.plan && S.plan.command === 'stability') return page('stability', head, h('div', { class: 'cols' }, nodePanel(true), confirmPanel()));
  const f = S.forms.stability;
  const err = h('p', { class: 'error', role: 'alert', hidden: true });
  const blocked = () => busy() || !S.state.node || !(f.idle || f.timeline);
  const go = button(t('ui.check.prepare'), 'go', () => makePlan('stability', err), { disabled: blocked() });
  const form = h('section', { class: 'panel plan' },
    h('div', { class: 'label' }, t('ui.stability.what')),
    h('ol', { class: 'seq' }, ['ui.stability.seq.idle', 'ui.stability.seq.timeline', 'ui.stability.seq.disk'].map((k) => h('li', {}, t(k)))),
    h('div', { class: 'opts' },
      field(t('ui.stability.duration'), h('input', { type: 'number', min: '2', max: '1440', step: '1', inputmode: 'numeric', value: String(f.duration_min), oninput: (e) => { f.duration_min = Number(e.target.value) || 0; } }), t('ui.stability.duration.note')),
      field(t('ui.family.label'), familyRadios(f)),
      h('div', { class: 'label' }, t('ui.stability.checks')),
      tick(t('ui.stability.idle'), f.idle, (v) => { f.idle = v; go.disabled = blocked(); }, t('ui.stability.idle.note')),
      tick(t('ui.stability.timeline'), f.timeline, (v) => { f.timeline = v; go.disabled = blocked(); }, t('ui.stability.timeline.note'))),
    h('div', { class: 'row' }, go),
    S.state.node ? null : h('p', { class: 'hint' }, t('ui.more.needs_node')),
    busy() ? h('p', { class: 'hint' }, t('ui.busy')) : null,
    err);
  return page('stability', head, h('div', { class: 'cols' }, nodePanel(true), form));
}

// ---- run ------------------------------------------------------------------

function newRun(command) {
  return {
    command, seq: 0, steps: [], current: null, live: new Map(), hold: null, held: [], wait: null, scan: null, done: null, began: Date.now(), stopping: false,
    duration: 0, ticks: new Map(), counts: new Map(), events: [], t0: 0, // stability: window readings by family, timeline events
  };
}

let stream = null;

async function follow(after) {
  if (stream) stream.abort();
  const ctrl = new AbortController();
  stream = ctrl;
  let res;
  try {
    res = await request('/api/run/events', { params: { after }, signal: ctrl.signal });
  } catch (e) {
    if (e.name === 'AbortError') return;
    if (e instanceof TokenError) return tokenScreen();
    setTimeout(() => { if (stream === ctrl) follow(S.run ? S.run.seq : 0); }, 1500);
    return;
  }
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += value;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (line) onEvent(JSON.parse(line));
      }
    }
  } catch (e) {
    if (e.name === 'AbortError') return;
  }
  if (stream === ctrl && S.run && !S.run.done) {
    setTimeout(() => { if (stream === ctrl) follow(S.run.seq); }, 1000);
  }
}

function onEvent(e) {
  const r = S.run;
  if (!r) return;
  r.seq = Math.max(r.seq, e.seq || 0);
  switch (e.kind) {
    case 'begin':
      r.current = { step: e.step, steps: e.steps, text: e.text, checks: e.checks || [], family: e.family, ends: [] };
      r.steps.push(r.current);
      r.live.clear();
      r.hold = null;
      r.held = [];
      r.wait = null;
      r.scan = null;
      break;
    case 'end': {
      const s = [...r.steps].reverse().find((x) => x.checks.includes(e.check) && (!e.family || !x.family || x.family === e.family)) || r.current;
      if (s) s.ends.push(e);
      break;
    }
    case 'rate': {
      const key = e.check + '|' + e.family + '|' + e.direction;
      const series = r.live.get(key) || { direction: e.direction, label: e.label, points: [] };
      series.label = e.label;
      series.value = e.value;
      series.at = Date.now();
      series.points.push({ at: series.at, v: e.bps });
      while (series.points[0].at < series.at - TRACE_SPAN) series.points.shift();
      r.live.set(key, series);
      break;
    }
    case 'hold':
      r.hold = e;
      r.wait = null;
      r.held.push({ at: Date.now(), v: e.active });
      // a fixed count scrolls by; finding a limit keeps its whole climb, a few minutes at most
      if (e.check === 'tcp-hold') while (r.held[0].at < Date.now() - TRACE_SPAN) r.held.shift();
      break;
    case 'wait': r.wait = e; break;
    case 'scan': r.scan = e; break;
    case 'tick': {
      r.duration = e.duration_ms || r.duration;
      const series = r.ticks.get(e.family) || [];
      series.push({ at: e.elapsed_ms, p50: e.p50_ms, loss: e.loss_pct });
      r.ticks.set(e.family, series);
      r.counts.set(e.family, e.events);
      r.last = e;
      r.t0 = Date.now() - e.elapsed_ms; // the run's start on this clock, for placing events
      break;
    }
    case 'timeline': {
      // an interval comes again when it ends: the later sending replaces the earlier
      const key = e.family + '|' + e.event.kind + '|' + e.event.at;
      const item = { key, family: e.family, text: e.text, ...e.event };
      const i = r.events.findIndex((x) => x.key === key);
      if (i >= 0) r.events[i] = item; else r.events.push(item);
      break;
    }
    case 'done':
      r.done = e;
      if (stream) stream.abort();
      stream = null;
      setTimeout(() => {
        if (route().name === 'run') location.hash = '#/result/' + (e.run_id || 'last');
      }, 900);
      break;
  }
  if (route().name === 'run') drawRun();
}

let ticker = null;

function stopTicker() {
  clearInterval(ticker);
  ticker = null;
}

async function viewRun() {
  await refreshState();
  document.title = t('ui.run.title') + ' · ConnVerifier';
  const live = S.state.run;
  if (!S.run && live) {
    S.run = newRun(live.command);
    follow(0);
  }
  if (!S.run) {
    return page('run', hero(t('ui.run.kicker'), t('ui.run.none'), null), h('p', {}, h('a', { href: '#/', class: 'btn ghost' }, t('ui.nav.check'))));
  }
  const r = S.run;
  const stop = button(t('ui.run.stop'), 'stop', async (ev) => {
    ev.target.disabled = true;
    r.stopping = true;
    drawRun();
    try { await api('/api/stop', { method: 'POST' }); } catch (e) { toast(e.message); }
  }, { 'data-stop': '' });
  const el = page('run',
    h('header', { class: 'hero run-head' },
      h('div', { class: 'kicker' }, t('ui.run.kicker'), ' · ', t('ui.command.' + r.command)),
      h('h1', { 'data-step': '' }),
      h('div', { class: 'run-meta' }, h('span', { 'data-elapsed': '' }), stop)),
    h('div', { class: 'run-grid' },
      h('section', { class: 'panel instrument', 'aria-live': 'off' },
        h('div', { class: 'what', 'data-what': '' }),
        h('div', { class: 'readout', 'data-readout': '' }),
        h('div', { class: 'trace-wrap' }, h('canvas', { class: 'trace', 'data-trace': '' }), h('span', { class: 'trace-max', 'data-max': '' })),
        h('div', { class: 'meter', 'data-meter': '', hidden: true }, h('i', {})),
        h('p', { class: 'sub', 'data-sub': '' })),
      h('section', { class: 'panel steps' },
        h('div', { class: 'label' }, t('ui.run.sequence')),
        h('ol', { class: 'timeline', 'data-steps': '', 'aria-live': 'polite' }),
        r.command === 'stability' ? [
          h('div', { class: 'label events-label' }, t('ui.stability.events')),
          h('ol', { class: 'events', 'data-events': '', 'aria-live': 'polite' })] : null)));
  stopTicker();
  ticker = setInterval(() => drawElapsed(), 1000);
  return el;
}

function drawElapsed() {
  const el = document.querySelector('[data-elapsed]');
  if (!el || !S.run) return;
  const s = Math.floor((Date.now() - S.run.began) / 1000);
  el.textContent = t('ui.run.elapsed', { time: Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0') });
}

function drawRun() {
  const r = S.run;
  const root = document.querySelector('.page.run');
  if (!r || !root) return;
  drawElapsed();
  const stepEl = root.querySelector('[data-step]');
  if (r.done) stepEl.textContent = r.done.interrupted ? t('ui.run.stopped') : t('ui.run.finished');
  else if (r.current) stepEl.textContent = t('ui.run.step', { step: r.current.step, steps: r.current.steps });
  else stepEl.textContent = t('ui.run.starting');
  const stop = root.querySelector('[data-stop]');
  if (stop) {
    stop.disabled = r.stopping || !!r.done;
    if (r.stopping && !r.done) stop.textContent = t('ui.run.stopping');
  }
  if (r.done && r.done.error) {
    root.querySelector('[data-sub]').textContent = r.done.error;
  }

  // the sequence, rebuilt only when it changes: rate events redraw every second,
  // and a rebuilt item would replay its rise
  const list = root.querySelector('[data-steps]');
  const shape = r.steps.map((s) => s.ends.length).join() + '/' + (r.current ? r.current.step + ':' + r.current.steps : '') + '/' + !!r.done;
  if (list.dataset.shape !== shape) {
    const shown = list.dataset.shape === undefined ? 0 : Number(list.dataset.shown);
    list.dataset.shape = shape;
    list.dataset.shown = String(r.steps.length);
    list.replaceChildren(...r.steps.map((s, i) => {
      const open = s === r.current && !r.done && s.ends.length < s.checks.length;
      const single = s.ends.length === 1 && s.ends[0].text === s.text;
      return h('li', { class: (open ? 'open' : 'closed') + (i >= shown ? ' new' : '') },
        h('span', { class: 'num' }, String(s.step).padStart(2, '0')),
        h('div', { class: 'step' },
          h('div', { class: 'name' }, s.text, single ? statusChip(s.ends[0].status, t('status.' + s.ends[0].status)) : null),
          s.ends.length && !single ? h('ul', { class: 'ends' }, s.ends.map((e) => h('li', {}, statusChip(e.status, t('status.' + e.status)), h('span', {}, e.text)))) : null));
    }));
    if (r.current && !r.done) {
      for (let k = r.current.step + 1; k <= r.current.steps; k++) {
        list.append(h('li', { class: 'pending' }, h('span', { class: 'num' }, String(k).padStart(2, '0')), h('div', { class: 'step' }, h('div', { class: 'name' }, '—'))));
      }
    }
  }

  // the stability timeline, newest first, rebuilt when an event starts or ends
  const evList = root.querySelector('[data-events]');
  if (evList) {
    const evShape = r.events.map((e) => e.key + ':' + e.duration_ms + ':' + e.open).join();
    if (evList.dataset.shape !== evShape) {
      evList.dataset.shape = evShape;
      evList.replaceChildren(...(r.events.length
        ? runs([...r.events].reverse(), (e) => e.text).map(({ item: e, n }) =>
          h('li', { class: 'ev k-' + e.kind }, h('time', {}, clockTime(e.at)), h('span', {}, e.text, times(n))))
        : [h('li', { class: 'none' }, t('ui.stability.no_events'))]));
    }
  }

  // the instrument
  const what = root.querySelector('[data-what]');
  const readout = root.querySelector('[data-readout]');
  const meter = root.querySelector('[data-meter]');
  const sub = root.querySelector('[data-sub]');
  const canvas = root.querySelector('[data-trace]');
  const wrap = canvas.parentElement;
  const maxEl = root.querySelector('[data-max]');
  meter.hidden = true;
  wrap.hidden = true;
  if (!r.done) sub.textContent = '';
  const fresh = [...r.live.values()].filter((x) => Date.now() - x.at < FRESH);
  if (r.done) {
    what.textContent = t('ui.run.saving');
    readout.replaceChildren(h('span', { class: 'idle' }, '✓'));
  } else if (r.command === 'stability' && r.ticks.size) {
    const last = r.last;
    const elapsed = Math.max(...[...r.ticks.values()].map((s) => s[s.length - 1].at));
    const total = r.duration || elapsed;
    what.textContent = t('ui.stability.watching');
    readout.replaceChildren(
      h('span', { class: 'figure' }, h('b', {}, last.p50_ms != null ? msText(last.p50_ms) : '—'), h('small', {}, 'ms'), h('em', {}, t('ui.stability.p50'))),
      h('span', { class: 'figure second' }, h('b', {}, last.loss_pct != null ? pctText(last.loss_pct) : '—'), h('small', {}, '%'), h('em', {}, t('ui.stability.loss'))),
      h('span', { class: 'figure second' }, h('b', {}, String(r.events.length)), h('em', {}, t('ui.stability.event_count'))));
    wrap.hidden = false;
    drawWatch(canvas, maxEl, r.ticks, total, r.events.map((e) => ({ ...e, start: Date.parse(e.at) - r.t0 })));
    meter.hidden = false;
    meter.firstChild.style.width = Math.min(100, (elapsed / total) * 100) + '%';
    const left = Math.max(0, Math.round((total - elapsed) / 1000));
    sub.textContent = t('ui.stability.remaining', { time: Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0') });
  } else if (fresh.length) {
    fresh.sort((a, b) => (a.direction === 'download' ? -1 : 1) - (b.direction === 'download' ? -1 : 1));
    what.textContent = r.current ? r.current.text : '';
    wrap.hidden = false;
    readout.replaceChildren(...fresh.map((x, i) => {
      const [num, unit] = splitValue(x.value);
      return h('span', { class: 'figure' + (i ? ' second' : '') }, h('b', {}, num), h('small', {}, unit), h('em', {}, t('ui.dir.' + x.direction)));
    }));
    drawTrace(canvas, maxEl, [...r.live.values()]);
  } else if (r.wait) {
    const left = Math.max(0, Math.round((r.wait.duration_ms - r.wait.elapsed_ms) / 1000));
    what.textContent = r.current ? r.current.text : '';
    readout.replaceChildren(h('span', { class: 'figure' }, h('b', {}, Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0')), h('em', {}, t('ui.run.wait'))));
    meter.hidden = false;
    meter.firstChild.style.width = Math.min(100, (r.wait.elapsed_ms / r.wait.duration_ms) * 100) + '%';
    sub.textContent = t('ui.run.wait.note');
  } else if (r.hold) {
    const fixed = r.hold.check === 'tcp-hold';
    what.textContent = r.current ? r.current.text : '';
    wrap.hidden = false;
    if (fixed) {
      drawTrace(canvas, maxEl, [{ direction: 'download', points: r.held }], { top: r.hold.target, label: String(r.hold.target) });
    } else {
      const top = niceCeil(Math.max(10, ...r.held.map((p) => p.v)) * 1.15);
      drawTrace(canvas, maxEl, [{ direction: 'download', points: r.held }], { top, label: String(top), span: Math.max(TRACE_SPAN, Date.now() - r.held[0].at) });
    }
    readout.replaceChildren(h('span', { class: 'figure' }, h('b', {}, String(r.hold.active)), h('small', {}, '/ ' + r.hold.target), h('em', {}, t(fixed ? 'ui.run.active' : 'ui.run.held'))),
      h('span', { class: 'figure second' }, h('b', {}, String(r.hold.drops)), h('em', {}, t(fixed ? 'ui.run.drops' : 'ui.run.evicted'))));
  } else if (r.scan) {
    const pct = r.scan.total ? Math.floor((r.scan.done / r.scan.total) * 100) : 0;
    what.textContent = r.current ? r.current.text : '';
    readout.replaceChildren(h('span', { class: 'figure' }, h('b', {}, String(pct)), h('small', {}, '%'), h('em', {}, t('ui.run.pass', { pass: r.scan.pass }))),
      h('span', { class: 'figure second' }, h('b', {}, String(r.scan.reached)), h('em', {}, t('ui.run.reached'))));
    meter.hidden = false;
    meter.firstChild.style.width = pct + '%';
  } else {
    what.textContent = t('ui.run.now');
    readout.replaceChildren(h('div', { class: 'now' }, r.current ? r.current.text : t('ui.run.starting')), h('span', { class: 'sweep' }, h('i', {})));
  }
}

function splitValue(v) {
  const m = /^(\S+)\s+(.+)$/.exec(v || '');
  return m ? [m[1], m[2]] : [v || '', ''];
}

function niceCeil(x) {
  if (x <= 0) return 1e6;
  const p = Math.pow(10, Math.floor(Math.log10(x)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= x) return m * p;
  return 10 * p;
}

function rateText(bps) {
  const m = bps / 1e6;
  return (m >= 100 ? m.toFixed(0) : m >= 10 ? m.toFixed(1) : m.toFixed(2)) + ' Mbit/s';
}

// runs folds consecutive items with the same key into one, with how many: four
// connections that drop together read as one line.
function runs(items, key) {
  const out = [];
  for (const item of items) {
    const last = out[out.length - 1];
    if (last && key(last.item) === key(item)) last.n++;
    else out.push({ item, n: 1 });
  }
  return out;
}

function times(n) { return n > 1 ? h('b', { class: 'times' }, '×' + n) : null; }

function msText(v) { return v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2); }

function pctText(v) { return v >= 10 ? v.toFixed(0) : v.toFixed(1); }

function clockTime(iso) {
  return new Date(iso).toLocaleTimeString(S.lang, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

// durationText writes ms as the catalogs do: seconds under a minute, else minutes, else hours.
function durationText(ms) {
  const s = ms / 1000;
  if (s < 60) return Math.round(s) + ' s';
  if (s < 3600) return +(s / 60).toFixed(1) + ' min';
  return +(s / 3600).toFixed(1) + ' h';
}

const EVENT_COLOR = { unreachable: '--fail', loss: '--warn', latency: '--invalid', drop: '--fail', address: '--ink-2', route: '--ink-2' };

// drawWatch plots window round trips (a line per family) over a whole run of span
// ms, with loss as bars along the floor and events as bands or ticks; series maps a
// family to points {at, p50, loss} with at in ms from the start, events carry start
// in the same ms.
function drawWatch(canvas, maxEl, series, span, events) {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth;
  const hgt = canvas.clientHeight;
  if (!w || !hgt || !span) return;
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(hgt * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(hgt * dpr);
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, hgt);
  const css = getComputedStyle(document.documentElement);
  const color = (v) => css.getPropertyValue(v).trim();
  const floor = Math.round(hgt * 0.22); // the loss strip
  const plot = hgt - floor - 6;
  const x = (at) => (Math.max(0, Math.min(span, at)) / span) * w;
  ctx.strokeStyle = color('--trace-grid');
  ctx.lineWidth = 1;
  for (let i = 1; i < 4; i++) {
    const y = Math.round((plot * i) / 4) + 0.5;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }
  ctx.beginPath(); ctx.moveTo(0, plot + 3.5); ctx.lineTo(w, plot + 3.5); ctx.stroke();
  for (const e of events) { // bands behind the lines, ticks on top of them
    if (e.duration_ms > 0 || e.open) {
      const end = e.open && !e.duration_ms ? span : e.start + e.duration_ms;
      ctx.globalAlpha = 0.14;
      ctx.fillStyle = color(EVENT_COLOR[e.kind] || '--ink-3');
      ctx.fillRect(x(e.start), 0, Math.max(2, x(end) - x(e.start)), hgt);
      ctx.globalAlpha = 1;
    }
  }
  const all = [...series.values()].flat();
  const top = niceCeil(Math.max(1, ...all.map((p) => p.p50 || 0)) * 1.15);
  maxEl.textContent = msText(top) + ' ms';
  const y = (v) => plot - (v / top) * (plot - 4) - 2;
  const lossTop = 20; // % at the strip's top; more is clipped
  let k = 0;
  for (const [, pts] of [...series.entries()].sort()) {
    ctx.fillStyle = color(k ? '--ink-2' : '--accent');
    for (const p of pts) {
      if (!p.loss) continue;
      const bh = Math.max(1.5, (Math.min(p.loss, lossTop) / lossTop) * (floor - 2));
      ctx.globalAlpha = k ? 0.55 : 0.8;
      ctx.fillRect(x(p.at) - 2, hgt - bh, 3, bh);
    }
    ctx.globalAlpha = 1;
    ctx.strokeStyle = color(k ? '--ink-2' : '--accent');
    ctx.lineWidth = k ? 1.5 : 2;
    ctx.setLineDash(k ? [4, 3] : []);
    ctx.lineJoin = 'round';
    ctx.beginPath();
    let pen = false;
    pts.forEach((p) => {
      if (p.p50 == null) { pen = false; return; }
      if (pen) ctx.lineTo(x(p.at), y(p.p50)); else ctx.moveTo(x(p.at), y(p.p50));
      pen = true;
    });
    ctx.stroke();
    ctx.setLineDash([]);
    k++;
  }
  for (const e of events) {
    if (e.duration_ms > 0 || e.open) continue;
    const px = Math.round(x(e.start)) + 0.5;
    ctx.strokeStyle = color(EVENT_COLOR[e.kind] || '--ink-3');
    ctx.lineWidth = 1.5;
    ctx.beginPath(); ctx.moveTo(px, 0); ctx.lineTo(px, plot); ctx.stroke();
    ctx.fillStyle = ctx.strokeStyle;
    ctx.beginPath(); ctx.moveTo(px - 4, 0); ctx.lineTo(px + 4, 0); ctx.lineTo(px, 6); ctx.fill();
  }
}

// drawTrace plots the readings of the last TRACE_SPAN on one time axis, now at
// the right edge, breaking a line where its readings stopped for over FRESH (a
// phase without that direction); scale gives a fixed top, else it fits the rates.
function drawTrace(canvas, maxEl, series, scale) {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth;
  const hgt = canvas.clientHeight;
  if (!w || !hgt) return;
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(hgt * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(hgt * dpr);
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, hgt);
  const css = getComputedStyle(document.documentElement);
  const grid = css.getPropertyValue('--trace-grid').trim();
  const colors = { download: css.getPropertyValue('--accent').trim(), upload: css.getPropertyValue('--ink-2').trim() };
  ctx.strokeStyle = grid;
  ctx.lineWidth = 1;
  for (let i = 1; i < 4; i++) {
    const y = Math.round((hgt * i) / 4) + 0.5;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }
  for (let i = 1; i < 9; i++) {
    const x = Math.round((w * i) / 9) + 0.5;
    ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, hgt); ctx.stroke();
  }
  const top = scale ? scale.top : niceCeil(Math.max(1, ...series.flatMap((s) => s.points.map((p) => p.v))) * 1.1);
  maxEl.textContent = scale ? scale.label : rateText(top);
  const now = Date.now();
  const span = (scale && scale.span) || TRACE_SPAN;
  const x = (at) => w - ((now - at) / span) * w;
  const y = (v) => hgt - (v / top) * (hgt - 4) - 2;
  for (const s of series) {
    const pts = s.points;
    if (!pts.length) continue;
    ctx.strokeStyle = colors[s.direction] || colors.download;
    ctx.lineWidth = s.direction === 'upload' ? 1.5 : 2;
    ctx.setLineDash(s.direction === 'upload' ? [4, 3] : []);
    ctx.lineJoin = 'round';
    ctx.beginPath();
    pts.forEach((p, i) => {
      if (i === 0 || p.at - pts[i - 1].at > FRESH) ctx.moveTo(x(p.at), y(p.v)); else ctx.lineTo(x(p.at), y(p.v));
    });
    ctx.stroke();
    const last = pts[pts.length - 1];
    ctx.setLineDash([]);
    ctx.fillStyle = colors[s.direction] || colors.download;
    ctx.beginPath();
    ctx.arc(x(last.at), y(last.v), 3, 0, Math.PI * 2);
    ctx.fill();
  }
}

// ---- result ---------------------------------------------------------------

async function viewResult(id) {
  await refreshState();
  const data = await api('/api/runs/' + encodeURIComponent(id));
  const v = data.summary;
  document.title = t('ui.result.title') + ' · ConnVerifier';
  const el = page('result', h('header', { class: 'hero' },
    h('div', { class: 'kicker' }, t('ui.result.kicker')),
    h('p', { class: 'meta' }, v.header)));
  if (v.interrupted) add(el, h('p', { class: 'banner' }, v.interrupted));

  for (const p of v.paths || []) {
    add(el, h('section', { class: 'uses' },
      h('h2', { class: 'path' }, p.heading),
      h('div', { class: 'plates' }, p.uses.map(useCard))));
  }

  const rows = h('div', { class: 'checks' }, (v.checks || []).map((c) => checkRow(c, data.detail)));
  const watched = (v.checks || []).some((c) => c.id === 'stability' || c.id.endsWith('-idle'));
  const counted = (v.checks || []).some((c) => c.id === 'tcp-capacity' || c.id === 'udp-capacity');
  if (watched || counted) {
    const [full, win] = await Promise.all([
      api('/api/runs/' + encodeURIComponent(id) + '/json'),
      watched ? api('/api/runs/' + encodeURIComponent(id) + '/windows').catch(() => null) : null,
    ]);
    if (watched) add(el, watchSection(full, win, v), idleSection(full, v));
    if (counted) add(el, capacitySection(full, v));
  }
  add(el, h('section', { class: 'panel' }, h('div', { class: 'label' }, v.checks_title), rows));

  const notes = [...(v.notes || [])];
  if (v.open_flags) notes.push(t('ui.result.open_flags'));
  if (notes.length) {
    add(el, h('section', { class: 'panel notes' },
      h('div', { class: 'label' }, v.notes_title),
      h('ul', {}, notes.map((n) => h('li', {}, n)))));
  }

  add(el, h('section', { class: 'actions' },
    button(t('ui.result.copy_share'), 'solid', () => copyShare(id)),
    button(t('ui.result.save_share'), 'ghost', () => download('/api/runs/' + encodeURIComponent(id) + '/share.json', 'connverifier-share-' + id + '.json')),
    button(t('ui.result.save_full'), 'ghost', () => download('/api/runs/' + encodeURIComponent(id) + '/json', 'connverifier-' + id + '.json')),
    h('a', { class: 'btn ghost', href: againRoute(v.checks || []) }, t('ui.result.again')),
    h('p', { class: 'hint' }, t('ui.result.share_note'))));
  return el;
}

function againRoute(checks) {
  if (checks.some((c) => c.id === 'stability' || c.id.endsWith('-idle'))) return '#/stability';
  if (checks.some((c) => c.id === 'tcp-hold' || c.id.endsWith('-capacity') || c.id.endsWith('-ports'))) return '#/more';
  return '#/';
}

// watchSection draws each family's stability check over the whole run, from the
// windows its run wrote to disk, with its events listed as the summary words them.
function watchSection(full, win, v) {
  const shown = full.checks.map((c, i) => ({ c, i })).filter(({ c }) => c.id === 'stability' && c.status !== 'SKIP');
  if (!shown.length) return null;
  const started = Date.parse(full.started);
  const span = Date.parse(full.ended) - started;
  const sec = h('section', { class: 'panel watch' }, h('div', { class: 'label' }, t('ui.result.timeline')));
  for (const { c, i } of shown) {
    const line = (v.checks || []).find((x) => x.index === i);
    const rows = ((win && win.windows) || []).filter((w) => w.family === c.path.family);
    const series = new Map([[c.path.family, rows.filter((w) => !w.invalid).map((w) => ({
      at: Date.parse(w.end) - started, p50: w.p50_ms, loss: w.sent ? (100 * (w.sent - w.received)) / w.sent : 0,
    }))]]);
    const events = (c.events || []).map((e) => ({ ...e, start: Date.parse(e.at) - started }));
    const canvas = h('canvas', { class: 'trace watch-chart' });
    const max = h('span', { class: 'trace-max' });
    add(sec, h('figure', { class: 'watch-fig' },
      h('figcaption', {}, statusChip(c.status, t('status.' + c.status)), h('span', {}, line ? line.name : c.path.family)),
      rows.length
        ? [h('div', { class: 'trace-wrap' }, canvas, max),
          h('div', { class: 'watch-axis' }, h('span', {}, clockTime(full.started)), h('span', {}, durationText(span)), h('span', {}, clockTime(full.ended)))]
        : h('p', { class: 'hint' }, t('ui.result.timeline.no_windows')),
      win && win.truncated ? h('p', { class: 'hint' }, t('ui.result.timeline.truncated')) : null,
      h('ol', { class: 'events' }, line && line.events && line.events.length
        ? runs(line.events.map((text, k) => ({ text, kind: ((c.events || [])[k] || {}).kind })), (x) => x.text)
          .map(({ item, n }) => h('li', { class: 'ev k-' + item.kind }, h('span', {}, item.text, times(n))))
        : h('li', { class: 'none' }, t('ui.stability.no_events')))));
    if (rows.length) requestAnimationFrame(() => drawWatch(canvas, max, series, span, events));
  }
  add(sec, h('p', { class: 'legend' },
    h('span', { class: 'key line' }, t('ui.result.timeline.p50')),
    h('span', { class: 'key bars' }, t('ui.result.timeline.loss')),
    h('span', { class: 'key band' }, t('ui.result.timeline.events'))));
  return sec;
}

// IDLE_AXIS is the idle ruler's span, 10 s to 75 min, on a log scale.
const IDLE_AXIS = [10e3, 75 * 60e3];

function idlePos(ms) {
  const [a, b] = IDLE_AXIS.map(Math.log);
  return Math.max(0, Math.min(100, ((Math.log(ms) - a) / (b - a)) * 100)) + '%';
}

// idleSection lays each idle check on a ruler: its rungs, the interval the
// timeout lies in, and the long-lived use's good and bad lines.
function idleSection(full, v) {
  const shown = full.checks.map((c, i) => ({ c, i })).filter(({ c }) => c.id.endsWith('-idle') && (c.status === 'PASS' || c.status === 'WARN'));
  if (!shown.length) return null;
  const sec = h('section', { class: 'panel idle' }, h('div', { class: 'label' }, t('ui.result.idle')));
  for (const { c, i } of shown) {
    const line = (v.checks || []).find((x) => x.index === i);
    const metric = (id) => c.metrics.find((m) => m.id === id);
    const survived = metric('idle.survived');
    const lost = metric('idle.lost');
    const use = (full.uses || []).find((u) => u.id === 'long_lived' && u.family === c.path.family);
    const comp = use ? use.conditions[0].components.find((x) => x.id === c.id.replace('-', '_')) : null;
    const ruler = h('div', { class: 'ruler', role: 'img', 'aria-label': line ? line.text : c.id });
    if (survived && survived.value) {
      const right = lost && lost.value ? idlePos(lost.value) : '100%';
      add(ruler, h('div', { class: 'span' + (lost ? '' : ' open'), style: { left: idlePos(survived.value), width: 'calc(' + right + ' - ' + idlePos(survived.value) + ')' } }));
    }
    for (const m of c.metrics.filter((x) => x.id.startsWith('rung.') && x.value != null)) {
      add(ruler, h('i', { class: 'rung ' + (m.value ? 'up' : 'down'), style: { left: idlePos(Number(m.id.slice(5)) * 1000) }, title: durationText(Number(m.id.slice(5)) * 1000) }));
    }
    if (comp) {
      add(ruler,
        h('b', { class: 'mark bad', style: { left: idlePos(comp.bad) } }, h('span', {}, t('ui.idle.bad', { value: durationText(comp.bad) }))),
        h('b', { class: 'mark good', style: { left: idlePos(comp.good) } }, h('span', {}, t('ui.idle.good', { value: durationText(comp.good) }))));
    }
    const ticks = [15e3, 60e3, 5 * 60e3, 15 * 60e3, 30 * 60e3, 60 * 60e3];
    add(sec, h('figure', { class: 'idle-fig' },
      h('figcaption', {}, statusChip(c.status, t('status.' + c.status)), h('span', { class: 'check-name' }, line ? line.name : c.id), line && line.detail ? h('span', { class: 'check-detail' }, line.detail) : null),
      ruler,
      h('div', { class: 'ruler-axis' }, ticks.map((ms) => h('span', { style: { left: idlePos(ms) } }, durationText(ms))))));
  }
  add(sec, h('p', { class: 'legend' },
    h('span', { class: 'key up' }, t('ui.idle.rung_up')),
    h('span', { class: 'key down' }, t('ui.idle.rung_down')),
    h('span', { class: 'key span' }, t('ui.idle.between'))));
  return sec;
}

// COUNT_AXIS is the capacity ruler's span, 100 to 100,000 at once, on a log scale.
const COUNT_AXIS = [100, 1e5];

function countPos(n) {
  const [a, b] = COUNT_AXIS.map(Math.log);
  return Math.max(0, Math.min(100, ((Math.log(Math.max(n, 1)) - a) / (b - a)) * 100)) + '%';
}

// capacitySection lays each limit found on a ruler: how far it reached, open to
// the right when that is only a lower bound, and the many-devices use's lines.
function capacitySection(full, v) {
  const shown = full.checks.map((c, i) => ({ c, i })).filter(({ c }) => (c.id === 'tcp-capacity' || c.id === 'udp-capacity') && (c.status === 'PASS' || c.status === 'WARN'));
  if (!shown.length) return null;
  const sec = h('section', { class: 'panel capacity' }, h('div', { class: 'label' }, t('ui.result.capacity')));
  for (const { c, i } of shown) {
    const line = (v.checks || []).find((x) => x.index === i);
    const max = c.metrics.find((m) => m.id === (c.id === 'tcp-capacity' ? 'connections.max' : 'mappings.max'));
    if (!max || max.value == null) continue;
    const use = (full.uses || []).find((u) => u.id === 'many_connections' && u.family === c.path.family);
    const comp = use ? use.conditions[0].components.find((x) => x.id === (c.id === 'tcp-capacity' ? 'tcp_connections' : 'udp_mappings')) : null;
    const at = countPos(max.value);
    const ruler = h('div', { class: 'ruler', role: 'img', 'aria-label': line ? line.text : c.id },
      h('div', { class: 'span reach', style: { left: '0', width: at } }),
      max.at_least ? h('div', { class: 'span open', style: { left: at, width: 'calc(100% - ' + at + ')' } }) : null,
      h('b', { class: 'reading', style: { left: at } }, (max.at_least ? '≥ ' : '') + Math.round(max.value)));
    if (comp) {
      add(ruler,
        h('b', { class: 'mark bad', style: { left: countPos(comp.bad) } }, h('span', {}, t('ui.idle.bad', { value: String(comp.bad) }))),
        h('b', { class: 'mark good', style: { left: countPos(comp.good) } }, h('span', {}, t('ui.idle.good', { value: String(comp.good) }))));
    }
    const ticks = [100, 300, 1000, 3000, 1e4, 3e4, 1e5];
    add(sec, h('figure', { class: 'idle-fig' },
      h('figcaption', {}, statusChip(c.status, t('status.' + c.status)), h('span', { class: 'check-name' }, line ? line.name : c.id), line && line.detail ? h('span', { class: 'check-detail' }, line.detail) : null),
      ruler,
      h('div', { class: 'ruler-axis' }, ticks.map((n) => h('span', { style: { left: countPos(n) } }, n >= 1000 ? n / 1000 + 'k' : String(n))))));
  }
  add(sec, h('p', { class: 'legend' },
    h('span', { class: 'key reach' }, t('ui.capacity.reach')),
    h('span', { class: 'key open' }, t('ui.capacity.more'))));
  return sec;
}

function useCard(u) {
  const [first, ...rest] = u.conditions;
  return h('article', { class: 'plate s-' + first.status },
    h('div', { class: 'plate-name' }, u.name),
    h('div', { class: 'plate-verdict' }, t('use.status.' + first.status)),
    first.why ? h('p', { class: 'plate-why' }, first.why) : null,
    rest.length ? h('ul', { class: 'plate-more' }, rest.map((c) =>
      h('li', { class: 's-' + c.status },
        h('span', { class: 'when' }, c.scenario),
        statusChip(c.status, t('use.status.' + c.status)),
        c.why ? h('span', { class: 'why' }, c.why) : null))) : null);
}

function checkRow(c, detail) {
  const block = detail && detail.checks ? detail.checks[c.index] : null;
  const row = h('details', { class: 'check s-' + c.status },
    h('summary', {},
      statusChip(c.status, t('status.' + c.status)),
      h('span', { class: 'check-name' }, c.name),
      c.detail ? h('span', { class: 'check-detail' }, c.detail) : null));
  if (block) row.append(detailBlock(block));
  return row;
}

function detailBlock(b) {
  const out = h('div', { class: 'detail' });
  let dl = null;
  for (const line of b.lines) {
    switch (line.kind) {
      case 'header': break;
      case 'section':
        dl = null;
        out.append(h('div', { class: 'label' }, line.text));
        break;
      case 'field':
        if (!dl) { dl = h('dl', {}); out.append(dl); }
        dl.append(h('dt', {}, line.label), h('dd', {}, line.value));
        break;
      default:
        dl = null;
        out.append(h('p', { class: 'item' }, line.text.replace(/^\s*-\s*/, '')));
    }
  }
  return out;
}

async function copyShare(id) {
  try {
    const res = await request('/api/runs/' + encodeURIComponent(id) + '/share.txt');
    await navigator.clipboard.writeText(await res.text());
    toast(t('ui.result.copied'));
  } catch (e) {
    if (e instanceof TokenError) return tokenScreen();
    toast(e.message);
  }
}

async function download(path, fallback) {
  try {
    const res = await request(path);
    const m = /filename="?([^";]+)"?/.exec(res.headers.get('Content-Disposition') || '');
    const blob = await res.blob();
    const a = h('a', { href: URL.createObjectURL(blob), download: m ? m[1] : fallback });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  } catch (e) {
    if (e instanceof TokenError) return tokenScreen();
    toast(e.message);
  }
}

// ---- history --------------------------------------------------------------

async function viewHistory() {
  await refreshState();
  document.title = t('ui.history.title') + ' · ConnVerifier';
  const runs = await api('/api/runs');
  const head = hero(t('ui.history.kicker'), t('ui.history.title'), t('ui.history.lede'));
  if (!runs.length) return page('history', head, h('section', { class: 'panel' }, h('p', { class: 'hint' }, t('ui.history.none'))));
  return page('history', head,
    h('section', { class: 'actions' }, h('a', { class: 'btn ghost', href: '#/compare' }, t('ui.history.compare'))),
    h('ol', { class: 'ledger' }, runs.map((r) =>
    h('li', {},
      h('a', { href: '#/result/' + encodeURIComponent(r.id) },
        h('span', { class: 'when' }, r.time),
        h('span', { class: 'cmd' }, t('ui.command.' + r.command)),
        h('span', { class: 'who' }, r.node || t('ui.history.no_node')),
        h('span', { class: 'tally' }, r.counts.map((c) => statusChip(c.status, c.text))),
        r.interrupted ? h('span', { class: 'tag' }, t('ui.history.interrupted')) : null)))));
}

// ---- compare --------------------------------------------------------------

// viewCompare shows the server's comparison of the saved results; every text in it
// comes from the server, as the terminal prints it.
async function viewCompare() {
  await refreshState();
  document.title = t('ui.compare.title') + ' · ConnVerifier';
  const v = await api('/api/compare');
  const el = page('compare', hero(t('ui.compare.kicker'), t('ui.compare.title'), t('ui.compare.lede')));
  if (v.empty) add(el, h('section', { class: 'panel' }, h('p', { class: 'hint' }, v.empty)));
  for (const p of v.paths) {
    add(el, h('section', { class: 'panel cmp' },
      h('h2', { class: 'path' }, p.heading),
      h('p', { class: 'hint' }, p.runs),
      p.sections.flatMap((s) => [
        h('div', { class: 'label' }, s.title),
        h('ul', { class: 'cmp-rows' }, s.rows.map((r) =>
          h('li', { class: 'v-' + r.verdict },
            h('i', { 'aria-hidden': 'true' }),
            h('div', {}, r.text,
              r.lines ? h('ul', { class: 'cmp-lines' }, r.lines.map((l) => h('li', {}, l))) : null))))]),
      p.left ? h('p', { class: 'hint' }, p.left) : null));
  }
  add(el, h('section', { class: 'panel notes' },
    h('div', { class: 'label' }, v.notes_title),
    h('ul', {}, v.notes.map((n) => h('li', {}, n)))));
  add(el, h('section', { class: 'actions' }, h('a', { class: 'btn ghost', href: '#/history' }, t('ui.compare.back'))));
  return el;
}

// ---- start ----------------------------------------------------------------

async function switchLang() {
  S.lang = S.lang === 'en' ? 'zh-CN' : 'en';
  sessionStorage.setItem('cv.lang', S.lang);
  await loadText();
  if (S.run && !S.run.done) {
    S.run = newRun(S.run.command);
    follow(0);
  }
  render();
}

async function boot() {
  readToken();
  document.querySelector('[data-lang]').addEventListener('click', switchLang);
  window.addEventListener('hashchange', () => {
    // a new address pasted into this tab, after ConnVerifier restarted
    if (readToken()) location.reload();
    else if (S.token) render();
  });
  S.lang = sessionStorage.getItem('cv.lang');
  if (!S.token) {
    S.lang = S.lang || (navigator.language.toLowerCase().startsWith('zh') ? 'zh-CN' : 'en');
    await loadText();
    return tokenScreen();
  }
  try {
    const st = await (await fetch(new URL('/api/state', location.origin), { headers: { Authorization: 'Bearer ' + S.token } })).json();
    S.lang = S.lang || st.lang;
  } catch {
    S.lang = S.lang || 'zh-CN';
  }
  await loadText();
  await render();
  if (busy() && route().name !== 'run' && !S.run) {
    S.run = newRun(S.state.run.command);
    follow(0);
  }
}

boot();
