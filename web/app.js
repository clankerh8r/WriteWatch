'use strict';
// Program and file names come from the PC and are untrusted: they are only ever
// written with textContent or as data, never as HTML.
const $ = (id) => document.getElementById(id);
const REFRESH = 5000;

const HEADS = [
  ['Program or file', 'A program, with the files it has written to most listed under it.'],
  ['File writes', 'Data written to files since WriteWatch started. Cached data may be overwritten before it reaches the drive, so this is not SSD wear.'],
  ['GB/hour', ''],
  ['Paging', 'Windows moving cached or memory-mapped data to disk. It can repeat file writes, so do not add the two. It does not trigger file warnings.'],
  ['Pipes', 'Data passed between programs, where tracing can see it. It misses some pipes, so zero does not prove there were none.'],
  ['All I/O', 'The Windows per-program write counter. Not all of it may go to disk. It is measured differently, so columns need not add up.'],
  ['Status', 'Whether a program is writing a lot, and whether it keeps doing so.'],
  ['Look up', 'Find out more about a program or file. You see what will be sent before anything opens.'],
];

const STATUS = {
  ok: ['Normal', 'Recent writing is below the warning level. This says nothing about whether the program is safe.'],
  burst: ['High recently', 'Wrote a lot in the last few minutes, but has not kept it up. No warning.'],
  sustained: ['Sustained', 'Has kept writing above the warning level. Worth a look. It does not mean the program is harmful.'],
};

const rows = new Map();
const open = new Set();
let state = null;
let stopped = false;
let busy = false;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function setText(e, text) { if (e.textContent !== text) e.textContent = text; }
function size(b) {
  if (b >= 1e9) return (b / 1e9).toFixed(2) + ' GB';
  if (b >= 1e6) return (b / 1e6).toFixed(1) + ' MB';
  if (b > 0 && b < 500) return '<1 kB';
  return Math.round(b / 1e3) + ' kB';
}

/* Tooltips */
function showTip(target) {
  const text = target.dataset.tip;
  if (!text) return;
  const tip = $('tip');
  tip.textContent = text;
  tip.hidden = false;
  const box = target.getBoundingClientRect();
  const x = Math.max(8, Math.min(box.left, window.innerWidth - tip.offsetWidth - 8));
  let y = box.bottom + 8;
  if (y + tip.offsetHeight > window.innerHeight) y = Math.max(8, box.top - tip.offsetHeight - 8);
  tip.style.left = x + 'px';
  tip.style.top = y + 'px';
}
const hideTip = () => { $('tip').hidden = true; };
for (const [on, fn] of [['mouseover', showTip], ['focusin', showTip], ['mouseout', hideTip], ['focusout', hideTip]]) {
  document.addEventListener(on, (e) => {
    const target = e.target.closest && e.target.closest('[data-tip]');
    if (target) fn(target);
  });
}
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hideTip(); });
window.addEventListener('scroll', hideTip, true);

/* Lookups. Nothing leaves the PC until the person follows the link. */
function showDialog(title, text) {
  hideTip();
  $('lookup-title').textContent = title;
  $('lookup-text').textContent = text;
  $('lookup-choices').replaceChildren();
  $('lookup-url').textContent = '';
  $('lookup-open').hidden = true;
  if (!$('lookup').open) $('lookup').showModal();
}
function offer(url, label) {
  $('lookup-url').textContent = url;
  const a = $('lookup-open');
  a.href = url;
  a.textContent = label;
  a.hidden = false;
}
function google(name) {
  showDialog('Search Google', 'Only this name is sent, never the folder path: ' + name +
    '\nCheck that the name holds nothing private.');
  offer('https://www.google.com/search?q=' + encodeURIComponent('"' + name + '"'), 'Open Google');
}
let request = 0;
async function virusTotal(items) {
  const usable = items.filter((i) => i.id);
  if (usable.length === 0) {
    showDialog('VirusTotal', 'WriteWatch does not know the full path of this file, so it cannot make a fingerprint.');
    return;
  }
  if (usable.length > 1) {
    showDialog('VirusTotal', 'Several files share this name. Which one do you want to check?');
    for (const item of usable) {
      const b = el('button', '', item.path);
      b.type = 'button';
      b.onclick = () => virusTotal([item]);
      $('lookup-choices').append(b);
    }
    return;
  }
  const item = usable[0];
  const mine = ++request;
  showDialog('VirusTotal', 'Making a fingerprint of ' + item.path + ' on this PC…');
  let result;
  try {
    const res = await fetch('api/hash?id=' + item.id, { method: 'POST', headers: { 'X-WriteWatch': '1' } });
    if (!res.ok) throw new Error();
    result = await res.json();
  } catch {
    result = { error: 'WriteWatch did not answer' };
  }
  if (mine !== request || !$('lookup').open) return;
  if (result.error) {
    showDialog('VirusTotal', 'Could not make a fingerprint: ' + result.error + '.');
    return;
  }
  showDialog('VirusTotal', 'Only this SHA-256 fingerprint is sent. The file is not uploaded.\n' + item.path +
    '\nA file that keeps changing often has no match. No result, or no detections, does not prove a file is safe.');
  offer('https://www.virustotal.com/gui/file/' + result.sha256, 'Open VirusTotal');
}
$('lookup-close').onclick = () => $('lookup').close();

/* Table. Rows are reused so that hover and keyboard focus survive updates. */
for (const [label, tip] of HEADS) {
  const h = el('span', 'hint', label);
  h.tabIndex = 0;
  h.dataset.tip = tip;
  $('head').append(h);
}

function makeRow(isProgram) {
  const root = el('div', 'grid row ' + (isProgram ? 'program' : 'file'));
  const name = el('div', 'name');
  const parts = { root };
  if (isProgram) {
    parts.arrow = el('button', 'arrow');
    parts.arrow.type = 'button';
    name.append(parts.arrow);
  }
  parts.label = el('span');
  parts.label.tabIndex = 0;
  name.append(parts.label);
  root.append(name);
  for (const col of ['writes', 'rate', 'paging', 'pipes', 'all', 'status']) {
    parts[col] = el('span', col);
    root.append(parts[col]);
  }
  const acts = el('div', 'acts');
  parts.google = el('button', '', 'Google');
  parts.google.dataset.tip = 'Search the web for this name. The folder path is never sent.';
  parts.virus = el('button', '', 'VirusTotal');
  parts.virus.dataset.tip = "Look up this file's fingerprint on VirusTotal. The file is not uploaded.";
  parts.google.type = parts.virus.type = 'button';
  acts.append(parts.google, parts.virus);
  parts.acts = acts;
  const cell = el('div');
  cell.append(acts);
  root.append(cell);
  return parts;
}

function render() {
  const s = state;
  const fm = s.fileMode;
  setText($('version'), s.version);
  setText($('mode'), fm ? 'File tracing: on' : 'File tracing: not in use');
  $('mode').dataset.tip = fm ? 'WriteWatch is recording which files programs write to.'
    : 'File data is off or cannot be trusted, so file totals are hidden. Rates and warnings use All I/O, which includes writes that may not go to disk.';
  setText($('rule'), s.threshold > 0 ? `Warn at ${s.threshold} GB/hour for ${s.sustain}` : 'Warnings are off');
  $('rule').dataset.tip = 'A warning needs writing that continues. A short burst does not count. The console window also beeps.';
  setText($('running'), 'Running ' + (s.runningSeconds < 60 ? s.runningSeconds + ' s' : Math.floor(s.runningSeconds / 60) + ' min'));
  $('head').children[2].dataset.tip = 'The recent pace of ' + (fm ? 'file writes' : 'All I/O writes') +
    ', usually averaged over 5 minutes. It is not a total for the past hour.';

  const notices = s.notices.join('\n');
  if ($('notices').dataset.shown !== notices) {
    $('notices').dataset.shown = notices;
    $('notices').replaceChildren(...s.notices.map((n) => el('p', '', n)));
  }
  $('warnings').hidden = s.warnings.length === 0;
  const list = $('warnings').querySelector('ul');
  const wkey = JSON.stringify(s.warnings);
  if (list.dataset.shown !== wkey) {
    list.dataset.shown = wkey;
    list.replaceChildren(...s.warnings.slice().reverse().map((w) => el('li', '',
      `${w.time}  ${w.program} kept writing.` + (w.file ? ' Most written file since start: ' + w.file : ''))));
  }

  const wanted = [];
  const row = (key, isProgram) => {
    if (!rows.has(key)) rows.set(key, makeRow(isProgram));
    wanted.push(key);
    return rows.get(key);
  };
  for (const p of s.programs) {
    const r = row('p:' + p.name, true);
    const isOpen = open.has(p.name);
    setText(r.arrow, p.files.length ? (isOpen ? '▾' : '▸') : '·');
    r.arrow.disabled = p.files.length === 0;
    r.arrow.setAttribute('aria-label', 'Show or hide files for ' + p.name);
    r.arrow.setAttribute('aria-expanded', String(isOpen));
    r.arrow.onclick = () => { if (!open.delete(p.name)) open.add(p.name); render(); };
    setText(r.label, p.name);
    r.label.dataset.tip = p.images.map((i) => i.path).join('\n') || 'File path not available';
    setText(r.writes, fm ? size(p.fileBytes) : '—');
    setText(r.rate, s.rateReady ? p.rate.toFixed(2) : '…');
    setText(r.paging, fm ? size(p.paging) : '—');
    setText(r.pipes, fm ? size(p.pipes) : '—');
    setText(r.all, size(p.allBytes));
    const [label, tip] = STATUS[p.status];
    setText(r.status, label);
    r.status.className = 'status ' + p.status;
    r.status.tabIndex = 0;
    r.status.dataset.tip = tip;
    r.acts.hidden = p.name === 'system' || p.name === 'registry' || p.name.startsWith('pid ');
    r.google.onclick = () => google(p.name);
    r.virus.onclick = () => virusTotal(p.images);
    if (!isOpen) continue;
    for (const f of p.files) {
      const c = row('f:' + p.name + '|' + (f.path || f.name), false);
      setText(c.label, f.name);
      c.label.dataset.tip = f.path || (f.name === '(file name unknown)'
        ? 'Windows gave no name, for example because the file was opened before tracing began.'
        : 'Writes to further files, added together.');
      setText(c.writes, size(f.bytes));
      c.acts.hidden = !f.lookup;
      c.google.onclick = () => google(f.name);
      c.virus.onclick = () => virusTotal([f]);
    }
  }

  const keep = new Set(wanted);
  for (const [key, r] of rows) {
    if (!keep.has(key)) { r.root.remove(); rows.delete(key); hideTip(); }
  }
  // Rows hold still while in use, so a button cannot move from under the pointer.
  const box = $('rows');
  const inUse = box.matches(':hover') || box.contains(document.activeElement);
  let previous = null;
  for (const key of wanted) {
    const node = rows.get(key).root;
    if (!node.isConnected) {
      if (previous) previous.after(node); else box.prepend(node);
    } else if (!inUse) {
      const expected = previous ? previous.nextSibling : box.firstChild;
      if (node !== expected) box.insertBefore(node, expected);
    }
    previous = node;
  }
  setText($('empty'), wanted.length ? '' : 'No writes seen yet.');
}

function ended(message) {
  stopped = true;
  $('quit').disabled = true;
  setText($('running'), 'Stopped');
  $('notices').dataset.shown = '';
  $('notices').replaceChildren(el('p', '', message));
}

let failures = 0;
async function refresh() {
  if (stopped || busy || document.hidden) return;
  busy = true;
  try {
    const res = await fetch('api/state', { cache: 'no-store' });
    if (!res.ok) throw new Error();
    state = await res.json();
    failures = 0;
    if (!stopped) render();
  } catch {
    if (++failures >= 3 && !stopped) {
      $('notices').dataset.shown = '';
      $('notices').replaceChildren(el('p', '', 'No answer from WriteWatch. The readings below are old. If you closed it, start it again.'));
    }
  } finally {
    busy = false;
  }
}

$('quit').onclick = async () => {
  if (!confirm('Stop monitoring and close WriteWatch?')) return;
  try {
    const res = await fetch('api/quit', { method: 'POST', headers: { 'X-WriteWatch': '1' } });
    if (!res.ok) throw new Error();
    ended('WriteWatch has stopped. You can close this tab.');
  } catch {
    $('notices').replaceChildren(el('p', '', 'Could not stop WriteWatch. Close its console window instead.'));
  }
};

document.addEventListener('visibilitychange', refresh);
setInterval(refresh, REFRESH);
refresh();
