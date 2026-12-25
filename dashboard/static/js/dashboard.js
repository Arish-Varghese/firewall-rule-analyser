'use strict';

const themeSwitch = document.querySelector('.theme-switch');
const root = document.documentElement;
const systemTheme = matchMedia('(prefers-color-scheme: dark)');
function setTheme(mode) {
  root.dataset.theme = mode;
  if (!themeSwitch) return;
  themeSwitch.setAttribute('aria-pressed', String(mode === 'dark'));
  themeSwitch.title = mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
}
function syncTheme() {
  let saved;
  try { saved = localStorage.getItem('audit-theme'); } catch { return; }
  setTheme(saved === 'light' || saved === 'dark' ? saved : (systemTheme.matches ? 'dark' : 'light'));
}
setTheme(root.dataset.theme);
themeSwitch?.addEventListener('click', () => {
  const next = root.dataset.theme === 'light' ? 'dark' : 'light';
  setTheme(next);
  try { localStorage.setItem('audit-theme', next); } catch { /* Storage is optional. */ }
});
systemTheme.addEventListener('change', syncTheme);
window.addEventListener('storage', syncTheme);
window.addEventListener('pageshow', syncTheme);

// This two-rule illustration is independent of the uploaded configuration.
const demo = document.querySelector('.rule-demo');
if (demo) {
  const motion = demo.querySelector('.motion-toggle');
  const services = demo.querySelectorAll('[data-service]');
  const caption = demo.querySelector('figcaption');
  function updateExample() {
    const reversed = demo.classList.contains('reversed');
    const service = demo.querySelector('[aria-pressed="true"]').dataset.service;
    const blocked = reversed && service === 'SSH';
    const skipped = reversed && !blocked;
    demo.classList.toggle('blocked', blocked);
    demo.classList.toggle('second-match', skipped);
    demo.querySelector('.first-rule').textContent = reversed ? '01  DENY SSH' : '01  ALLOW ALL';
    demo.querySelector('.second-rule').textContent = reversed ? '02  ALLOW ALL' : '02  DENY SSH';
    demo.querySelector('.service-label').textContent = service === 'SSH' ? 'SSH / 22' : 'HTTPS / 443';
    demo.querySelector('.verdict').textContent = blocked ? 'BLOCK' : 'PASS';
    demo.querySelector('.verdict-mark').setAttribute('d', blocked
      ? 'M300 380l11 11m0-11-11 11' : 'M299 386l4 4 9-10');
    caption.querySelector('b').textContent = service + (blocked ? ' is blocked.' : ' passes.');
    caption.querySelector('span').textContent = skipped ? 'Only the second rule matches.'
      : blocked ? 'The first rule denies SSH.' : 'The first rule allows all traffic.';
  }
  services.forEach(button => button.addEventListener('click', () => {
    services.forEach(item => item.setAttribute('aria-pressed', String(item === button)));
    updateExample();
  }));
  motion.addEventListener('click', () => {
    const paused = demo.classList.toggle('paused');
    motion.setAttribute('aria-label', paused ? 'Play animation' : 'Pause animation');
  });
  demo.querySelector('.swap').addEventListener('click', () => {
    demo.classList.toggle('reversed');
    updateExample();
  });
}

// The browser still submits the original Flask forms and handles the downloads.
const guide = document.getElementById('guide');
document.querySelector('.guide-toggle')?.addEventListener('click', () => guide.showModal());
guide?.querySelector('.dismiss').addEventListener('click', () => guide.close());
document.querySelectorAll('.notice .dismiss').forEach(button => {
  button.addEventListener('click', () => button.closest('.notice').remove());
});

const menu = document.querySelector('.export');
if (menu) {
  document.addEventListener('click', event => {
    if (!menu.contains(event.target) || event.target.closest('a')) menu.open = false;
  });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && menu.open) {
      menu.open = false;
      menu.querySelector('summary').focus();
    }
  });
}

const upload = document.getElementById('uploadForm');
if (upload) {
  const input = upload.elements.config_file;
  const dropzone = upload.closest('.upload-card');
  const clear = document.getElementById('clear-file');
  const selected = document.getElementById('selectedFile');
  const formats = document.getElementById('formats');
  const hint = formats.textContent;
  function showFile() {
    const file = input.files[0];
    clear.hidden = !file;
    document.getElementById('file-prompt').hidden = Boolean(file);
    selected.textContent = file ? file.name : '';
    formats.textContent = file
      ? (file.size < 1048576 ? Math.ceil(file.size / 1024) + ' KB' : (file.size / 1048576).toFixed(2) + ' MB') + ' · Select the filename to replace it'
      : hint;
  }
  input.addEventListener('change', showFile);
  clear.addEventListener('click', () => {
    input.value = '';
    showFile();
    input.focus();
  });
  for (const type of ['dragenter', 'dragover', 'dragleave', 'drop']) {
    dropzone.addEventListener(type, event => {
      event.preventDefault();
      if (type === 'dragleave' && dropzone.contains(event.relatedTarget)) return;
      dropzone.classList.toggle('dragging', type === 'dragenter' || type === 'dragover');
    });
  }
  dropzone.addEventListener('drop', event => {
    if (!event.dataTransfer.files.length) return;
    input.files = event.dataTransfer.files;
    showFile();
  });
  const forms = document.querySelectorAll('.upload-card form');
  forms.forEach(form => {
    form.addEventListener('submit', () => {
      const button = form.querySelector('button[type="submit"]');
      button.setAttribute('aria-busy', 'true');
      forms.forEach(other => other.querySelector('button[type="submit"]').disabled = true);
    });
  });
  window.addEventListener('pageshow', () => {
    forms.forEach(form => {
      const button = form.querySelector('button[type="submit"]');
      button.disabled = false;
      button.removeAttribute('aria-busy');
    });
    showFile();
  });
}

function activateTab(tab) {
  const list = tab.closest('[role="tablist"]');
  for (const item of list.querySelectorAll('[role="tab"]')) {
    const active = item === tab;
    item.setAttribute('aria-selected', String(active));
    item.tabIndex = active ? 0 : -1;
    document.getElementById(item.getAttribute('aria-controls')).hidden = !active;
  }
  tab.focus({preventScroll: true});
  if (list.scrollWidth > list.clientWidth) {
    list.scrollLeft = tab.offsetLeft - (list.clientWidth - tab.offsetWidth) / 2;
  }
  if (list.classList.contains('subtabs')) filterRows(list.closest('.listing'));
}

document.querySelectorAll('[role="tablist"]').forEach(list => {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activateTab(tab));
    tab.addEventListener('keydown', event => {
      const next = {ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: tabs.length - 1}[event.key];
      if (next === undefined) return;
      event.preventDefault();
      activateTab(tabs[(next + tabs.length) % tabs.length]);
    });
  });
});

// Filter the displayed rows only. Keep the report and its original ordering intact.
function filterRows(panel) {
  const query = panel.querySelector('input').value.trim().toLowerCase();
  const category = panel.querySelector('select')?.value;
  const group = panel.querySelector('[role="tabpanel"]:not([hidden])') || panel;
  const rows = group.querySelectorAll('[data-row]');
  let shown = 0;
  for (const row of rows) {
    row.hidden = Boolean((category && row.dataset.row !== category) ||
      (query && !row.textContent.toLowerCase().includes(query)));
    if (!row.hidden) shown++;
  }
  panel.querySelector('.no-matches').hidden = !rows.length || shown > 0;
}

document.querySelectorAll('.listing').forEach(panel => {
  const message = document.createElement('p');
  message.className = 'empty no-matches';
  message.setAttribute('role', 'status');
  message.textContent = 'No matches. Try another search or filter.';
  message.hidden = true;
  panel.append(message);
  panel.querySelector('input').addEventListener('input', () => filterRows(panel));
  panel.querySelector('select')?.addEventListener('change', () => filterRows(panel));
});

// Summary shortcuts and chart segments lead to the same report tabs.
function openView(view, filter = '') {
  const panel = document.getElementById(view);
  const tab = document.getElementById(view + '-tab');
  activateTab(tab);
  if (view === 'overview') {
    const breakdown = document.getElementById('breakdown');
    breakdown.open = true;
    breakdown.querySelector('summary').focus({preventScroll: true});
    breakdown.scrollIntoView({block: 'nearest'});
    return;
  }
  panel.querySelector('input').value = '';
  if (view === 'rules') {
    activateTab(document.getElementById('tab-active'));
  } else {
    panel.querySelector('select').value = filter;
    filterRows(panel);
  }
  tab.closest('.tabs').scrollIntoView({block: 'nearest'});
}
document.querySelectorAll('.metrics [data-view]').forEach(button => {
  button.addEventListener('click', () => openView(button.dataset.view));
});

for (const chart of document.querySelectorAll('.chart')) {
  const ring = chart.querySelector('.ring');
  const label = ring.querySelector('.ring-label');
  const count = ring.querySelector('strong');
  const caption = ring.querySelector('span');
  const total = count.textContent;
  let current = null;
  function highlight(button) {
    if (button === current) return;
    current?.classList.remove('highlighted');
    current = button;
    if (button) {
      button.classList.add('highlighted');
      label.dataset.share = button.querySelector('small').textContent;
      ring.style.setProperty('--highlight', button.style.getPropertyValue('--swatch'));
    } else {
      delete label.dataset.share;
      ring.style.removeProperty('--highlight');
    }
    count.textContent = button ? button.querySelector('strong').textContent : total;
    caption.textContent = button ? button.querySelector('span').textContent : 'Total';
    chart.querySelectorAll('[data-slice]').forEach(slice => {
      slice.classList.toggle('muted', Boolean(button && slice.dataset.slice !== button.dataset.filter));
    });
  }
  for (const button of chart.querySelectorAll('button[data-view]')) {
    button.addEventListener('click', () => {
      highlight(null);
      openView(button.dataset.view, button.dataset.filter);
    });
    if (!button.dataset.filter || button.disabled) continue;
    const arc = ring.querySelector('[data-slice="' + button.dataset.filter + '"]');
    arc?.addEventListener('click', () => button.click());
    for (const item of [button, arc]) {
      if (!item) continue;
      item.addEventListener('pointerenter', () => highlight(button));
      item.addEventListener('pointerleave', () => highlight(null));
    }
    button.addEventListener('focus', () => highlight(button));
    button.addEventListener('blur', () => highlight(null));
  }
}
