'use strict';
const $ = (id) => document.getElementById(id);
const LIMIT = 20 * 1024 * 1024;
const state = {file: null, report: null, tab: 'overview', query: '', page: 0, busy: false, xhr: null};
const PAGE_SIZE = 100;
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}
function size(bytes) {
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} КиБ`;
  return `${(bytes / 1048576).toFixed(2)} МиБ`;
}
function showError(message) { $('error').textContent = message; $('error').hidden = false; }
function selectFile(file) {
  if (state.busy || !file) return;
  $('error').hidden = true;
  if (!/\.exe$/i.test(file.name)) return showError('Выберите файл с расширением .exe.');
  if (!file.size || file.size > LIMIT) return showError('Нужен непустой EXE размером до 20 МиБ.');
  state.file = file;
  state.report = null;
  $('results').hidden = true;
  $('empty').hidden = false;
  $('status-box').hidden = true;
  $('file-action').hidden = false;
  $('filename').textContent = file.name;
  $('filesize').textContent = size(file.size);
  $('analyze').focus();
}
function setBusy(value) {
  state.busy = value;
  $('analyze').disabled = value;
  $('file-input').disabled = value;
  $('demo').disabled = value;
  $('cancel').hidden = !value;
  $('analyze').textContent = value ? 'Идёт анализ…' : 'Разобрать файл →';
  $('drop-zone').setAttribute('aria-disabled', String(value));
}
function analyze() {
  if (!state.file || state.busy) return;
  $('error').hidden = true;
  $('status-box').hidden = false;
  $('status').textContent = 'Загрузка файла…';
  $('progress').style.width = '0%';
  setBusy(true);
  const xhr = new XMLHttpRequest();
  state.xhr = xhr;
  xhr.open('POST', '/api/analyze');
  xhr.setRequestHeader('Content-Type', 'application/octet-stream');
  xhr.setRequestHeader('X-Filename', encodeURIComponent(state.file.name));
  xhr.timeout = 25000;
  xhr.upload.onprogress = (event) => {
    if (event.lengthComputable) $('progress').style.width = `${Math.round(event.loaded / event.total * 85)}%`;
  };
  xhr.upload.onload = () => { $('status').textContent = 'Файл загружен. C-парсер разбирает структуру PE…'; };
  xhr.onload = () => {
    let result;
    try { result = JSON.parse(xhr.responseText); } catch { /* Nginx may return a non-JSON error. */ }
    if (xhr.status < 200 || xhr.status >= 300 || !result?.data) {
      const fallback = {413: 'Файл превышает лимит 20 МиБ.', 429: 'Слишком много запросов. Повторите позже.',
        502: 'Сервис анализа временно недоступен.', 504: 'Превышено время анализа.'};
      showError(result?.error?.message || fallback[xhr.status] || `Ошибка сервера (${xhr.status}).`);
      $('status').textContent = 'Анализ не завершён.';
      return;
    }
    state.report = result;
    state.tab = 'overview'; state.query = ''; state.page = 0;
    $('filter').value = '';
    $('progress').style.width = '100%';
    $('status').textContent = `Готово · ${result.meta.duration_ms} мс`;
    renderReport();
  };
  xhr.onerror = () => { showError('Не удалось связаться с сервером. Проверьте соединение.'); $('status').textContent = 'Ошибка соединения.'; };
  xhr.ontimeout = () => { showError('Сервер не ответил вовремя. Повторите запрос.'); $('status').textContent = 'Истекло время ожидания.'; };
  xhr.onabort = () => { $('status').textContent = 'Ожидание анализа отменено.'; };
  xhr.onloadend = () => { setBusy(false); state.xhr = null; };
  xhr.send(state.file);
}
function stat(label, value) {
  const node = el('div', undefined, 'stat');
  node.append(el('small', label), el('strong', value)); return node;
}
function renderReport() {
  const {data, meta} = state.report;
  $('empty').hidden = true; $('results').hidden = false;
  $('result-name').textContent = meta.filename;
  $('result-subtitle').textContent = `${size(meta.size)} · ${data.file.type} · ENGINE ${meta.parser_revision.slice(0, 7)}`;
  $('stats').replaceChildren(stat('АРХИТЕКТУРА', data.file.machine), stat('ФОРМАТ', data.file.type),
    stat('СЕКЦИИ', data.sections.length), stat('ТОЧКА ВХОДА · RVA', data.headers.entry_point_rva));
  renderTabs(); renderPanel();
}
function tabsData() {
  const d = state.report.data;
  return [['overview', 'Обзор', null], ['sections', 'Секции', d.sections.length],
    ['imports', 'Импорты', d.imports.reduce((count, dll) => count + dll.functions.length, 0)],
    ['exports', 'Экспорты', d.exports.functions.length], ['json', 'JSON', null]];
}
function activateTab(id, focus = false) {
  state.tab = id; state.page = 0; state.query = ''; $('filter').value = '';
  renderTabs(); renderPanel();
  if (focus) $(`tab-${id}`).focus();
}
function renderTabs() {
  $('tabs').replaceChildren(...tabsData().map(([id, title, count]) => {
    const button = el('button', title, 'tab');
    button.type = 'button'; button.id = `tab-${id}`;
    button.setAttribute('role', 'tab'); button.setAttribute('aria-selected', String(id === state.tab));
    button.setAttribute('aria-controls', 'tab-panel'); button.tabIndex = id === state.tab ? 0 : -1;
    if (count !== null) button.append(el('span', count, 'tab-count'));
    button.addEventListener('click', () => activateTab(id));
    button.addEventListener('keydown', (e) => {
      const list = tabsData().map((tab) => tab[0]); let index = list.indexOf(id);
      if (e.key === 'ArrowRight') index = (index + 1) % list.length;
      else if (e.key === 'ArrowLeft') index = (index - 1 + list.length) % list.length;
      else if (e.key === 'Home') index = 0;
      else if (e.key === 'End') index = list.length - 1;
      else return;
      e.preventDefault(); activateTab(list[index], true);
    });
    return button;
  }));
}
function card(title, full = false) { const node = el('article', undefined, `card${full ? ' full' : ''}`); node.append(el('h3', title)); return node; }
function keyValues(pairs) {
  const list = el('dl', undefined, 'kv');
  for (const [key, value] of pairs) list.append(el('dt', key), el('dd', value ?? '—'));
  return list;
}
async function copyText(text, button) {
  try { await navigator.clipboard.writeText(text); button.textContent = 'Скопировано'; }
  catch { button.textContent = 'Недоступно'; button.title = 'Выделите хеш и скопируйте вручную. Clipboard API требует HTTPS или localhost.'; }
  setTimeout(() => { button.textContent = 'Копировать'; }, 1800);
}
function overview() {
  const d = state.report.data, h = d.headers, f = d.file;
  const grid = el('div', undefined, 'overview-grid');
  const file = card('Файл / COFF');
  const timestamp = Number(f.timestamp_raw);
  const date = timestamp ? new Date(timestamp * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC') : '0 (не задан)';
  file.append(keyValues([['Формат', f.type], ['Machine', f.machine], ['Subsystem', f.subsystem],
    ['Размер', `${f.size.toLocaleString('ru-RU')} байт`], ['COFF Timestamp', date]]));
  const headers = card('Optional Header');
  headers.append(keyValues([['Entry Point RVA', h.entry_point_rva], ['Image Base', h.image_base],
    ['Section Alignment', h.section_alignment], ['File Alignment', h.file_alignment],
    ['Subsystem Version', `${parseInt(h.major_subsystem_version, 16)}.${parseInt(h.minor_subsystem_version, 16)}`],
    ['Number of RVA', h.number_of_rva]]));
  const hashes = card('Хеши файла', true);
  for (const [label, value] of [['SHA-256', d.hashes.sha256], ['MD5', d.hashes.md5]]) {
    const row = el('div', undefined, 'hash-line'), button = el('button', 'Копировать', 'secondary');
    button.type = 'button'; button.setAttribute('aria-label', `Копировать ${label}`);
    button.addEventListener('click', () => copyText(value, button));
    row.append(el('span', label), el('code', value), button); hashes.append(row);
  }
  const map = card('Секции / доля от размера файла', true);
  if (!d.sections.length) map.append(el('p', 'Секции отсутствуют.', 'muted'));
  for (const section of d.sections) {
    const row = el('div', undefined, 'map-row'), track = el('div', undefined, 'map-track'), fill = el('div', undefined, 'map-fill');
    fill.style.width = `${Math.min(100, section.raw_size / state.report.meta.size * 100)}%`;
    track.append(fill); row.append(el('span', section.name), track, el('span', size(section.raw_size))); map.append(row);
  }
  const dirs = card('Data Directories / метаданные', true);
  dirs.append(table(['Каталог', 'RVA', 'Размер'], state.report.directories.map((x) => [x.name, x.rva, size(x.size)])));
  dirs.append(el('p', 'RVA и размеры читает API из заголовка. Содержимое ресурсов не разбирается.', 'muted'));
  grid.append(file, headers, hashes, map, dirs); return grid;
}
function table(headers, rows) {
  const wrap = el('div', undefined, 'table-scroll'), node = el('table'), head = el('thead'), tr = el('tr');
  for (const title of headers) { const cell = el('th', title); cell.scope = 'col'; tr.append(cell); }
  head.append(tr); node.append(head); const body = el('tbody');
  for (const cells of rows) { const row = el('tr'); for (const text of cells) row.append(el('td', text)); body.append(row); }
  node.append(body); wrap.append(node); return wrap;
}
function renderPanel() {
  const panel = $('tab-panel'), d = state.report.data;
  panel.setAttribute('aria-labelledby', `tab-${state.tab}`);
  const hasTable = ['sections', 'imports', 'exports'].includes(state.tab);
  $('filter').hidden = !hasTable; $('filter-label').hidden = !hasTable;
  $('pagination').hidden = true; $('row-count').textContent = '';
  if (state.tab === 'overview') { panel.replaceChildren(overview()); return; }
  if (state.tab === 'json') { panel.replaceChildren(el('pre', JSON.stringify(state.report, null, 2))); return; }
  let headers, rows, empty;
  if (state.tab === 'sections') {
    headers = ['Секция', 'RVA', 'Virtual Size', 'Raw Size', 'Raw Offset', 'Характеристики'];
    rows = d.sections.map((s) => [s.name, s.rva, size(s.virtual_size), size(s.raw_size), s.raw_offset, s.characteristics.join(' · ')]);
    empty = 'В файле нет секций.';
  } else if (state.tab === 'imports') {
    headers = ['DLL', 'Функция / ordinal', 'Тип импорта'];
    rows = d.imports.flatMap((dll) => dll.functions.length ? dll.functions.map((fn) => [dll.name, fn.name, fn.name.startsWith('#') ? 'Ordinal' : 'По имени']) : [[dll.name, '—', 'Пустой список']]);
    empty = 'Таблица импортов отсутствует или пуста.';
  } else {
    headers = ['Имя экспортируемой функции', 'RVA из Export Address Table'];
    rows = d.exports.functions.map((fn) => [fn.name, fn.rva]); empty = 'Именованные экспорты отсутствуют.';
  }
  const total = rows.length;
  if (state.query) rows = rows.filter((row) => row.join(' ').toLocaleLowerCase().includes(state.query));
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE)); state.page = Math.min(state.page, pages - 1);
  $('row-count').textContent = `${rows.length} из ${total}`;
  panel.replaceChildren(rows.length ? table(headers, rows.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE)) : el('p', state.query ? 'По запросу ничего не найдено.' : empty, 'empty-table'));
  $('pagination').hidden = pages <= 1; $('prev').disabled = state.page === 0; $('next').disabled = state.page >= pages - 1;
  $('page-number').textContent = `${state.page + 1} / ${pages}`;
}
function download() {
  const blob = new Blob([JSON.stringify(state.report, null, 2)], {type: 'application/json'});
  const url = URL.createObjectURL(blob), link = el('a');
  link.href = url; link.download = `${state.report.meta.filename}.json`; document.body.append(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function demoFile() {
  // A minimal PE32 fixture. All displayed results still come from the real API/C parser.
  const bytes = new Uint8Array(1024), view = new DataView(bytes.buffer);
  const u16 = (o, v) => view.setUint16(o, v, true), u32 = (o, v) => view.setUint32(o, v, true);
  bytes.set([0x4d, 0x5a]); u32(0x3c, 0x80); bytes.set([0x50, 0x45], 0x80);
  u16(0x84, 0x14c); u16(0x86, 1); u16(0x94, 224); u16(0x96, 0x102);
  const o = 0x98; u16(o, 0x10b); u32(o + 4, 512); u32(o + 16, 0x1000); u32(o + 20, 0x1000);
  u32(o + 28, 0x400000); u32(o + 32, 0x1000); u32(o + 36, 0x200);
  u16(o + 40, 6); u16(o + 48, 6); u32(o + 56, 0x2000); u32(o + 60, 0x200);
  u16(o + 68, 3); u32(o + 72, 0x100000); u32(o + 76, 0x1000);
  u32(o + 80, 0x100000); u32(o + 84, 0x1000); u32(o + 92, 16);
  const s = o + 224; bytes.set(new TextEncoder().encode('.text'), s);
  u32(s + 8, 1); u32(s + 12, 0x1000); u32(s + 16, 512); u32(s + 20, 512); u32(s + 36, 0x60000020);
  bytes[512] = 0xc3;
  return new File([bytes], 'example-pe32.exe', {type: 'application/octet-stream'});
}
$('file-input').addEventListener('change', (e) => { selectFile(e.target.files[0]); e.target.value = ''; });
$('analyze').addEventListener('click', analyze);
$('cancel').addEventListener('click', () => state.xhr?.abort());
$('demo').addEventListener('click', () => { selectFile(demoFile()); analyze(); });
$('download').addEventListener('click', download);
$('filter').addEventListener('input', (e) => { state.query = e.target.value.toLocaleLowerCase().trim(); state.page = 0; renderPanel(); });
$('prev').addEventListener('click', () => { state.page--; renderPanel(); });
$('next').addEventListener('click', () => { state.page++; renderPanel(); });
const zone = $('drop-zone');
for (const event of ['dragenter', 'dragover']) zone.addEventListener(event, (e) => { e.preventDefault(); if (!state.busy) zone.classList.add('dragging'); });
for (const event of ['dragleave', 'drop']) zone.addEventListener(event, () => zone.classList.remove('dragging'));
zone.addEventListener('drop', (e) => { e.preventDefault(); if (e.dataTransfer.files.length !== 1) return showError('Загрузите один EXE за раз.'); selectFile(e.dataTransfer.files[0]); });
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => e.preventDefault());
