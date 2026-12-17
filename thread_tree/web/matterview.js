'use strict';
// The "Matter" page: everything read passively about Matter (matterview.py): the sources, the fabrics, every device
// with its DNS-SD record and Matter traffic, and the Matter hosts of the LAN that are no Thread device. Uses app.js and diag.js.

async function loadMatter() {
  state.matter = await fetch('/api/matter').then(r => r.json());
}

const matterDuration = ms => (ms === undefined || ms === null ? '–' : fmtDuration(ms / 1000));

function matterDeviceLabel(d) {
  const n = state.topo?.nodes[d.id];
  const label = n ? nodeName(n) : (d.name || d.ext || d.id);
  return n && !n.placeholder ? nodeLinkTo(d.id, label) : h('span', {}, label);
}

function matterDeviceMatches(d, q) {
  const text = [d.name, d.id, d.host, d.ext, d.dn, ...d.instances.flatMap(i => [i.fabric, i.node])].join(' ').toLowerCase();
  return !q || text.includes(q);
}

function matterIcd(icd) {
  return icd === 1 ? t('diag.p.matter_icd.lit') : icd === 0 ? t('diag.p.matter_icd.sit') : '–';
}

const matterVp = vp => vp.split('+').map(x => '0x' + Number(x).toString(16).padStart(4, '0')).join(' / ');

function matterSummary(m) {
  const s = m.summary;
  return h('div', { class: 'tiles' },
    tile(t('matter.t.devices'), String(s.devices), t('matter.t.devices.tip')),
    tile(t('matter.t.fabrics'), String(s.fabrics), t('matter.t.fabrics.tip')),
    tile(t('matter.t.traffic'), String(s.with_traffic), t('matter.t.traffic.tip')),
    tile(t('matter.t.pairing'), String(s.pairing_mode), t('matter.t.pairing.tip')),
    tile(t('matter.t.slow'), String(s.slow_poll), t('matter.t.slow.tip')),
    tile(t('matter.t.lan'), String(s.lan_hosts), t('matter.t.lan.tip')));
}

function matterSources(m) {
  const c = m.scan;
  const mdns = c.mdns_interval ? fillTemplate(t('matter.src.every'), { every: fmtDuration(c.mdns_interval) }, (k, v) => v) : t('matter.src.off');
  return h('dl', { class: 'facts' },
    h('dt', {}, t('matter.src.srp')), h('dd', {}, c.srp_last ? ago(c.srp_last) : t('matter.src.srp.none')),
    h('dt', {}, t('matter.src.mdns')), h('dd', {}, mdns),
    h('dt', {}, t('matter.src.mdns_last')), h('dd', {}, c.mdns_last ? `${ago(c.mdns_last)} · ${fillTemplate(t('matter.src.answers'), { n: c.mdns_answers }, (k, v) => v)}` : '–'),
    c.mdns_error ? [h('dt', {}, t('matter.src.error')), h('dd', { class: 'mono' }, c.mdns_error)] : null);
}

function matterFabrics(m) {
  if (!m.fabrics.length) return h('p', { class: 'muted' }, t('matter.fabrics.none'));
  const rows = m.fabrics.map(f => h('tr', {},
    h('td', { class: 'mono nowrap' }, f.id),
    h('td', { class: 'num' }, String(f.devices.length)),
    h('td', {}, f.devices.map(d => h('div', {}, matterDeviceLabel(m.devices.find(x => x.id === d.id)),
      h('span', { class: 'mono muted nowrap' }, ' · Node ' + d.nodes.join(', Node '))))),
    h('td', {}, ago(f.last))));
  return h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ...['matter.col.fabric', 'matter.col.count', 'matter.col.devices', 'matter.col.confirmed'].map(k => h('th', {}, t(k))))),
    h('tbody', {}, rows)));
}

function matterDevices(m) {
  const q = (state.matterFilter || '').trim().toLowerCase();
  const input = h('input', { type: 'search', placeholder: t('matter.filter'), value: state.matterFilter || '', 'aria-label': t('matter.filter') });
  input.addEventListener('input', () => {
    state.matterFilter = input.value; render();
    const fresh = document.querySelector('#view input[type="search"]');
    if (fresh) { fresh.focus(); fresh.setSelectionRange(fresh.value.length, fresh.value.length); }
  });
  const notes = m.devices.some(d => d.commissionable || d.slow_poll || d.vp);  // the column appears only when it has something to say
  const rows = m.devices.filter(d => matterDeviceMatches(d, q)).map(d => {
    const slow = d.slow_poll ? h('span', { class: 'tag warn', title: t('finding.matter_slow_poll.title') }, t('matter.slow')) : null;
    const pairing = d.commissionable ? h('span', { class: 'tag', title: t('matter.pairing.tip') }, t('matter.pairing')) : null;
    return h('tr', { class: d.online ? null : 'offline' },
      h('td', {}, matterDeviceLabel(d), d.dn ? h('div', { class: 'muted small' }, d.dn) : null),
      h('td', { class: 'mono nowrap' }, d.host || '–'),
      h('td', { class: 'mono small nowrap' }, d.instances.length ? d.instances.map(i => h('div', {}, `${i.fabric} · Node ${i.node}`)) : '–'),
      h('td', { class: 'mono nowrap', title: t('diag.p.matter_intervals.tip') }, d.sii == null && d.sai == null ? '–' :
        [d.sii, d.sai, d.sat].map(matterDuration).join(' / ')),
      h('td', {}, matterIcd(d.icd)),
      h('td', { class: 'num' }, d.csl ? 'CSL' : d.poll_usual === null ? '–' : fmtDuration(d.poll_usual)),
      h('td', { class: 'num' }, d.traffic ? `${d.traffic.out} / ${d.traffic.in}` : '–', d.traffic ? h('div', { class: 'muted small' }, `${fmtBytes(d.traffic.bytes)} · ${ago(d.traffic.last)}`) : null),
      h('td', {}, d.source ? [t('diag.p.matter_source.' + d.source), h('div', { class: 'muted small' }, ago(d.ts))] : '–'),
      notes ? h('td', {}, pairing, ' ', slow, d.vp ? h('div', { class: 'mono small', title: t('diag.p.matter_vp') }, matterVp(d.vp)) : null) : null);
  });
  const heads = ['matter.col.device', 'diag.p.matter_host', 'matter.col.fabrics', 'matter.col.intervals', 'matter.col.icd', 'matter.col.poll',
    'matter.col.traffic', 'matter.col.source', ...(notes ? ['matter.col.notes'] : [])];
  return h('div', {}, h('div', { class: 'toolbar' }, input),
    rows.length ? h('div', { class: 'tablewrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ...heads.map(k => h('th', { title: k === 'matter.col.intervals' ? t('diag.p.matter_intervals') : k === 'matter.col.poll' ? t('matter.col.poll.tip') : k === 'matter.col.traffic' ? t('diag.p.matter.tip') : null }, t(k))))),
      h('tbody', {}, rows))) : h('p', { class: 'muted' }, t('matter.devices.none')));
}

function matterLan(m) {
  if (!m.lan.length) return h('p', { class: 'muted' }, t('matter.lan.none'));
  const rows = m.lan.map(o => h('tr', {},
    h('td', { class: 'mono nowrap' }, o.host),
    h('td', { class: 'mono small nowrap' }, o.instances.length ? o.instances.map(i => h('div', {}, i.split('-').join(' · Node '))) : '–'),
    h('td', {}, o.commissionable ? t('matter.pairing') : '–', o.txt.vp ? h('div', { class: 'mono small' }, matterVp(o.txt.vp)) : null),
    h('td', { class: 'mono small nowrap' }, o.addresses.length ? o.addresses.map(a => h('div', {}, a)) : '–')));
  return h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ...['matter.col.host', 'matter.col.fabrics', 'matter.col.pairing', 'matter.col.addresses'].map(k => h('th', {}, t(k))))),
    h('tbody', {}, rows)));
}

function renderMatter() {
  const m = state.matter;
  if (!m) return h('div', { class: 'diag' }, h('p', { class: 'muted' }, t('diag.loading')));
  return h('div', { class: 'diag' },
    h('div', { class: 'diag-head' }, h('h2', {}, t('view.matter')), h('span', { class: 'muted small' }, t('log.auto'))),
    section('matter.sec.overview', matterSummary(m), matterSources(m)),
    section('matter.sec.fabrics', matterFabrics(m), h('p', { class: 'muted small' }, t('matter.fabrics.note'))),
    section('matter.sec.devices', matterDevices(m)),
    section('matter.sec.lan', matterLan(m), h('p', { class: 'muted small' }, t('matter.lan.note'))),
    h('p', { class: 'muted small' }, t('matter.note')));
}
