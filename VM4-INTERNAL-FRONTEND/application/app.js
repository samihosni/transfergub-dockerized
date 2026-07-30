function getCookie(name) {

    const value = `; ${document.cookie}`;

    const parts = value.split(`; ${name}=`);

    if (parts.length === 2) return parts.pop().split(';').shift();

    return "";

}

// A fetch() that hit an expired/missing session. The apihub's 401 handler (main.py) returns 401 to
// XHR/fetch but 303-redirects real browser navigations to the login page; fetch() silently FOLLOWS a
// redirect, so the tell is EITHER a 401 status OR a followed redirect landing on the login page.
function _sessionLost(res) {
    return res.status === 401 || (res.redirected && /\/(login\.html|action\/login)(\?|#|$)/i.test(res.url || ''));
}



const csrfToken = getCookie("fex_csrf");



document.addEventListener('DOMContentLoaded', () => {

    const csrfField = document.getElementById('csrf_create_link');

    if (csrfField) csrfField.value = csrfToken;

    // Surface the pending-approval count on the nav badge without opening the section.
    fetch('/api/uploads').then(r => r.ok ? r.json() : null)
        .then(d => { if (d) _updateApprovalsBadge(d.uploads || []); }).catch(() => {});
    // 403 here means the share-request feature is disabled (FEX_SHARE_REQUESTS_ENABLED=false):
    // hide the review-queue nav entirely.
    fetch('/api/share-requests').then(r => {
        if (r.status === 403) { const n = document.getElementById('nav-shrequests'); if (n) n.style.display = 'none'; return null; }
        return r.ok ? r.json() : null;
    }).then(d => { if (d) _updateShreqBadge(d.requests || []); }).catch(() => {});
    // Cache deployment capabilities (drives the Organisations menu + which auth modes the share
    // editor offers). Fetched once up front so the share modals can read them synchronously.
    fetch('/api/files').then(r => r.ok ? r.json() : null).then(c => {
        if (c) { _caps = c; if (c.can_manage_orgs) { const n = document.getElementById('nav-orgs'); if (n) n.style.display = ''; } }
    }).catch(() => {});

});



// ── Global click delegation ────────────────────────────────────────────────

document.addEventListener('click', (e) => {

    // Close any open action menus

    if (!e.target.closest('.action-menu') && !e.target.closest('.dataset-card')) {

        document.querySelectorAll('.action-menu').forEach(m => m.remove());

    }



    const navItem = e.target.closest('.nav-item');

    if (navItem && navItem.dataset.section) showSection(navItem.dataset.section);

    const dashJump = e.target.closest('.dash-jump');
    if (dashJump && dashJump.dataset.goto) showSection(dashJump.dataset.goto);



    if (e.target.closest('#btn-new-link')) showSection('create');

    if (e.target.closest('#btn-new-share')) openNewShareModal();

    if (e.target.closest('#btn-new-org')) openOrgModal();

    if (e.target.closest('#btn-refresh-approvals')) loadUploads();

    if (e.target.closest('#btn-refresh-shrequests')) loadShareRequests();



    const datasetCard = e.target.closest('.dataset-card');

    if (datasetCard && datasetCard.dataset.path) {

        const isDir = datasetCard.dataset.type === 'directory';

        if (isDir) {

            showFolderMenu(datasetCard, datasetCard.dataset.path);

        } else {

            openForLink(datasetCard.dataset.path, 'file');

        }

    }



    const copyBtn = e.target.closest('.btn-copy');

    if (copyBtn && copyBtn.dataset.url) copyUrl(copyBtn, copyBtn.dataset.url);

});



// ── Navigation ─────────────────────────────────────────────────────────────

function showSection(id) {

    document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));

    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

    document.getElementById('section-' + id).classList.add('active');

    document.getElementById('nav-' + id).classList.add('active');

    if (id === 'activity') loadActivity();

    if (id === 'shared') loadSharedLinks();

    if (id === 'shares') loadShares();

    if (id === 'orgs') loadOrgs();

    if (id === 'approvals') loadUploads();

    if (id === 'shrequests') loadShareRequests();

}

// Authenticated links shared with the user directly or via one of their groups.
// Each is downloaded setuid AS THE USER (kernel enforces their own ACL).
async function loadSharedLinks() {
    const tbody = document.querySelector('#shared-table tbody');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="5" class="empty"><div class="loader"></div></td></tr>';
    let data;
    try {
        const res = await fetch('/api/shared-links');
        if (_sessionLost(res)) { window.location.href = '/action/login'; return; }
        data = await res.json();
    } catch { tbody.innerHTML = '<tr><td colspan="5" class="empty">Failed to load.</td></tr>'; return; }
    // Shares only — the legacy per-file links are no longer surfaced here.
    const links = (data.links || []).filter(l => l.is_share);
    if (!links.length) { tbody.innerHTML = '<tr><td colspan="5" class="empty">No shares yet.</td></tr>'; return; }
    tbody.innerHTML = links.map((l, i) => {
        const via = l.via && l.via.startsWith('group:') ? `group “${escHtml(l.via.slice(6))}”` : 'directly';
        const exp = l.expires_at ? new Date(l.expires_at).toLocaleString() : '—';
        const slug = (l.location || '').replace(/\/+$/, '').split('/').pop();
        const loc = l.volume
            ? `📁 ${escHtml(l.volume)}${slug ? ' · ' + escHtml(slug) : ''}`
            : (slug ? `📁 ${escHtml(slug)}` : '—');
        const rw = l.access_mode === 'rw'
            ? `<div style="font-size:11px;color:#66cd88;margin-top:2px">⬆ Read-write — you can upload</div>` : '';
        return `<tr class="sl-row" data-i="${i}" style="cursor:pointer" title="Open this share">
            <td><span style="font-weight:500">🗂️ ${escHtml(l.file)}</span>
                <div class="fx-muted" style="font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace" title="Lustre volume · path">${loc}</div>${rw}</td>
            <td class="fx-muted">${escHtml(l.shared_by || '—')}</td>
            <td class="fx-muted">${via}</td>
            <td class="fx-muted">${exp}</td>
            <td style="text-align:right"><span class="fx-muted" style="font-size:17px;line-height:1">›</span></td>
        </tr>`;
    }).join('');
    const openB = l => openShareBrowser(l.token, l.file, { shareId: l.share_id, accessMode: l.access_mode });
    tbody.querySelectorAll('.sl-row').forEach(r => r.onclick = () => openB(links[+r.dataset.i]));
}

// Scoped explorer over a shared share: browse the tree, download any file, tick several
// files/folders for ONE archive, or grab a whole folder — served setuid as the caller
// (kernel-enforced), confined to the share. The format dropdown drives every archive action;
// the server adapts the compression level to the total size (huge selections drop to "store").
function openShareBrowser(token, name) {
    let rel = '';
    let sel = new Set();
    const { m, close } = _nsModal(`
        <div class="modal-header"><h3>🗂️ ${escHtml(name)}</h3><button class="modal-close">&times;</button></div>
        <div class="modal-body" style="padding-top:8px">
            <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap">
                <button class="btn btn-sm" id="nb-up">⬆</button>
                <span id="nb-crumb" class="fx-muted" style="font-size:13px;flex:1;min-width:120px"></span>
                <select id="nb-fmt" class="btn btn-sm" title="Archive format"
                        style="padding:6px 8px;cursor:pointer">
                    <option value="zip">.zip</option>
                    <option value="tar.gz">.tar.gz</option>
                    <option value="tar.bz2">.tar.bz2</option>
                    <option value="tar.xz">.tar.xz</option>
                    <option value="tar.zst">.tar.zst</option>
                    <option value="tar">.tar</option>
                </select>
                <button class="btn btn-sm btn-primary" id="nb-dlsel" style="display:none">⬇ Download selected</button>
                <button class="btn btn-sm" id="nb-dlall">⬇ Download all</button></div>
            <div id="nb-list" style="max-height:360px;overflow:auto"><div class="loader"></div></div>
        </div>
        <div class="modal-footer" style="display:flex;justify-content:flex-end"><button class="btn btn-secondary modal-close-btn">Close</button></div>`, '660px');
    const fmt = () => m.querySelector('#nb-fmt').value || 'zip';
    const dl  = p => window.location.href = `/action/share/${encodeURIComponent(token)}/download?path=${encodeURIComponent(p)}`;
    const archiveUrl = items => {
        const q = new URLSearchParams(); q.set('fmt', fmt());
        (items || []).forEach(it => { if (it) q.append('item', it); });
        return `/action/share/${encodeURIComponent(token)}/archive?${q.toString()}`;
    };
    const arch = items => window.location.href = archiveUrl(items);
    const syncSel = () => {
        const b = m.querySelector('#nb-dlsel');
        b.style.display = sel.size ? '' : 'none';
        b.textContent = `⬇ Download selected (${sel.size})`;
    };
    m.querySelector('#nb-dlsel').onclick = () => { if (sel.size) arch([...sel]); };
    m.querySelector('#nb-dlall').onclick = () => arch(rel ? [rel] : []);
    async function nav(r) {
        rel = r || ''; sel = new Set(); syncSel();
        const list = m.querySelector('#nb-list'); list.innerHTML = '<div class="loader"></div>';
        m.querySelector('#nb-crumb').textContent = '/' + rel;
        m.querySelector('#nb-up').onclick = () => nav(rel.split('/').slice(0, -1).join('/'));
        m.querySelector('#nb-up').disabled = !rel;
        let d; try { d = await (await fetch(`/api/share/${encodeURIComponent(token)}/list?path=${encodeURIComponent(rel)}`)).json(); }
        catch { list.innerHTML = 'Failed to load.'; return; }
        const files = (d.files || []).slice().sort((a, b) => { const ad = a.type === 'directory', bd = b.type === 'directory'; if (ad !== bd) return ad ? -1 : 1; return (a.name || '').localeCompare(b.name || ''); });
        list.innerHTML = files.length ? files.map((f, i) => {
            const isDir = f.type === 'directory';
            const act = isDir ? `<button class="btn btn-sm nb-arch" data-i="${i}">⬇ archive</button>`
                              : `<button class="btn btn-sm btn-primary nb-dl" data-i="${i}">⬇</button>`;
            return `<div style="display:flex;align-items:center;gap:8px;padding:7px 6px;border-bottom:1px solid var(--border)">
                <input type="checkbox" class="nb-chk" data-i="${i}" title="Select for a combined download"/>
                <span class="nb-name" data-i="${i}" style="flex:1;cursor:${isDir ? 'pointer' : 'default'};display:inline-flex;align-items:center;gap:8px">${_fileIcon(isDir)}${escHtml(f.name)}</span>
                <span class="fx-muted" style="font-size:12px">${isDir ? '' : fxFmtSize(f.size)}</span>${act}</div>`;
        }).join('') : '<div class="fx-empty">Empty.</div>';
        list.querySelectorAll('.nb-name').forEach(el => { const f = files[+el.dataset.i]; if (f.type === 'directory') el.onclick = () => nav(f.rel_path); });
        list.querySelectorAll('.nb-dl').forEach(b => b.onclick = () => dl(files[+b.dataset.i].rel_path));
        list.querySelectorAll('.nb-arch').forEach(b => b.onclick = () => arch([files[+b.dataset.i].rel_path]));
        list.querySelectorAll('.nb-chk').forEach(c => c.onchange = () => {
            const rp = files[+c.dataset.i].rel_path;
            if (c.checked) sel.add(rp); else sel.delete(rp);
            syncSel();
        });
    }
    nav('');
}

// ── Shares (first-class hardlink-share containers) ──────────────────────
// ── Shares list (redesign): search · filter · partner-grouping · bulk · countdown · ⋯ menu ──
let _shQuery = '', _shFilter = 'all', _shSort = 'expiring', _shToolbarWired = false;
const _shSel = new Set();
const SHL_FILTERS = [['all', 'All'], ['published', 'Published'], ['draft', 'Draft'], ['expiring', 'Expiring'], ['rw', 'Read-write']];
const SHL_ICON_USER  = 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8';
const SHL_ICON_GROUP = 'M17 21v-2a4 4 0 0 0-3-3.87M9 21v-2a4 4 0 0 1 3-3.87M9 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6M17 11a3 3 0 1 0 0-6';

function _shPartner(n) {
    const g = (n.recipient_groups || []).find(x => /^grp-3pp-/i.test(x));
    if (g) { const p = g.replace(/^grp-3pp-/i, ''); return p.charAt(0).toUpperCase() + p.slice(1); }
    if ((n.recipient_groups || []).length) return n.recipient_groups[0];
    return 'Direct recipients';
}
function _shAuthLabel(mode, scope) {
    if (mode === 'app_password') return scope === 'per_recipient' ? 'TxHUB per-user' : 'TxHUB shared';
    if (mode === 'sssd') return 'Directory';
    return 'off';
}
const _shDaysLeft = n => n.expires_at ? Math.ceil((new Date(n.expires_at).getTime() - Date.now()) / 86400000) : null;

// ── Organisations (bundles of directory groups; shares target these) ─────────
// Organisations view — a searchable, filterable list grouped by usage (In use / Not yet used).
let _orgAll = [], _orgQuery = '', _orgFilter = 'all';

async function loadOrgs() {
    const el = document.getElementById('orgs-cards');
    if (!el) return;
    let data;
    try { const res = await fetch('/api/orgs'); if (_sessionLost(res)) { window.location.href = '/action/login'; return; } data = await res.json(); }
    catch { el.innerHTML = '<div class="shl-empty">Couldn’t load organisations. Retry in a moment.</div>'; return; }
    _orgAll = data.orgs || [];
    // Static shell: search + filter pills + count, then the (re-rendered) list. Keeping the search
    // input outside renderOrgs preserves focus while typing.
    el.innerHTML = `
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px;flex-wrap:wrap">
        <div style="position:relative;flex:1;min-width:240px;max-width:340px">
          <svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24" style="position:absolute;left:12px;top:50%;transform:translateY(-50%)"><circle cx="11" cy="11" r="7" stroke-width="2"/><path d="M20 20l-3.5-3.5" stroke-width="2" stroke-linecap="round"/></svg>
          <input id="org-search" placeholder="Search organisation or group…" style="width:100%;background:var(--surface2,#1a1d27);border:1px solid var(--border,#2e3347);color:var(--text,#e8eaf0);border-radius:8px;padding:9px 12px 9px 34px;font-size:13px;outline:none"/>
        </div>
        <div id="org-filters" style="display:flex;background:var(--surface2,#1a1d27);border:1px solid var(--border,#2e3347);border-radius:8px;padding:3px;gap:2px"></div>
        <div style="flex:1"></div>
        <div id="org-count" style="font-size:12.5px;color:var(--muted,#8b90a4);font-variant-numeric:tabular-nums"></div>
      </div>
      <div id="org-hint"></div>
      <div id="orgs-list"></div>`;
    const s = el.querySelector('#org-search');
    s.value = _orgQuery;
    s.oninput = () => { _orgQuery = s.value; renderOrgs(); };
    s.onfocus = () => { s.style.borderColor = 'var(--accent,#4f8ef7)'; };
    s.onblur  = () => { s.style.borderColor = 'var(--border,#2e3347)'; };
    renderOrgs();
}

// An org's "kind" drives its badge/chip colour: a multi-group bundle, an internal (non-partner) group,
// or a single partner group (grp-3pp-*, no badge).
function _orgKind(o) {
    if ((o.groups || []).length > 1) return 'bundle';
    return /^grp-3pp-/i.test((o.groups || [])[0] || '') ? 'partner' : 'internal';
}

function renderOrgs() {
    const fbox = document.getElementById('org-filters');
    if (!fbox) return;
    const FILTERS = [['all', 'All'], ['inuse', 'In use'], ['unused', 'Unused'], ['bundle', 'Bundles']];
    fbox.innerHTML = FILTERS.map(([k, label]) => {
        const on = _orgFilter === k;
        return `<button data-k="${k}" style="border:0;background:${on ? 'var(--accent,#4f8ef7)' : 'transparent'};color:${on ? '#fff' : 'var(--muted,#8b90a4)'};font-size:12.5px;font-weight:600;padding:6px 12px;border-radius:6px;cursor:pointer;white-space:nowrap">${label}</button>`;
    }).join('');
    fbox.querySelectorAll('button').forEach(b => b.onclick = () => { _orgFilter = b.dataset.k; renderOrgs(); });

    const q = _orgQuery.trim().toLowerCase();
    const matches = _orgAll.filter(o => {
        if (_orgFilter === 'inuse'  && !o.share_count) return false;
        if (_orgFilter === 'unused' &&  o.share_count) return false;
        if (_orgFilter === 'bundle' && (o.groups || []).length < 2) return false;
        if (!q) return true;
        return (o.name + ' ' + (o.groups || []).join(' ')).toLowerCase().includes(q);
    });
    const cnt = document.getElementById('org-count');
    if (cnt) cnt.textContent = `${matches.length} of ${_orgAll.length} organisation${_orgAll.length === 1 ? '' : 's'}`;

    // Hint: when the unfiltered view has organisations no share targets yet.
    const unused = _orgAll.filter(o => !o.share_count);
    const aliases = unused.filter(o => (o.groups || []).length === 1);
    const hint = document.getElementById('org-hint');
    if (hint) {
        if (_orgFilter === 'all' && !q && unused.length) {
            hint.innerHTML = `<div style="display:flex;align-items:flex-start;gap:11px;background:rgba(79,142,247,.07);border:1px solid rgba(79,142,247,.25);border-radius:10px;padding:11px 14px;margin-bottom:14px">
                <svg width="16" height="16" fill="none" stroke="#4f8ef7" viewBox="0 0 24 24" style="flex:none;margin-top:1px"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M12 11v5M12 8h.01" stroke-width="2" stroke-linecap="round"/></svg>
                <div style="flex:1;min-width:0;font-size:12.5px;color:#b9bed0;line-height:1.55">${unused.length} organisation${unused.length === 1 ? ' has' : 's have'} no shares yet${aliases.length ? `, and ${aliases.length} of those wrap a single group — until a share targets them they behave exactly like that group.` : '.'}</div>
                <button id="org-show-unused" style="flex:none;background:transparent;border:1px solid rgba(79,142,247,.45);color:#4f8ef7;border-radius:7px;padding:6px 12px;font-size:12.5px;font-weight:600;cursor:pointer">Show unused</button></div>`;
            const b = document.getElementById('org-show-unused'); if (b) b.onclick = () => { _orgFilter = 'unused'; renderOrgs(); };
        } else hint.innerHTML = '';
    }

    const list = document.getElementById('orgs-list');
    if (!list) return;
    if (!matches.length) {
        const msg = _orgAll.length ? `No organisation matches “${escHtml(_orgQuery)}”.` : 'No organisations yet. Create one to bundle directory groups for sharing.';
        list.innerHTML = `<div style="text-align:center;padding:56px 20px;color:var(--muted,#8b90a4);font-size:14px;background:var(--surface2,#1a1d27);border:1px solid var(--border,#2e3347);border-radius:12px">${msg}</div>`;
        return;
    }
    const inUse = matches.filter(o => o.share_count);
    const idle  = matches.filter(o => !o.share_count);
    let html = '';
    if (inUse.length) html += _orgSection('In use', '#22c55e', 'Shares target these — editing the groups changes who has access', inUse);
    if (idle.length)  html += _orgSection('Not yet used', 'var(--muted,#8b90a4)', 'Safe to edit or delete — nothing depends on them', idle);
    list.innerHTML = `<div style="display:flex;flex-direction:column;gap:20px">${html}</div>`;
    list.querySelectorAll('[data-org-edit]').forEach(b => b.onclick = () => openOrgModal(+b.dataset.orgEdit, b.dataset.orgName));
    list.querySelectorAll('[data-org-menu]').forEach(b => b.onclick = (e) => _orgOpenMenu(e.currentTarget, _orgAll.find(o => o.id === +b.dataset.orgMenu)));
}

const _ORG_COLS = 'grid-template-columns:minmax(180px,1.4fr) minmax(220px,2fr) 88px 96px 108px;gap:14px';

function _orgSection(label, fg, note, rows) {
    const head = `<div style="display:grid;${_ORG_COLS};padding:10px 16px;border-bottom:1px solid var(--border,#2e3347);min-width:840px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--muted,#8b90a4)"><span>Organisation</span><span>Directory groups</span><span style="text-align:right">People</span><span style="text-align:right">Shares</span><span></span></div>`;
    return `<div>
      <div style="display:flex;align-items:center;gap:9px;margin-bottom:8px;padding:0 2px">
        <span style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:${fg}">${escHtml(label)}</span>
        <span style="font-size:11px;color:#6d7288;background:var(--surface2,#1a1d27);border:1px solid var(--border,#2e3347);border-radius:20px;padding:1px 8px">${rows.length}</span>
        <div style="flex:1;height:1px;background:#22263a"></div>
        <span style="font-size:11.5px;color:#6d7288">${escHtml(note)}</span>
      </div>
      <div style="background:var(--surface2,#1a1d27);border:1px solid var(--border,#2e3347);border-radius:12px;overflow-x:auto">${head}${rows.map((o, i) => _orgRow(o, i)).join('')}</div>
    </div>`;
}

function _orgRow(o, i) {
    const kind = _orgKind(o), groups = o.groups || [];
    const badge = kind === 'bundle' ? ['BUNDLE', 'rgba(124,58,237,.16)', '#a78bfa']
                : kind === 'internal' ? ['INTERNAL', 'rgba(139,144,164,.16)', '#8b90a4'] : null;
    const sub = groups.length === 1 ? (o.share_count ? 'Single group' : 'Single group — no shares target it yet')
              : `${groups.length} groups combined`;
    const chipBg = kind === 'internal' ? 'rgba(139,144,164,.14)' : 'rgba(245,158,11,.14)';
    const chipFg = kind === 'internal' ? '#8b90a4' : '#f59e0b';
    const chips = (groups.length
        ? groups.slice(0, 3).map(g => `<span style="font-size:11.5px;background:${chipBg};color:${chipFg};border-radius:20px;padding:2px 9px;white-space:nowrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace">${escHtml(g)}</span>`).join('')
          + (groups.length > 3 ? `<span style="font-size:11.5px;color:#6d7288;padding:2px 4px">+${groups.length - 3} more</span>` : '')
        : '<span style="font-size:11.5px;color:#6d7288">no groups yet</span>');
    return `<div style="display:grid;${_ORG_COLS};align-items:center;padding:12px 16px;border-top:${i === 0 ? '0' : '1px solid #22263a'};min-width:840px">
      <div style="min-width:0">
        <div style="display:flex;align-items:center;gap:8px">
          <span style="font-size:13.5px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(o.name)}</span>
          ${badge ? `<span style="flex:none;font-size:10.5px;font-weight:600;background:${badge[1]};color:${badge[2]};border-radius:5px;padding:2px 7px;letter-spacing:.02em">${badge[0]}</span>` : ''}
        </div>
        <div style="font-size:11.5px;color:#6d7288;margin-top:3px">${escHtml(sub)}</div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:5px;min-width:0">${chips}</div>
      <span style="font-size:13px;color:#b9bed0;text-align:right;font-variant-numeric:tabular-nums">${o.people || 0}</span>
      <span style="font-size:13px;color:${o.share_count ? '#22c55e' : '#6d7288'};text-align:right;font-variant-numeric:tabular-nums;font-weight:${o.share_count ? '600' : '400'}">${o.share_count || 0}</span>
      <div style="display:flex;align-items:center;justify-content:flex-end;gap:6px">
        <button data-org-edit="${o.id}" data-org-name="${escHtml(o.name)}" style="background:#23273a;border:1px solid var(--border,#2e3347);color:var(--text,#e8eaf0);border-radius:7px;padding:6px 12px;font-size:12.5px;font-weight:500;cursor:pointer">Edit</button>
        <button data-org-menu="${o.id}" title="More actions" style="background:transparent;border:1px solid var(--border,#2e3347);color:var(--muted,#8b90a4);border-radius:7px;width:28px;height:28px;display:flex;align-items:center;justify-content:center;cursor:pointer;flex:none"><svg width="14" height="14" fill="currentColor" viewBox="0 0 24 24"><circle cx="12" cy="5" r="1.7"/><circle cx="12" cy="12" r="1.7"/><circle cx="12" cy="19" r="1.7"/></svg></button>
      </div>
    </div>`;
}

function _orgOpenMenu(trigger, o) {
    document.querySelectorAll('.org-menu-ov').forEach(m => m.remove());
    if (!o) return;
    const r = trigger.getBoundingClientRect();
    const ov = document.createElement('div');
    ov.className = 'org-menu-ov';
    ov.style.cssText = 'position:fixed;inset:0;z-index:1500';
    const item = (a, color, label) => `<div data-a="${a}" style="padding:9px 12px;font-size:13px;color:${color};border-radius:7px;cursor:pointer">${label}</div>`;
    const sharesItem = o.share_count ? `View ${o.share_count} share${o.share_count === 1 ? '' : 's'}…` : 'Create a share…';
    ov.innerHTML = `<div style="position:absolute;left:${Math.round(r.right - 230)}px;top:${Math.round(r.bottom + 6)}px;background:var(--surface2,#1a1d27);border:1px solid var(--border,#2e3347);border-radius:10px;padding:5px;min-width:230px;box-shadow:0 18px 44px rgba(0,0,0,.55)">
        ${item('edit', 'var(--text,#e8eaf0)', 'Edit groups…')}
        ${item('shares', 'var(--text,#e8eaf0)', sharesItem)}
        <div style="height:1px;background:var(--border,#2e3347);margin:5px 8px"></div>
        ${o.share_count
          ? `<div style="padding:8px 12px 9px;font-size:12px;color:#6d7288;line-height:1.5">Can’t delete — ${o.share_count} share${o.share_count === 1 ? '' : 's'} target it. Unpublish those first.</div>`
          : item('delete', '#ef4444', 'Delete organisation…')}
      </div>`;
    document.body.appendChild(ov);
    ov.querySelectorAll('[data-a]').forEach(d => {
        d.onmouseenter = () => { d.style.background = d.dataset.a === 'delete' ? 'rgba(239,68,68,.12)' : '#23273a'; };
        d.onmouseleave = () => { d.style.background = 'transparent'; };
    });
    ov.onclick = (e) => {
        const a = e.target.closest('[data-a]');
        ov.remove();
        if (!a) return;
        if (a.dataset.a === 'edit') openOrgModal(o.id, o.name);
        else if (a.dataset.a === 'delete') deleteOrg(o.id, o.name);
        else if (a.dataset.a === 'shares') { o.share_count ? showSection('shares') : openNewShareModal(); }
    };
}

async function openOrgModal(id, name) {
    let dir = { groups: [], group_members: {} };
    try { const r = await fetch('/api/principals'); if (r.ok) dir = await r.json(); } catch {}
    let preset = [];
    if (id) { try { const d = await (await fetch('/api/orgs')).json(); const o = (d.orgs || []).find(x => x.id === id); preset = (o && o.groups) || []; } catch {} }
    const { m, close } = _nsModal(`
      <div class="sh-hd"><h3>${id ? 'Edit organisation' : 'New organisation'}</h3><button class="sh-x modal-close-btn">×</button></div>
      <div class="sh-body">
        <label class="sh-lab">Name</label>
        <input class="sh-inp" id="org-name" value="${escHtml(name || '')}" placeholder="e.g. Thales" ${id ? 'disabled' : ''}/>
        <label class="sh-lab" style="margin-top:12px">Directory groups in this organisation</label>
        <div id="org-groups"></div>
        <div class="sh-note" id="org-msg" style="display:none;color:var(--danger)"></div>
      </div>
      <div class="sh-foot">
        <button class="btn btn-secondary modal-close-btn">Cancel</button>
        <button class="btn btn-primary" id="org-save">${id ? 'Save' : 'Create'}</button>
      </div>`, 560);
    m.querySelector('.modal-content')?.classList.add('sh');
    const pick = initDirShuttle('org-groups', { groups: dir.groups, group_members: dir.group_members, groupsOnly: true });
    if (id && preset.length && pick) pick.preset([], preset);
    m.querySelector('#org-save').onclick = async () => {
        const msg = m.querySelector('#org-msg');
        const fd = new FormData(); fd.append('csrf_token', getCookie('fex_csrf'));
        fd.append('groups', pick.groups().join(','));
        let url;
        if (id) { url = `/action/org/${id}/groups`; }
        else {
            const nm = m.querySelector('#org-name').value.trim();
            if (!nm) { msg.style.display = ''; msg.textContent = 'A name is required.'; return; }
            fd.append('name', nm); url = '/action/org/new';
        }
        let ok = false, d = {};
        try { const res = await fetch(url, { method: 'POST', body: fd }); d = await res.json().catch(() => ({})); ok = res.ok; } catch {}
        if (ok) { close(); showToast(id ? '✅ Organisation updated' : '✅ Organisation created'); loadOrgs(); }
        else { msg.style.display = ''; msg.textContent = d.detail || 'Save failed.'; }
    };
}

async function deleteOrg(id, name) {
    if (!confirm(`Delete organisation “${name}”?`)) return;
    const fd = new FormData(); fd.append('csrf_token', getCookie('fex_csrf'));
    let ok = false, d = {};
    try { const res = await fetch(`/action/org/${id}/delete`, { method: 'POST', body: fd }); d = await res.json().catch(() => ({})); ok = res.ok; } catch {}
    if (ok) { showToast('Organisation deleted'); loadOrgs(); }
    else { showToast(d.detail || 'Delete failed', 'error'); }
}

async function loadShares() {
    const groupsEl = document.getElementById('shl-groups');
    if (!groupsEl) return;
    if (!(_sharesCache || []).length) groupsEl.innerHTML = '<div class="shl-empty"><div class="loader"></div></div>';
    try {
        const [sh, og] = await Promise.all([
            (await fetch('/api/shares')).json(),
            fetch('/api/orgs').then(r => r.ok ? r.json() : { orgs: [] }).catch(() => ({ orgs: [] })),
        ]);
        _sharesCache = sh.shares || [];
        _orgNames = {}; (og.orgs || []).forEach(o => { _orgNames[o.id] = o.name; });
    }
    catch { groupsEl.innerHTML = '<div class="shl-empty">Failed to load.</div>'; return; }
    _shRenderTiles();
    if (!_shToolbarWired) {
        _shToolbarWired = true;
        const s = document.getElementById('shl-search'); if (s) s.oninput = e => { _shQuery = e.target.value; renderSharesList(); };
        const so = document.getElementById('shl-sort'); if (so) so.onchange = e => { _shSort = e.target.value; renderSharesList(); };
    }
    renderSharesList();
}

// Three summary tiles atop the Shares page (prototype §1.3): expiring · requests waiting · uploads awaiting.
async function _shRenderTiles() {
    const el = document.getElementById('shl-tiles'); if (!el) return;
    const shares = _sharesCache || [];
    const expiring = shares.filter(n => (n.active_links || 0) > 0 && (() => { const d = _shDaysLeft(n); return d != null && d <= 2; })()).length;
    let reqPending = 0, reqOldestDays = null, showShreq = true;
    try { const rr = await fetch('/api/share-requests');
        if (rr.status === 403) { showShreq = false; }   // feature disabled -> drop the tile
        else { const r = await rr.json();
            const rows = (r.requests || r || []).filter(x => x.status === 'pending'); reqPending = rows.length;
            const ts = rows.map(x => x.created_at ? new Date(x.created_at).getTime() : null).filter(Boolean);
            if (ts.length) reqOldestDays = Math.floor((Date.now() - Math.min(...ts)) / 86400000);
        }
    } catch {}
    let upPending = 0, upBlocked = 0;
    try { const u = await (await fetch('/api/uploads')).json();
        const rows = u.uploads || u || []; upPending = rows.filter(x => x.status === 'pending').length; upBlocked = rows.filter(x => x.status === 'infected').length; } catch {}
    const ICO = {
        clock: '<circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M12 7v5l3 2" stroke-width="2" stroke-linecap="round"/>',
        chat: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" stroke-width="2" stroke-linejoin="round"/>',
        shield: '<path d="M9 12l2 2 4-4" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M12 3l7 4v5c0 4.4-3 8.5-7 9.5C8 20.5 5 16.4 5 12V7l7-4z" stroke-width="2" stroke-linejoin="round"/>',
    };
    const tile = (id, icon, ibg, ifg, title, sub) =>
        `<div class="shl-tile" data-jump="${id}"><div class="shl-tile-ico" style="background:${ibg};color:${ifg}"><svg width="17" height="17" fill="none" stroke="currentColor" viewBox="0 0 24 24">${ICO[icon]}</svg></div><div style="min-width:0"><div class="shl-tile-t">${escHtml(title)}</div><div class="shl-tile-s">${escHtml(sub)}</div></div></div>`;
    el.innerHTML =
        tile('expiring', 'clock', 'rgba(245,158,11,.14)', '#f59e0b',
            expiring ? `${expiring} share${expiring === 1 ? '' : 's'} expire within 48h` : 'No shares expiring soon',
            'Re-publish before partners lose access') +
        (showShreq ? tile('shrequests', 'chat', 'rgba(79,142,247,.14)', '#4f8ef7',
            reqPending ? `${reqPending} share request${reqPending === 1 ? '' : 's'} waiting` : 'No share requests waiting',
            reqPending && reqOldestDays != null ? `Oldest submitted ${reqOldestDays === 0 ? 'today' : reqOldestDays + ' day' + (reqOldestDays === 1 ? '' : 's') + ' ago'}` : 'Nothing to review') : '') +
        tile('approvals', 'shield', 'rgba(34,197,94,.14)', '#22c55e',
            upPending ? `${upPending} upload${upPending === 1 ? '' : 's'} awaiting approval` : 'No uploads awaiting approval',
            upBlocked ? `${upBlocked} other${upBlocked === 1 ? ' was' : 's were'} blocked by the scanner` : 'Contributions land here for review');
    el.querySelectorAll('.shl-tile').forEach(t => t.onclick = () => {
        const j = t.dataset.jump;
        if (j === 'expiring') { _shFilter = 'expiring'; renderSharesList(); }
        else showSection(j);
    });
}

function renderSharesList() {
    const all = _sharesCache || [];
    const filtEl = document.getElementById('shl-filters');
    if (filtEl) {
        filtEl.innerHTML = SHL_FILTERS.map(([k, label]) => `<button class="shl-filter${_shFilter === k ? ' active' : ''}" data-f="${k}">${label}</button>`).join('');
        filtEl.querySelectorAll('.shl-filter').forEach(b => b.onclick = () => { _shFilter = b.dataset.f; renderSharesList(); });
    }
    const q = _shQuery.trim().toLowerCase();
    const isPub = n => (n.active_links || 0) > 0;
    let matches = all.filter(n => {
        const pub = isPub(n), d = _shDaysLeft(n);
        if (_shFilter === 'published' && !pub) return false;
        if (_shFilter === 'draft' && pub) return false;
        if (_shFilter === 'expiring' && !(pub && d != null && d <= 2)) return false;
        if (_shFilter === 'rw' && n.access_mode !== 'rw') return false;
        if (!q) return true;
        return (n.name + ' ' + (n.location || n.volume || '') + ' ' + [...(n.recipient_users || []), ...(n.recipient_groups || [])].join(' ')).toLowerCase().includes(q);
    });
    matches.sort((a, b) => {
        if (_shSort === 'name') return (a.name || '').localeCompare(b.name || '');
        if (_shSort === 'created') return new Date(b.created_at || 0) - new Date(a.created_at || 0);
        const da = _shDaysLeft(a), db = _shDaysLeft(b);
        return (da == null ? Infinity : da) - (db == null ? Infinity : db);
    });
    const countEl = document.getElementById('shl-count');
    if (countEl) countEl.textContent = matches.length + (matches.length === 1 ? ' share' : ' shares');

    const order = [], byPartner = {};
    matches.forEach(n => { const p = _shPartner(n); if (!byPartner[p]) { byPartner[p] = []; order.push(p); } byPartner[p].push(n); });

    _shRenderBulk();
    const groupsEl = document.getElementById('shl-groups');
    if (!groupsEl) return;
    if (!matches.length) { groupsEl.innerHTML = `<div class="shl-empty">No shares match ${q ? '“' + escHtml(_shQuery) + '”' : 'this filter'}.</div>`; return; }
    groupsEl.className = 'shl-groups';
    groupsEl.innerHTML = order.map(p => `
        <div class="shl-group">
          <div class="shl-group-hd">
            <span class="shl-group-partner">${escHtml(p)}</span>
            <span class="shl-group-count">${byPartner[p].length} ${byPartner[p].length === 1 ? 'share' : 'shares'}</span>
            <div class="shl-group-rule"></div>
          </div>
          <div class="shl-card">${byPartner[p].map(_shRowHtml).join('')}</div>
        </div>`).join('');
    groupsEl.querySelectorAll('.shl-row').forEach(row => {
        const id = row.dataset.id, name = row.dataset.name;
        row.querySelector('.shl-cbox-wrap').onclick = e => { e.stopPropagation(); _shSel.has(id) ? _shSel.delete(id) : _shSel.add(id); renderSharesList(); };
        row.querySelector('.shl-manage').onclick = e => { e.stopPropagation(); openShareEditModal(id, name); };
        row.querySelector('.shl-more').onclick = e => { e.stopPropagation(); _shOpenMenu(e.currentTarget, id, name, row.dataset.pub === '1', row.dataset.ever === '1'); };
        row.onclick = () => openShareEditModal(id, name);
    });
}

function _shRowHtml(n) {
    const pub = (n.active_links || 0) > 0, sel = _shSel.has(String(n.id));
    const warn = (n.webdav_auth_mode || 'sssd') === 'off' && (n.https_auth_mode || 'off') === 'off';
    const d = _shDaysLeft(n), soon = pub && d != null && d <= 2;
    // Shares target organisations — show org-name chips (fall back to the derived groups for any
    // legacy/quick share that has none).
    const chips = ((n.recipient_orgs || []).length
        ? (n.recipient_orgs || []).map(oid => ({ label: _orgNames[oid] || ('org #' + oid), cls: 'group', icon: SHL_ICON_GROUP }))
        : [
            ...(n.recipient_users || []).map(u => ({ label: u, cls: 'user', icon: SHL_ICON_USER })),
            ...(n.recipient_groups || []).map(g => ({ label: g, cls: 'group', icon: SHL_ICON_GROUP })),
          ]
    ).map(c => `<span class="shl-chip ${c.cls}"><svg width="10" height="10" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="${c.icon}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>${escHtml(c.label)}</span>`).join('') || '<span class="shl-chip user" style="opacity:.6">—</span>';
    const barW = d == null ? 0 : Math.max(4, Math.min(100, Math.round((d / 7) * 100)));
    const barFg = soon ? '#f59e0b' : '#22c55e';
    const statusBlock = pub
        ? `<div class="shl-st-lab" style="color:#22c55e"><span class="shl-st-dot" style="background:#22c55e"></span>Published</div>
           <div><div class="shl-track"><div style="width:${barW}%;background:${barFg}"></div></div><div class="shl-exp" style="color:${soon ? '#f59e0b' : 'var(--muted)'}">${d == null ? '—' : 'expires in ' + d + 'd'}</div></div>`
        : `<div class="shl-st-lab" style="color:var(--muted)"><span class="shl-st-dot" style="background:var(--muted)"></span>Draft</div>`;
    const mount = 'Mount: ' + _shAuthLabel(n.webdav_auth_mode || 'sssd', n.webdav_pw_scope);
    const cli = 'CLI: ' + _shAuthLabel(n.https_auth_mode || 'off', n.https_pw_scope);
    return `<div class="shl-row${sel ? ' sel' : ''}" data-id="${n.id}" data-name="${escHtml(n.name)}" data-pub="${pub ? 1 : 0}" data-ever="${n.ever_published ? 1 : 0}">
        <div class="shl-cbox-wrap" style="display:flex;align-items:center;justify-content:center">
          <div class="shl-cbox"><svg width="10" height="10" fill="none" stroke="#fff" viewBox="0 0 24 24"><path d="M5 13l4 4L19 7" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
        </div>
        <div style="min-width:0">
          <div class="shl-nm-line"><span class="shl-nm">${escHtml(n.name)}</span>${n.access_mode === 'rw' ? '<span class="shl-tag rw">READ-WRITE</span>' : ''}${warn ? '<span class="shl-tag warn">PORTAL ONLY</span>' : ''}</div>
          <div class="shl-path">${escHtml(n.location || n.volume || '—')}</div>
        </div>
        <div class="shl-recips">${chips}</div>
        <div class="shl-st">${statusBlock}</div>
        <div class="shl-authcol"><span title="${escHtml(mount + ' · ' + cli)}">${escHtml(mount)}</span><span>${escHtml(cli)}</span></div>
        <div class="shl-actions">
          <button class="shl-manage">Manage</button>
          <button class="shl-more" title="More actions"><svg width="14" height="14" fill="currentColor" viewBox="0 0 24 24"><circle cx="12" cy="5" r="1.7"/><circle cx="12" cy="12" r="1.7"/><circle cx="12" cy="19" r="1.7"/></svg></button>
        </div>
      </div>`;
}

function _shCloseMenu() { document.querySelectorAll('.shl-menu').forEach(m => m.remove()); }
function _shOpenMenu(trigger, id, name, pub, ever) {
    _shCloseMenu();
    const rect = trigger.getBoundingClientRect();
    const menu = document.createElement('div');
    menu.className = 'shl-menu';
    menu.innerHTML = [
        `<div class="shl-menu-item" data-a="publish">${ever || pub ? 'Re-publish…' : 'Publish…'}</div>`,
        pub ? `<div class="shl-menu-item" data-a="unpublish">Unpublish</div>` : '',
        `<div class="shl-menu-item" data-a="duplicate">Duplicate share</div>`,
        `<div class="shl-menu-item" data-a="activity">View in Activity</div>`,
        `<div class="shl-menu-sep"></div>`,
        `<div class="shl-menu-item danger" data-a="delete">Delete share…</div>`,
    ].join('');
    menu.style.left = Math.round(rect.right - 190) + 'px';
    menu.style.top = Math.round(rect.bottom + 6) + 'px';
    document.body.appendChild(menu);
    menu.querySelectorAll('.shl-menu-item').forEach(it => it.onclick = e => {
        e.stopPropagation(); _shCloseMenu();
        const a = it.dataset.a;
        if (a === 'publish') sendShareModal(id);
        else if (a === 'unpublish') unpublishShare(id, name);
        else if (a === 'duplicate') showToast('Duplicate share is coming soon', 'error');
        else if (a === 'activity') showSection('activity');
        else if (a === 'delete') deleteShare(id, name);
    });
}
document.addEventListener('click', e => { if (!e.target.closest('.shl-menu') && !e.target.closest('.shl-more')) _shCloseMenu(); });
window.addEventListener('scroll', () => _shCloseMenu(), true);

function _shRenderBulk() {
    const el = document.getElementById('shl-bulkbar');
    if (!el) return;
    const ids = [..._shSel];
    if (!ids.length) { el.innerHTML = ''; return; }
    el.innerHTML = `<div class="shl-bulk">
        <span class="shl-bulk-label">${ids.length} selected</span>
        <div class="shl-spacer"></div>
        <button class="shl-bulk-btn" data-a="republish">Re-publish</button>
        <button class="shl-bulk-btn" data-a="unpublish">Unpublish</button>
        <button class="shl-bulk-btn danger" data-a="delete">Delete…</button>
        <button class="shl-bulk-clear" data-a="clear">Clear</button>
      </div>`;
    el.querySelector('[data-a="clear"]').onclick = () => { _shSel.clear(); renderSharesList(); };
    el.querySelector('[data-a="republish"]').onclick = () => _shBulk('republish');
    el.querySelector('[data-a="unpublish"]').onclick = () => _shBulk('unpublish');
    el.querySelector('[data-a="delete"]').onclick = () => _shBulk('delete');
}
async function _shBulk(action) {
    const ids = [..._shSel];
    if (!ids.length) return;
    if (action === 'delete' && !confirm(`Delete ${ids.length} share(s)? This reaps their hardlink trees and cannot be undone (source files are untouched).`)) return;
    if (action === 'republish' && !confirm(`Re-publish ${ids.length} share(s) for 7 days?`)) return;
    const csrf = getCookie('fex_csrf');
    let ok = 0, fail = 0;
    for (const id of ids) {
        const url = action === 'delete' ? `/action/share/${id}/delete` : action === 'unpublish' ? `/action/share/${id}/unpublish` : `/action/share/${id}/send`;
        const fd = new FormData(); fd.append('csrf_token', csrf);
        if (action === 'republish') { fd.append('link_type', 'https'); fd.append('ttl_h', '168'); }
        try { (await fetch(url, { method: 'POST', body: fd })).ok ? ok++ : fail++; } catch { fail++; }
    }
    _shSel.clear();
    showToast(fail ? `⚠ ${ok} done, ${fail} failed` : `✅ ${ok} share(s) ${action === 'delete' ? 'deleted' : action === 'unpublish' ? 'unpublished' : 're-published'}`, fail ? 'error' : 'success');
    loadShares();
}

// Gated-upload approval queue: recipients' uploads into R/W shares, already AV-scanned in quarantine.
// Approving promotes the file into the share (add-only, uploader-chosen path); rejecting discards it.
// ── Upload approvals (redesign): filters · bulk · channel column · infected-locked ──
let _apFilter = 'pending', _apRows = [];
const _apSel = new Set();
const _AP_CATS = { pending: r => r.status === 'pending', blocked: r => r.status === 'infected' || r.status === 'error', resolved: r => r.status === 'approved' || r.status === 'rejected', all: () => true };

async function loadUploads() {
    const list = document.getElementById('ap-list'); if (!list) return;
    if (!list.querySelector('.ap-row')) list.innerHTML = '<div class="ap-empty"><div class="loader"></div></div>';
    try { _apRows = ((await (await fetch('/api/uploads')).json()).uploads) || []; }
    catch { list.innerHTML = '<div class="ap-empty">Failed to load.</div>'; return; }
    _updateApprovalsBadge(_apRows);
    _apRender();
}

function _apRender() {
    const counts = { pending: _apRows.filter(_AP_CATS.pending).length, blocked: _apRows.filter(_AP_CATS.blocked).length, resolved: _apRows.filter(_AP_CATS.resolved).length, all: _apRows.length };
    const fEl = document.getElementById('ap-filters');
    if (fEl) {
        fEl.innerHTML = [['pending', 'Pending'], ['blocked', 'Blocked'], ['all', 'All'], ['resolved', 'Resolved']].map(([k, l]) => `<button class="${_apFilter === k ? 'on' : ''}" data-f="${k}">${l} <span style="opacity:.55">${counts[k]}</span></button>`).join('');
        fEl.querySelectorAll('button').forEach(b => b.onclick = () => { _apFilter = b.dataset.f; _apSel.clear(); _apRender(); });
    }
    _apRenderBulk();
    const rows = _apRows.filter(_AP_CATS[_apFilter]);
    const list = document.getElementById('ap-list'); if (!list) return;
    if (!rows.length) {
        list.innerHTML = (_apFilter === 'all' || _apFilter === 'pending')
            ? _emptyState({ icon: 'check', tint: 'green', title: 'Queue clear', body: 'Nothing is waiting on review. New contributions appear here after they clear quarantine and the AV scan.' })
            : `<div class="ap-empty">Nothing ${_apFilter} right now.</div>`;
        return;
    }
    const chan = c => ({ portal: 'portal', webdav: 'WebDAV mount', cli: 'CLI' }[c] || (c || '—'));
    const SCAN = { clean: ['rgba(34,197,94,.16)', '#22c55e', '✓ Clean'], infected: ['rgba(239,68,68,.16)', '#ef4444', '🦠 Infected'], scanning: ['rgba(139,144,164,.16)', 'var(--muted)', '⏳ Scanning'], error: ['rgba(245,158,11,.16)', '#f59e0b', '⚠ Scan error'] };
    const scanOf = r => r.status === 'infected' ? 'infected' : (r.status === 'scanning' ? 'scanning' : (r.status === 'error' ? 'error' : 'clean'));
    const STPILL = { pending: ['#f59e0b', 'Pending review'], approved: ['#22c55e', 'Approved'], rejected: ['var(--muted)', 'Rejected'], infected: ['#ef4444', 'Blocked'] };
    list.innerHTML = `<div class="ap-card">
      <div class="ap-head"><span></span><span>File</span><span>Uploaded by</span><span>Share · destination</span><span>Scan</span><span style="text-align:right">Status / actions</span></div>
      ${rows.map(r => {
        const sel = _apSel.has(String(r.id)), infected = r.status === 'infected', pending = r.status === 'pending';
        const [sBg, sFg, sLbl] = SCAN[scanOf(r)], [stFg, stLbl] = STPILL[r.status] || ['var(--muted)', r.status];
        const cb = infected ? '<div style="width:16px;height:16px"></div>' : `<div class="shl-cbox${sel ? ' on' : ''}"><svg width="10" height="10" fill="none" stroke="#fff" viewBox="0 0 24 24"><path d="M5 13l4 4L19 7" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg></div>`;
        const actions = pending
            ? `<button class="ap-approve" data-id="${r.id}">Approve</button><button class="ap-reject" data-id="${r.id}" data-name="${escHtml(r.filename)}">Reject</button>`
            : infected ? `<button class="ap-reject" data-id="${r.id}" data-name="${escHtml(r.filename)}">Dismiss</button>`
            : `<span class="ap-status" style="color:${stFg}">${stLbl}${r.reviewed_by ? ' · ' + escHtml((r.reviewed_by || '').split('@')[0]) : ''}</span>`;
        return `<div class="ap-row" data-id="${r.id}">
          <div class="ap-cb" style="display:flex;align-items:center;justify-content:center${infected ? '' : ';cursor:pointer'}">${cb}</div>
          <div class="ap-file" style="display:flex;align-items:flex-start;gap:10px">${_fileIcon(false)}<div style="min-width:0"><div class="ap-fname">${escHtml(r.filename)}</div><div class="ap-meta">${escHtml(fxFmtSize(r.size_bytes || 0))} · via ${chan(r.channel)} · ${r.created_at ? new Date(r.created_at).toLocaleString() : ''}</div></div></div>
          <div class="ap-by">${escHtml(r.uploaded_by || '—')}</div>
          <div class="ap-share"><div class="ap-sname">${escHtml(r.share_name || '—')}</div><div class="ap-dest">${escHtml(r.file || '')}</div></div>
          <div><span class="ap-scan-pill" style="background:${sBg};color:${sFg}">${sLbl}</span><div class="ap-scan-note">${escHtml(r.scan_engine || 'ClamAV')}</div></div>
          <div class="ap-actions">${actions}</div>
        </div>`;
    }).join('')}</div>`;
    list.querySelectorAll('.ap-row').forEach(row => {
        const id = row.dataset.id, cb = row.querySelector('.ap-cb');
        if (cb && row.querySelector('.shl-cbox')) cb.onclick = () => { _apSel.has(id) ? _apSel.delete(id) : _apSel.add(id); _apRender(); };
    });
    list.querySelectorAll('.ap-approve').forEach(b => b.onclick = () => approveUpload(b.dataset.id));
    list.querySelectorAll('.ap-reject').forEach(b => b.onclick = () => rejectUpload(b.dataset.id, b.dataset.name));
}

function _apRenderBulk() {
    const el = document.getElementById('ap-bulk'); if (!el) return;
    const ids = [..._apSel];
    if (!ids.length) { el.innerHTML = ''; return; }
    el.innerHTML = `<div class="ap-bulk"><span class="shl-bulk-label">${ids.length} selected</span><div class="shl-spacer"></div><button class="shl-bulk-btn" data-a="approve">Approve</button><button class="shl-bulk-btn danger" data-a="reject">Reject</button><button class="shl-bulk-clear" data-a="clear">Clear</button></div>`;
    el.querySelector('[data-a="clear"]').onclick = () => { _apSel.clear(); _apRender(); };
    el.querySelector('[data-a="approve"]').onclick = () => _apBulk('approve');
    el.querySelector('[data-a="reject"]').onclick = () => _apBulk('reject');
}
async function _apBulk(action) {
    const ids = [..._apSel]; if (!ids.length) return;
    if (action === 'reject' && !confirm(`Reject ${ids.length} upload(s)? Their quarantined bytes are discarded.`)) return;
    const csrf = getCookie('fex_csrf'); let ok = 0, fail = 0;
    for (const id of ids) { const fd = new FormData(); fd.append('csrf_token', csrf); try { (await fetch(`/action/upload/${id}/${action}`, { method: 'POST', body: fd })).ok ? ok++ : fail++; } catch { fail++; } }
    _apSel.clear();
    showToast(fail ? `⚠ ${ok} done, ${fail} failed` : `✅ ${ok} upload(s) ${action === 'approve' ? 'approved' : 'rejected'}`, fail ? 'error' : 'success');
    loadUploads();
}

function _updateApprovalsBadge(rows) {
    const badge = document.getElementById('nav-approvals-badge');
    if (!badge) return;
    const n = (rows || []).filter(r => r.status === 'pending').length;
    badge.textContent = n || ''; badge.style.display = n ? '' : 'none';
}

async function approveUpload(id) {
    const fd = new FormData(); fd.append('csrf_token', getCookie('fex_csrf'));
    const res = await fetch('/action/upload/' + id + '/approve', { method: 'POST', body: fd });
    const d = await res.json().catch(() => ({}));
    if (res.ok) { showToast('✅ Approved — file promoted into the share'); loadUploads(); }
    else showToast(d.detail || 'Approve failed', 'error');
}

async function rejectUpload(id, name) {
    if (!confirm(`Reject and discard “${name}”? The uploaded file is deleted and never enters the share.`)) return;
    const fd = new FormData(); fd.append('csrf_token', getCookie('fex_csrf')); fd.append('comment', '');
    const res = await fetch('/action/upload/' + id + '/reject', { method: 'POST', body: fd });
    const d = await res.json().catch(() => ({}));
    if (res.ok) { showToast('Upload rejected'); loadUploads(); }
    else showToast(d.detail || 'Reject failed', 'error');
}

// ── Share change-requests (VCC review queue) ────────────────────────────────
// A 3P asks to create or change a share; the VCC reviews (opens the editor pre-filled),
// applies via the normal tools (ACL pre-check runs), then records approved/denied.
function _shreqSummary(r) {
    const s = r.summary || {}, parts = [];
    if (s.new_share) parts.push('new share');
    if (s.add_files) parts.push(`+ ${s.add_files} file(s)`);
    if (s.remove_files) parts.push(`− ${s.remove_files} file(s)`);
    if (s.add_recipients) parts.push(`+${s.add_recipients} recipient(s)`);
    if (s.rm_recipients) parts.push(`−${s.rm_recipients} recipient(s)`);
    if (s.extend_h) parts.push(`extend ${Math.round(s.extend_h / 24)}d`);
    if (s.enable_uploads) parts.push('enable uploads');
    return parts.join(' · ') || '—';
}

async function loadShareRequests() {
    const el = document.getElementById('shrequests-cards');
    if (!el) return;
    if (!el.querySelector('.req-card')) el.innerHTML = '<div class="req-empty"><div class="loader"></div></div>';
    let data;
    try { data = await (await fetch('/api/share-requests')).json(); }
    catch { el.innerHTML = '<div class="req-empty">Failed to load.</div>'; return; }
    const rows = data.requests || [];
    _updateShreqBadge(rows);
    if (!rows.length) { el.className = ''; el.innerHTML = '<div class="req-empty">No share requests yet — partners will show up here when they ask for one.</div>'; return; }
    const STATUS = { pending: ['rgba(245,158,11,.16)', '#f59e0b', 'PENDING'], approved: ['rgba(34,197,94,.16)', '#22c55e', 'APPROVED'], denied: ['rgba(239,68,68,.16)', '#ef4444', 'DENIED'] };
    const fmtDate = iso => { if (!iso) return '—'; const d = new Date(iso); return isNaN(d) ? '—' : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }); };
    const ageDays = iso => iso ? Math.floor((Date.now() - new Date(iso).getTime()) / 86400000) : 0;
    el.className = 'req-cards';
    el.innerHTML = rows.map((r, i) => {
        const s = r.summary || {}, pending = r.status === 'pending';
        const [stBg, stFg, stLabel] = STATUS[r.status] || ['rgba(255,255,255,.06)', 'var(--muted)', (r.status || '').toUpperCase()];
        const age = ageDays(r.created_at), aged = pending && age >= 3;
        const title = r.target_kind === 'new' ? `New share: ${escHtml(r.target_share_name || '—')}` : `Changes to ${escHtml(r.target_share_name || '—')}`;
        const pills = [];
        if (s.new_share) pills.push(['set', 'new share']);
        if (s.add_files) pills.push(['add', `+ ${s.add_files} file${s.add_files === 1 ? '' : 's'}`]);
        if (s.remove_files) pills.push(['rm', `− ${s.remove_files} file${s.remove_files === 1 ? '' : 's'}`]);
        if (s.add_recipients) pills.push(['add', `+ ${s.add_recipients} recipient${s.add_recipients === 1 ? '' : 's'}`]);
        if (s.rm_recipients) pills.push(['rm', `− ${s.rm_recipients} recipient${s.rm_recipients === 1 ? '' : 's'}`]);
        if (s.extend_h) pills.push(['set', `extend ${Math.round(s.extend_h / 24)}d`]);
        if (s.enable_uploads) pills.push(['set', 'enable uploads']);
        const pillsHtml = pills.map(([c, l]) => `<span class="req-pill ${c}">${l}</span>`).join('') || '<span class="req-pill set">no changes</span>';
        const safeHtml = (pending && s.add_files) ? `<div class="req-safe"><svg width="13" height="13" fill="none" stroke="#22c55e" viewBox="0 0 24 24"><path d="M9 12l2 2 4-4" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="12" r="9" stroke-width="2"/></svg>The requested files are already readable by ${escHtml(r.requester || 'the requester')} — the read pre-check passes by construction.</div>` : '';
        const actions = pending
            ? `<div class="req-actions"><button class="req-review" data-i="${i}">Review…</button><button class="req-deny" data-i="${i}">Deny…</button></div>`
            : `<div class="req-resolved">${r.review_comment ? '“' + escHtml(r.review_comment) + '”' : (r.status === 'approved' ? 'Approved' : 'Denied')}${r.reviewed_by ? '<div style="margin-top:4px;color:#6d7288">by ' + escHtml((r.reviewed_by || '').split('@')[0]) + '</div>' : ''}</div>`;
        return `<div class="req-card${aged ? ' aged' : ''}">
            <div class="req-top">
              <div class="req-main">
                <div class="req-titleline"><span class="req-title">${title}</span><span class="req-badge" style="background:${stBg};color:${stFg}">${stLabel}</span>${aged ? `<span class="req-badge" style="background:rgba(245,158,11,.16);color:#f59e0b">WAITING ${age}d</span>` : ''}</div>
                <div class="req-meta"><strong>${escHtml(r.requester || '—')}</strong> · target <span class="mono">${escHtml(r.target_share_name || '—')}</span> · submitted ${fmtDate(r.created_at)}</div>
                <div class="req-pills">${pillsHtml}</div>
                <div class="req-why">“${escHtml(r.justification || '')}”</div>
              </div>
              ${actions}
            </div>
            ${safeHtml}
          </div>`;
    }).join('');
    el.querySelectorAll('.req-review').forEach(b => b.onclick = () => reviewShareRequest(rows[+b.dataset.i]));
    el.querySelectorAll('.req-deny').forEach(b => b.onclick = () => resolveShareRequest(rows[+b.dataset.i].id, 'denied'));
}

function _updateShreqBadge(rows) {
    const badge = document.getElementById('nav-shrequests-badge');
    if (!badge) return;
    const n = (rows || []).filter(r => r.status === 'pending').length;
    badge.textContent = n || ''; badge.style.display = n ? '' : 'none';
}

function reviewShareRequest(r) {
    const p = r.payload || {};
    const prefill = {
        add_files: p.add_files, remove_files: p.remove_files, recipients: p.recipients,
        extend: p.extend, enable_uploads: p.enable_uploads, new_share: p.new_share,
        request: {
            id: r.id, requester: r.requester, justification: r.justification,
            extend_h: (p.extend || {}).ttl_h, enable_uploads: p.enable_uploads,
        },
    };
    if (r.target_kind === 'new') openNewShareModal(prefill);
    else openShareEditModal(r.target_share_id, r.target_share_name, prefill);
}

async function resolveShareRequest(id, outcome) {
    let comment = '';
    if (outcome === 'denied') { const c = prompt('Reason for denying (optional):'); if (c === null) return; comment = c; }
    else if (!confirm('Mark this request approved?\n\nDo this once you have applied the changes in the editor.')) return;
    const fd = new FormData(); fd.append('outcome', outcome); fd.append('comment', comment); fd.append('csrf_token', getCookie('fex_csrf'));
    const res = await fetch(`/action/share-request/${id}/resolve`, { method: 'POST', body: fd });
    const d = await res.json().catch(() => ({}));
    if (res.ok) { showToast(outcome === 'approved' ? '✅ Request approved' : 'Request denied'); loadShareRequests(); }
    else showToast(d.detail || 'Failed', 'error');
}

function _nsModal(html, maxw = '520px') {
    const m = document.createElement('div');
    m.className = 'modal-overlay';
    m.innerHTML = `<div class="modal-content glass" style="max-width:${maxw}">${html}</div>`;
    document.body.appendChild(m);
    const close = () => m.remove();
    m.addEventListener('click', e => { if (e.target === m) close(); });
    m.querySelectorAll('.modal-close, .modal-close-btn').forEach(b => b.onclick = close);
    return { m, close };
}

// One-time CSS for the searchable directory picker (a chips box + a filtered dropdown of real
// SSSD/NSS principals). Uses the existing chip styles; only the dropdown needs new rules.
function _ensureDirPickerCss() {
    if (document.getElementById('dir-picker-css')) return;
    const s = document.createElement('style'); s.id = 'dir-picker-css';
    s.textContent = `
      .dir-wrap{position:relative}
      .dir-drop{position:absolute;left:0;right:0;top:calc(100% + 4px);max-height:200px;overflow:auto;
        border:1px solid var(--border);border-radius:8px;background:var(--surface2);
        box-shadow:0 10px 28px rgba(0,0,0,.35);z-index:30;display:none}
      .dir-opt{display:flex;align-items:center;gap:8px;width:100%;text-align:left;background:none;
        border:0;border-bottom:1px solid var(--border);color:var(--text);padding:8px 11px;
        font-size:13px;cursor:pointer}
      .dir-opt:last-child{border-bottom:0}
      .dir-opt:hover,.dir-opt.active{background:var(--surface)}
      .dir-opt .dir-id{margin-left:auto;font-size:11px;color:var(--muted);font-variant-numeric:tabular-nums}
      .dir-opt .chip-ic{opacity:.75}
      .dir-empty{padding:8px 11px;font-size:12px;color:var(--muted)}`;
    document.head.appendChild(s);
}

// Design system for the Share create/edit modals — calm, spacious, dark. One place, class-based
// (no more inline-border soup), so the two modals stay consistent.
function _ensureShareCss() {
    _ensureDirPickerCss();  // the sh-* chrome now ships in shared.css (loaded via <link>)
}

// Recipient picker: TWO rows (People, Groups), each an Available↔Selected two-pane; click a row to move
// it across. Consistent with the content shuttle. Returns {users(), groups(), preset(users, groups)}.
function initDirShuttle(mountId, opts) {
    _ensureShareCss();
    const mount = document.getElementById(mountId);
    if (!mount) return null;
    const pools = {
        user:  ((opts && opts.users)  || []).map(o => (typeof o === 'string' ? o : o.name).toLowerCase()),
        group: ((opts && opts.groups) || []).map(o => (typeof o === 'string' ? o : o.name)),
    };
    const sel  = { user: new Set(), group: new Set() };
    const groupMembers = (opts && opts.group_members) || {};   // group name -> [member usernames]
    // groupsOnly: render just the Groups row (used by the Organisations editor).
    const kinds = (opts && opts.groupsOnly) ? ['group'] : ['user', 'group'];
    const hasUser = kinds.includes('user');
    const icon = k => k === 'user'
        ? `<svg width="13" height="13" fill="none" stroke="#4f8ef7" viewBox="0 0 24 24" style="flex:none"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`
        : `<svg width="13" height="13" fill="none" stroke="#f59e0b" viewBox="0 0 24 24" style="flex:none"><path d="M17 21v-2a4 4 0 0 0-3-3.87M9 21v-2a4 4 0 0 1 3-3.87M9 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6M17 11a3 3 0 1 0 0-6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    const memCount = (k, n) => k === 'group' ? `<span class="sh-crumb" style="flex:none">${(groupMembers[n] || []).length} members</span>` : '';
    const noun = k => k === 'user' ? 'people' : 'groups';
    mount.innerHTML = kinds.map(k => `
      <div class="sh-shut-grp">
        <div class="sh-lab">${k === 'user' ? 'People' : 'Groups'}</div>
        <div class="sh-shut">
          <div class="sh-pane">
            <input class="sh-shut-search" data-k="${k}" placeholder="${k === 'user' ? 'Search directory' : 'Search groups'}…"/>
            <div class="sh-pane-body" data-side="avail" data-k="${k}"></div></div>
          <div class="sh-pane"><div class="sh-pane-hd"><b>Selected</b> <span class="sh-crumb" data-count data-k="${k}"></span></div>
            <div class="sh-pane-body" data-side="sel" data-k="${k}"></div></div>
        </div></div>`).join('');
    function renderKind(k) {
        const q       = (mount.querySelector(`.sh-shut-search[data-k="${k}"]`).value || '').trim().toLowerCase();
        const availEl = mount.querySelector(`[data-side="avail"][data-k="${k}"]`);
        const selEl   = mount.querySelector(`[data-side="sel"][data-k="${k}"]`);
        const cntEl   = mount.querySelector(`[data-count][data-k="${k}"]`);
        // People already pulled in by a selected group (shown grayed + unselectable so you can see
        // who a group covers). username -> the group that brought them in.
        const covered = new Map();
        if (k === 'user') [...sel.group].sort().forEach(g => (groupMembers[g] || []).forEach(u => { if (!covered.has(u)) covered.set(u, g); }));
        const avail   = pools[k].filter(n => !sel[k].has(n) && (!q || n.includes(q))).slice(0, 300);
        availEl.innerHTML = avail.length
            ? avail.map(n => `<div class="sh-row sh-shut-row" data-n="${escHtml(n)}">${icon(k)}<span class="sh-nm">${escHtml(n)}${covered.has(n) ? ` <span style="font-size:10px;color:var(--muted)">(in ${escHtml(covered.get(n))})</span>` : ''}</span>${memCount(k, n)}<span class="sh-mv">＋</span></div>`).join('')
            : '<div class="sh-empty">No match.</div>';
        availEl.querySelectorAll('.sh-shut-row').forEach(r => r.onclick = () => { sel[k].add(r.dataset.n); renderKind(k); if (k === 'group' && hasUser) renderKind('user'); });
        const chosen = [...sel[k]];
        const implied = k === 'user' ? [...covered.entries()].filter(([u]) => !sel.user.has(u)).sort((a, b) => a[0].localeCompare(b[0])) : [];
        let selHtml = chosen.map(n => `<div class="sh-row sh-shut-row" data-n="${escHtml(n)}">${icon(k)}<span class="sh-nm">${escHtml(n)}</span>${memCount(k, n)}<span class="sh-mv" style="color:var(--danger)">×</span></div>`).join('');
        selHtml += implied.map(([u, g]) => `<div class="sh-row" title="Included because you selected the group “${escHtml(g)}”" style="opacity:.5;cursor:default">${icon('user')}<span class="sh-nm">${escHtml(u)}</span><span class="sh-mv" style="font-size:10px;color:var(--muted)">via ${escHtml(g)}</span></div>`).join('');
        selEl.innerHTML = (chosen.length || implied.length) ? selHtml : '<div class="sh-empty">None yet.</div>';
        selEl.querySelectorAll('.sh-shut-row[data-n]').forEach(r => r.onclick = () => { sel[k].delete(r.dataset.n); renderKind(k); if (k === 'group' && hasUser) renderKind('user'); });
        cntEl.textContent = (k === 'user' && implied.length)
            ? `${chosen.length} + ${implied.length} via groups`
            : (chosen.length ? String(chosen.length) : '');
    }
    mount.querySelectorAll('.sh-shut-search').forEach(s => s.addEventListener('input', () => renderKind(s.dataset.k)));
    kinds.forEach(renderKind);
    return {
        users:  () => [...sel.user],
        groups: () => [...sel.group],
        preset: (u, g) => { (u || []).forEach(n => sel.user.add((n || '').toLowerCase())); (g || []).forEach(n => sel.group.add(n)); renderKind('user'); renderKind('group'); },
    };
}

// Organisation multi-select for the share editor. Shares now target ORGANISATIONS, not raw
// users/groups — an org's member groups are what actually get ACL'd (resolved server-side, so the
// same org can be re-edited later to grow/shrink every share targeting it). Returns
// {selected() -> [ids], count(), preset(ids), onChange(fn)}.
function initOrgSelect(mountId, orgs, presetIds) {
    _ensureShareCss();
    const mount = document.getElementById(mountId);
    if (!mount) return null;
    const sel = new Set((presetIds || []).map(Number));
    const all = (orgs || []).slice().sort((a, b) => a.name.localeCompare(b.name));
    let onChange = null;
    mount.innerHTML = `<div class="sh-shut-grp">
        <div class="sh-lab">Organisations <span class="sh-crumb" data-count></span></div>
        <input class="sh-shut-search" placeholder="Search organisations…"/>
        <div class="sh-pane-body" data-side="orglist" style="max-height:340px;margin-top:8px"></div></div>`;
    function render() {
        const q = (mount.querySelector('.sh-shut-search').value || '').trim().toLowerCase();
        const list = mount.querySelector('[data-side="orglist"]');
        const shown = all.filter(o => !q || o.name.toLowerCase().includes(q)
            || (o.groups || []).some(g => g.toLowerCase().includes(q)));
        list.innerHTML = shown.length ? shown.map(o => {
            const on = sel.has(Number(o.id));
            const chips = (o.groups || []).length
                ? (o.groups || []).map(g => `<span class="sh-crumb" style="flex:none">${escHtml(g)}</span>`).join('')
                : '<span class="sh-crumb" style="flex:none;color:var(--danger)">no groups yet</span>';
            return `<div class="sh-row sh-shut-row" data-id="${o.id}" style="align-items:flex-start;gap:10px;padding:9px 11px${on ? ';border-color:var(--accent);background:rgba(79,142,247,.08)' : ''}">
                <span style="flex:none;margin-top:1px;width:16px;height:16px;border-radius:5px;border:1.5px solid ${on ? 'var(--accent)' : 'var(--border)'};display:flex;align-items:center;justify-content:center;color:#fff;font-size:11px;line-height:1;background:${on ? 'var(--accent)' : 'transparent'}">${on ? '✓' : ''}</span>
                <div style="flex:1;min-width:0">
                    <div style="font-weight:600;font-size:13px">${escHtml(o.name)}</div>
                    <div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:5px">${chips}</div>
                </div></div>`;
        }).join('') : '<div class="sh-empty">No organisations. Create one in the Organisations menu.</div>';
        list.querySelectorAll('.sh-shut-row').forEach(r => r.onclick = () => {
            const id = Number(r.dataset.id);
            sel.has(id) ? sel.delete(id) : sel.add(id);
            render(); if (onChange) onChange();
        });
        const cnt = mount.querySelector('[data-count]');
        cnt.textContent = sel.size ? String(sel.size) : '';
    }
    mount.querySelector('.sh-shut-search').addEventListener('input', render);
    render();
    return {
        selected: () => [...sel],
        count: () => sel.size,
        preset: (ids) => { (ids || []).forEach(i => sel.add(Number(i))); render(); },
        onChange: (fn) => { onChange = fn; },
    };
}

// A small custom choice dialog (browser confirm() only does OK/Cancel). `buttons` = [{key,label,cls}];
// resolves to the chosen key (or null if dismissed). bodyHtml is trusted caller-built markup.
function _shChoose(title, bodyHtml, buttons) {
    _ensureShareCss();
    return new Promise(resolve => {
        const ov = document.createElement('div');
        ov.className = 'modal-overlay';
        ov.innerHTML = `<div class="modal-content glass sh" style="max-width:540px">
            <div class="sh-hd"><h3>${escHtml(title)}</h3></div>
            <div class="sh-body" style="padding-top:4px"><div class="sh-note" style="font-size:13px;line-height:1.6">${bodyHtml}</div></div>
            <div class="sh-foot" style="justify-content:flex-end;gap:10px">${
                buttons.map(b => `<button class="btn ${b.cls || 'btn-secondary'}" data-k="${escHtml(b.key)}">${b.label}</button>`).join('')}</div></div>`;
        document.body.appendChild(ov);
        const done = k => { ov.remove(); resolve(k); };
        ov.querySelectorAll('button[data-k]').forEach(b => b.onclick = () => done(b.dataset.k));
        ov.addEventListener('click', e => { if (e.target === ov) done(null); });
    });
}

// The Amt-02 override dialog (prototype §1.5): amber icon badge, per-file cards, a red callout, and
// the Cancel — Add readable only — Share anyway button order. Resolves 'cancel' | 'readable' | 'force'.
function _shOverrideDialog(un) {
    _ensureShareCss();
    return new Promise(resolve => {
        const ov = document.createElement('div');
        ov.className = 'modal-overlay';
        const rows = un.slice(0, 12).map(x => `<div style="background:#191d29;border:1px solid var(--border);border-radius:9px;padding:10px 13px;display:flex;align-items:center;gap:10px">
            ${_fileIcon(false)}<span style="flex:1;min-width:0;font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(x.rel || x.src)}</span>
            <span style="flex:none;font-size:11.5px;color:#ec8a8a">not readable by ${escHtml((x.blocked_for || []).join(', '))}</span></div>`).join('');
        ov.innerHTML = `<div class="modal-content sh" style="max-width:620px">
          <div class="sh-hd"><div style="display:flex;gap:12px;align-items:flex-start">
            <div style="width:34px;height:34px;flex:none;border-radius:9px;background:rgba(245,158,11,.14);color:#f59e0b;display:flex;align-items:center;justify-content:center"><svg width="18" height="18" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M12 9v4M12 17h.01M10.3 3.9L2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
            <div><h3 style="font-size:17px">Some files aren't readable by every recipient</h3><div class="sh-sub" style="font-family:inherit;color:var(--muted)">Checked at the source path, opened as each recipient. The kernel's verdict, not ours.</div></div></div>
            <button class="sh-x" data-k="cancel">&times;</button></div>
          <div class="sh-body" style="gap:12px">
            <div style="display:flex;flex-direction:column;gap:8px">${rows}${un.length > 12 ? `<div style="font-size:12px;color:var(--muted)">…and ${un.length - 12} more</div>` : ''}</div>
            <div style="background:rgba(239,68,68,.06);border:1px solid rgba(239,68,68,.25);border-radius:11px;padding:13px 15px;font-size:12.5px;color:#b9bed0;line-height:1.6"><strong style="color:#e8eaf0">Share anyway</strong> extends the share's directory ACL so each recipient can traverse to these files — granting access they don't currently have. It never touches the files' own permissions, so a file blocked by its own mode/ACL is linked and flagged <strong style="color:#ef4444">⚠ granted</strong> but still won't open. Overrides are <strong>VCC-only</strong>, flag every file, and write the paths and your identity to the audit log.</div>
          </div>
          <div class="sh-foot">
            <button data-k="cancel" style="background:none;border:0;color:var(--muted);font-size:13px;cursor:pointer;padding:9px 4px">Cancel</button>
            <div style="flex:1"></div>
            <button class="btn btn-primary" data-k="readable">Add readable only</button>
            <button data-k="force" style="background:transparent;border:1px solid rgba(239,68,68,.5);color:#ef4444;border-radius:8px;padding:9px 16px;font-size:13px;font-weight:600;cursor:pointer">Share anyway — grants access</button>
          </div></div>`;
        document.body.appendChild(ov);
        const done = k => { ov.remove(); resolve(k); };
        ov.querySelectorAll('[data-k]').forEach(b => b.onclick = () => done(b.dataset.k));
        ov.addEventListener('click', e => { if (e.target === ov) done('cancel'); });
    });
}

// Searchable multi-select over a PRE-LOADED list of directory principals. `options` = [{name,id}]
// (id = uid/gid, shown as a hint). Type to filter, click / Enter to add a chip; unknown names can
// still be typed in (safety net) but the point is picking real SSSD entries. Writes CSV to #hiddenId.
function initDirPicker(boxId, hiddenId, kind, options) {
    _ensureDirPickerCss();
    const box = document.getElementById(boxId);
    const hidden = document.getElementById(hiddenId);
    if (!box || !hidden) return null;
    box.classList.add('chip-input');
    const icon = kind === 'user' ? '\u{1F464}' : '\u{1F465}';
    const opts = (options || []).map(o => typeof o === 'string' ? { name: o, id: null } : o);
    const values = [];
    const norm = v => { v = (v || '').trim().toLowerCase(); return kind === 'user' ? v.split('@')[0].trim() : v; };
    const sync = () => { hidden.value = values.join(','); };

    const wrap = document.createElement('div'); wrap.className = 'dir-wrap';
    box.parentNode.insertBefore(wrap, box); wrap.appendChild(box);
    const field = document.createElement('input');
    field.type = 'text'; field.className = 'chip-field';
    ['autocomplete=off', 'data-lpignore=true', 'data-1p-ignore=true', 'data-bwignore=true', 'data-form-type=other']
        .forEach(a => { const [k, v] = a.split('='); field.setAttribute(k, v); });
    field.placeholder = kind === 'user' ? 'Search people…' : 'Search groups…';
    box.appendChild(field);
    const drop = document.createElement('div'); drop.className = 'dir-drop'; wrap.appendChild(drop);

    function renderChips() {
        box.querySelectorAll('.chip').forEach(c => c.remove());
        values.forEach((v, i) => {
            const chip = document.createElement('span');
            chip.className = 'chip' + (kind === 'group' ? ' chip-group' : '');
            chip.innerHTML = `<span class="chip-ic">${icon}</span>${escHtml(v)}<button type="button" class="chip-x" aria-label="Remove ${escHtml(v)}">×</button>`;
            chip.querySelector('.chip-x').onclick = e => { e.stopPropagation(); values.splice(i, 1); renderChips(); renderDrop(); };
            box.insertBefore(chip, field);
        });
        sync();
    }
    function add(v) { const n = norm(v); if (n && !values.includes(n)) { values.push(n); renderChips(); } field.value = ''; renderDrop(); }
    function renderDrop() {
        if (document.activeElement !== field) { drop.style.display = 'none'; return; }   // only while focused
        const q = norm(field.value);
        const avail = opts.filter(o => !values.includes(o.name) && (!q || o.name.includes(q))).slice(0, 60);
        if (!q && !avail.length) { drop.style.display = 'none'; return; }
        drop.style.display = 'block';
        drop.innerHTML = avail.length
            ? avail.map(o => `<button type="button" class="dir-opt" data-v="${escHtml(o.name)}"><span class="chip-ic">${icon}</span>${escHtml(o.name)}${o.id != null ? `<span class="dir-id">${kind === 'user' ? 'uid' : 'gid'} ${o.id}</span>` : ''}</button>`).join('')
            : `<div class="dir-empty">No match${q ? ` — press Enter to add “${escHtml(q)}”` : ''}</div>`;
        drop.querySelectorAll('.dir-opt').forEach(b => b.onmousedown = e => { e.preventDefault(); add(b.dataset.v); field.focus(); });
    }
    field.addEventListener('input', renderDrop);
    field.addEventListener('focus', () => { box.classList.add('focused'); renderDrop(); });
    field.addEventListener('blur', () => { box.classList.remove('focused'); setTimeout(() => drop.style.display = 'none', 120); });
    field.addEventListener('keydown', e => {
        if (e.key === 'Enter') { e.preventDefault(); const first = drop.querySelector('.dir-opt'); if (first) add(first.dataset.v); else if (field.value.trim()) add(field.value); }
        else if (e.key === ',' && field.value.trim()) { e.preventDefault(); add(field.value); }
        else if (e.key === 'Backspace' && !field.value && values.length) { values.pop(); renderChips(); renderDrop(); }
        else if (e.key === 'Escape') { drop.style.display = 'none'; }
    });
    box.addEventListener('click', () => field.focus());
    // `add`/`preset` let a caller seed existing chips (e.g. an edit modal); `values` is the live array.
    return {
        clear: () => { values.length = 0; renderChips(); },
        add,
        preset: (arr) => { (arr || []).forEach(v => add(v)); },
        values,
    };
}

// Cache of the last-loaded shares list (so the edit modal can read a share's current
// WebDAV auth mode without a refetch).
let _sharesCache = [];
let _orgNames = {};   // org id -> name, for share-list recipient chips

// Per-share WebDAV auth choices. Native mounts (Finder/Explorer) can't do OAuth2, so a
// share picks how recipients authenticate: their directory password (SSSD), or a random
// app-password we issue — one shared for the whole share, or one per recipient.
// Auth modes are rendered as radio CARDS: [value, title, consequence-line]. The consequence spells out
// what the choice means for the recipient, so a curator doesn't have to know the auth model in advance.
const _WDAV_OPTS = [
    ['sssd',                       'Directory sign-in',                    'Recipients mount with their own AD/LDAP password — nothing to hand out.'],
    ['app_password:shared',        'TransferHUB password · shared',        'One secret for the whole share — every recipient can reveal it.'],
    ['app_password:per_recipient', 'TransferHUB password · per recipient',  'Each recipient generates their own from their portal — revocable one at a time.'],
    ['off',                        'Off',                                   'No WebDAV mount for this share.'],
];
// Direct HTTPS download auth — configured INDEPENDENTLY of WebDAV. 'off' = browser portal only (default).
const _HTTPS_OPTS = [
    ['off',                        'Off',                                   'Browser portal download only — no curl / wget / rclone.'],
    ['sssd',                       'Directory sign-in',                    'Scripts authenticate with the recipient’s AD/LDAP password.'],
    ['app_password:shared',        'TransferHUB password · shared',        'One secret for CLI downloads — every recipient can reveal it.'],
    ['app_password:per_recipient', 'TransferHUB password · per recipient',  'Each recipient generates their own — revocable one at a time.'],
];
// SFTP / SCP / rsync (SSH) is a connection like WebDAV/HTTPS, but only Off / Directory sign-in for
// now (no app-password over SSH yet). Rendered as the same radio cards for a consistent layout.
const _SFTP_OPTS = [
    ['off',                        'Off',                                   'No SFTP / SCP / rsync access for this share.'],
    ['sssd',                       'Directory sign-in',                    'Recipients pull it over SSH with their AD/LDAP password. Download-only.'],
];
// Deployment capabilities from /api/files (cached at init). app_passwords_enabled=false hides the
// TransferHUB (app-password) auth modes — a per-deployment flag, like share requests.
let _caps = {};
function _appPwEnabled() { return _caps.app_passwords_enabled !== false; }
function _authCardsHtml(name, opts, current) {
    return `<div class="auth-cards" data-name="${name}">` + opts.map(([v, t, c]) =>
        `<label class="auth-card${v === current ? ' on' : ''}">
           <input type="radio" name="${name}" value="${v}"${v === current ? ' checked' : ''}/>
           <span class="auth-card-r" aria-hidden="true"></span>
           <span class="auth-card-b"><span class="auth-card-t">${escHtml(t)}</span><span class="auth-card-c">${escHtml(c)}</span></span>
         </label>`).join('') + `</div>`;
}
// Drop the app-password options when the deployment flag is off — but always keep whatever is
// CURRENTLY selected, so editing an existing app-password share still shows its mode.
function _authOpts(opts, current) {
    return _appPwEnabled() ? opts
        : opts.filter(o => !o[0].startsWith('app_password') || o[0] === current);
}
function _wdavSelectHtml(id, current = 'sssd') { return _authCardsHtml(id, _authOpts(_WDAV_OPTS, current), current); }
function _httpsSelectHtml(id, current = 'off') { return _authCardsHtml(id, _authOpts(_HTTPS_OPTS, current), current); }
function _sftpSelectHtml(id, current = 'off') { return _authCardsHtml(id, _SFTP_OPTS, current); }
function _parseWdav(val) {
    const [mode, scope] = (val || 'sssd').split(':');
    return { mode: mode || 'sssd', scope: scope || '' };
}
function _wdavCurrentValue(mode, scope) {
    if (mode === 'app_password') return `app_password:${scope || 'shared'}`;
    return mode || 'sssd';   // 'sssd' or 'off'
}
function _httpsCurrentValue(mode, scope) {
    if (mode === 'app_password') return `app_password:${scope || 'shared'}`;
    return mode || 'off';
}
// Radio-card group accessors (replace the old <select>.value / .onchange interface).
function _authGet(root, name) {
    const el = root.querySelector(`.auth-cards[data-name="${name}"] input:checked`);
    return el ? el.value : '';
}
function _authSet(root, name, value) {
    root.querySelectorAll(`.auth-cards[data-name="${name}"] .auth-card`).forEach(card => {
        const on = card.querySelector('input').value === value;
        card.querySelector('input').checked = on; card.classList.toggle('on', on);
    });
}
function _authWire(root, name, cb) {
    const box = root.querySelector(`.auth-cards[data-name="${name}"]`);
    if (!box) return;
    box.addEventListener('change', () => {
        box.querySelectorAll('.auth-card').forEach(c => c.classList.toggle('on', c.querySelector('input').checked));
        cb && cb();
    });
}
// Segmented control (buttons with data-v; selected value on the container's data-v).
function _segWire(el, cb) {
    if (!el) return;
    el.querySelectorAll('button').forEach(btn => btn.onclick = () => {
        el.dataset.v = btn.dataset.v;
        el.querySelectorAll('button').forEach(b => b.classList.toggle('on', b === btn));
        cb && cb();
    });
}
function _segSet(el, v) {
    if (!el) return;
    el.dataset.v = v;
    el.querySelectorAll('button').forEach(b => b.classList.toggle('on', b.dataset.v === v));
}

// One-time secret reveal with a copy button — the plaintext is never recoverable after this.
function _showSecretOnce(secret, opts = {}) {
    _ensureShareCss();
    const { title = 'WebDAV password', note = '', user = '' } = opts;
    return new Promise(resolve => {
        const ov = document.createElement('div');
        ov.className = 'modal-overlay';
        ov.innerHTML = `<div class="modal-content glass sh" style="max-width:520px">
          <div class="sh-hd"><h3>🔑 ${escHtml(title)}</h3></div>
          <div class="sh-body" style="padding-top:4px">
            <div class="sh-note" style="font-size:13px;line-height:1.6">
              ${note ? escHtml(note) + ' ' : ''}Recipients can reveal it themselves in their Connect dialog — you don't have to hand it around. Only you can rotate it later, from the Authentication tab.</div>
            ${user ? `<div style="margin-top:12px"><label class="sh-lab">Username (their directory login)</label>
              <input class="sh-inp" readonly value="${escHtml(user)}"/></div>` : ''}
            <div style="margin-top:12px"><label class="sh-lab">Shared password</label>
              <div style="display:flex;gap:8px">
                <input id="sec-val" class="sh-inp" readonly value="${escHtml(secret)}" style="font-family:monospace"/>
                <button class="btn btn-secondary" id="sec-copy">Copy</button></div></div>
          </div>
          <div class="sh-foot" style="justify-content:flex-end"><button class="btn btn-primary" id="sec-done">Done</button></div></div>`;
        document.body.appendChild(ov);
        ov.querySelector('#sec-copy').onclick = () => {
            const inp = ov.querySelector('#sec-val'); inp.select();
            try { navigator.clipboard.writeText(secret); } catch { document.execCommand('copy'); }
            ov.querySelector('#sec-copy').textContent = 'Copied ✓';
        };
        ov.querySelector('#sec-done').onclick = () => { ov.remove(); resolve(); };
    });
}

async function openNewShareModal(prefill) {
    _ensureShareCss();
    const { m, close } = _nsModal(`
        <div class="sh-hd">
          <div><h3>New share</h3>
            <div class="sh-sub">A curated set of files, shared with people or partner groups.</div></div>
          <button class="sh-x modal-close" aria-label="Close">&times;</button></div>
        <div class="sh-body">
            <div style="display:flex;gap:12px;flex-wrap:wrap">
              <div style="flex:1;min-width:200px"><label class="sh-lab">Share name</label>
                <input id="nsn-name" class="sh-inp" placeholder="e.g. Q3 results for Acme"/></div>
              <div style="flex:1;min-width:160px"><label class="sh-lab">Location</label>
                <select id="nsn-vol" class="sh-inp"><option value="">Loading…</option></select></div>
            </div>
            <div id="nsn-path" class="sh-loc" style="margin-top:-4px"></div>
            <div class="sh-tabs">
              <button class="sh-tab active" data-tab="recip">Recipients<span class="sh-tab-b" id="nsn-recip-count"></span></button>
              <button class="sh-tab" data-tab="auth">Settings</button>
            </div>
            <div class="sh-tabpanel" data-panel="recip">
                <div id="nsn-recip"></div></div>
            <div class="sh-tabpanel" data-panel="auth" hidden>
                <div class="sh-note" style="margin-bottom:14px">The browser portal always uses single sign-on. These settings only change how a recipient proves who they are from a <b style="color:#b9bed0;font-weight:600">mount</b> or the <b style="color:#b9bed0;font-weight:600">command line</b> — the login is always their directory username.</div>
                <div class="sh-lab" style="margin-bottom:6px">Connections — how recipients reach the share outside the browser</div>
                <div class="auth-cols">
                  <div class="auth-box">
                    <div class="auth-box-hd"><svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24"><rect x="4" y="10" width="16" height="10" rx="2" stroke-width="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke-width="2"/></svg> WebDAV (mount)</div>
                    ${_wdavSelectHtml('nsn-wdav')}
                  </div>
                  <div class="auth-box">
                    <div class="auth-box-hd"><svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18a15 15 0 0 1 0-18" stroke-width="2"/></svg> HTTPS download (CLI)</div>
                    ${_httpsSelectHtml('nsn-https')}
                  </div>
                  <div class="auth-box">
                    <div class="auth-box-hd"><svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24"><path d="M4 17l6-6-6-6M12 19h8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg> SFTP / SCP / rsync</div>
                    ${_sftpSelectHtml('nsn-sftp')}
                  </div>
                </div>
                <div id="nsn-auth-warn" class="auth-warn" style="display:none;margin-top:14px">
                  <svg width="16" height="16" fill="none" stroke="#f59e0b" viewBox="0 0 24 24" style="flex:none;margin-top:1px"><path d="M12 9v4M12 17h.01M10.3 3.9L2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
                  <div><b>Portal-only share.</b> Every connection is off, so recipients can browse and download in the web portal but cannot mount the share, pull it with <code style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#e8eaf0">curl</code>, or use SFTP.</div>
                </div>
                <div class="auth-box" style="margin-top:14px">
                  <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap">
                    <b style="font-size:13px;font-weight:650">Uploads</b>
                    <div class="sh-seg" id="nsn-access" data-v="ro">
                        <button type="button" data-v="ro" class="on">Read-only</button>
                        <button type="button" data-v="rw">Read-write</button>
                    </div>
                    <div style="flex:1;min-width:220px;font-size:11.5px;color:var(--muted);line-height:1.5">Recipients can contribute files into the share's <b style="color:#b9bed0;font-weight:600">incoming/</b> folder (the only writable spot). Every upload is quarantined off the share, AV-scanned, and held until an internal reviewer approves it. Add-only — a colliding name is refused, never overwritten.</div>
                  </div>
                </div></div>
            <div id="nsn-err" class="sh-msg" style="color:var(--danger);display:none"></div>
        </div>
        <div class="sh-foot" style="justify-content:flex-end">
            <button class="btn btn-secondary modal-close-btn">Cancel</button>
            <button class="btn btn-primary" id="nsn-submit">Create share</button>
        </div>`, '820px');
    m.querySelector('.modal-content')?.classList.add('sh');
    m.querySelectorAll('.sh-tab').forEach(t => t.onclick = () => {
        m.querySelectorAll('.sh-tab').forEach(x => x.classList.toggle('active', x === t));
        m.querySelectorAll('.sh-tabpanel').forEach(p => p.hidden = p.dataset.panel !== t.dataset.tab);
    });

    // Recipients are ORGANISATIONS — pick from the ones a curator has defined (their member groups are
    // what actually gets ACL'd, resolved server-side).
    let orgs = [];
    try { const r = await fetch('/api/orgs'); if (r.ok) orgs = (await r.json()).orgs || []; } catch {}
    const recip = initOrgSelect('nsn-recip', orgs, []);
    const nsnCount = () => { const b = m.querySelector('#nsn-recip-count');
        const n = recip ? recip.count() : 0;
        b.textContent = n || ''; b.style.display = n ? '' : 'none'; };
    recip && recip.onChange(nsnCount);
    nsnCount();

    // Pre-fill from a 3P new-share request: name + recipients (+ read-write); files are staged into
    // the editor that opens right after creation (the create step itself doesn't add files).
    if (prefill) {
        if (prefill.new_share && prefill.new_share.name) m.querySelector('#nsn-name').value = prefill.new_share.name;
        // Recipients now come from Organisations, which don't map from a request's raw groups — the
        // curator picks the target org(s) below. (New-share requests are a legacy/optional path.)
        if (prefill.enable_uploads) _segSet(m.querySelector('#nsn-access'), 'rw');
        const req = prefill.request, files = prefill.add_files || [];
        if (req) {
            const b = document.createElement('div');
            b.style.cssText = 'margin:0 0 4px;padding:11px 13px;border:1px solid var(--accent);border-radius:10px;background:rgba(79,142,247,.08);font-size:12.5px;color:var(--text)';
            const flist = files.length ? `<div style="margin-top:6px;color:var(--muted)">Requested files (staged into the editor after you create): ${files.map(f => escHtml(f.name)).join(', ')}</div>` : '';
            b.innerHTML = `New-share request from <b>${escHtml(req.requester || '')}</b> — name and recipients are pre-filled. Create it, then Apply the staged files and approve.`
                + `<div style="color:var(--muted);margin-top:4px">“${escHtml(req.justification || '')}”</div>` + flist
                + `<div style="margin-top:8px"><button type="button" class="btn btn-sm btn-danger" id="nsn-req-deny">Deny request…</button></div>`;
            m.querySelector('.sh-body').prepend(b);
            b.querySelector('#nsn-req-deny').onclick = () => resolveShareRequest(req.id, 'denied');
        }
    }
    // Warn when both non-browser channels are Off (portal-only share).
    const nsnAuthWarn = () => {
        const allOff = _parseWdav(_authGet(m, 'nsn-wdav')).mode === 'off'
                    && _parseWdav(_authGet(m, 'nsn-https')).mode === 'off'
                    && _authGet(m, 'nsn-sftp') === 'off';
        m.querySelector('#nsn-auth-warn').style.display = allOff ? 'flex' : 'none';
    };
    _authWire(m, 'nsn-wdav', nsnAuthWarn);
    _authWire(m, 'nsn-https', nsnAuthWarn);
    _authWire(m, 'nsn-sftp', nsnAuthWarn);
    _segWire(m.querySelector('#nsn-access'));
    nsnAuthWarn();

    const volSel = m.querySelector('#nsn-vol');
    const pathBox = m.querySelector('#nsn-path');
    const updatePath = () => {
        const base = (volSel.value || '').replace(/\/+$/, '');
        pathBox.textContent = base ? `${base}/txhub_shares/  — a folder named after the share is created here` : '(default Lustre volume)';
    };
    try {
        const v = await (await fetch('/api/lustre-volumes')).json();
        const vols = v.volumes || [];
        volSel.innerHTML = vols.length
            ? vols.map(x => `<option value="${escHtml(x.path)}">${escHtml(x.name)}</option>`).join('')
            : '<option value="">(default Lustre volume)</option>';
    } catch { volSel.innerHTML = '<option value="">(default Lustre volume)</option>'; }
    volSel.onchange = updatePath; updatePath();

    const err = m.querySelector('#nsn-err');
    m.querySelector('#nsn-submit').onclick = async () => {
        const name = m.querySelector('#nsn-name').value.trim();
        const orgIds = recip.selected();
        if (!name) { err.textContent = 'Enter a share name.'; err.style.display = 'block'; return; }
        if (!orgIds.length) { err.textContent = 'Add at least one organisation.'; err.style.display = 'block'; return; }
        const wd = _parseWdav(_authGet(m, 'nsn-wdav'));
        const hd = _parseWdav(_authGet(m, 'nsn-https'));   // reuse: 'off'/'sssd'/'app_password'+scope
        const fd = new FormData();
        fd.append('name', name); fd.append('recipient_orgs', orgIds.join(','));
        fd.append('volume', volSel.value || '');
        fd.append('webdav_auth_mode', wd.mode);
        if (wd.scope) fd.append('webdav_pw_scope', wd.scope);
        fd.append('https_auth_mode', hd.mode);
        if (hd.scope) fd.append('https_pw_scope', hd.scope);
        fd.append('access_mode', m.querySelector('#nsn-access').dataset.v || 'ro');
        fd.append('sftp_auth_mode', _authGet(m, 'nsn-sftp') || 'off');
        fd.append('csrf_token', getCookie('fex_csrf'));
        const res = await fetch('/action/share/new', { method: 'POST', body: fd });
        const d = await res.json().catch(() => ({}));
        if (res.ok) {
            close();
            if (d.webdav_password)
                await _showSecretOnce(d.webdav_password, { title: 'Shared TransferHUB password',
                    note: 'Every recipient authenticates with their own directory username and this one password.' });
            showToast('✅ Share created'); loadShares();
            // Fulfilling a new-share request: continue into the editor with the requested files staged.
            if (prefill && prefill.request && d.id)
                openShareEditModal(d.id, name, { add_files: prefill.add_files, request: prefill.request });
        } else { err.textContent = d.detail || 'Failed.'; err.style.display = 'block'; }
    };
}

// Edit a share: recipients (add/remove) + a two-pane "shuttle" explorer (left = the share's Lustre
// volume, right = the share's contents) with →/← to stage add/remove, options + caveats, and Apply
// (precheck → warn/confirm → commit). All hardlink-based; every add is Amt-02 ACL-pre-checked.
// SVG line icons for file/folder rows (the prototype uses stroke icons, not emoji). Folders amber, files muted.
// Empty/error-state card (matches the §1c prototype gallery): icon badge, title, prose body, optional button.
const _ESICON = {
    folder:  '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
    clock:   '<circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M12 7v5l3 2" stroke-width="2" stroke-linecap="round"/>',
    lock:    '<rect x="4" y="10" width="16" height="10" rx="2" stroke-width="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke-width="2"/>',
    warning: '<path d="M12 9v4M12 17h.01M10.3 3.9L2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
    info:    '<path d="M12 9v4M12 17h.01" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="12" r="9" stroke-width="2"/>',
    check:   '<path d="M9 12l2 2 4-4" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="12" r="9" stroke-width="2"/>',
};
const _EStint = { muted: ['rgba(139,144,164,.12)', '#8b90a4', '#2e3347'], amber: ['rgba(245,158,11,.14)', '#f59e0b', 'rgba(245,158,11,.3)'], blue: ['rgba(79,142,247,.14)', '#4f8ef7', '#2e3347'], red: ['rgba(239,68,68,.14)', '#ef4444', 'rgba(239,68,68,.3)'], green: ['rgba(34,197,94,.14)', '#22c55e', '#2e3347'] };
function _emptyState(o) {
    const [ib, ifg, bd] = _EStint[o.tint || 'muted'];
    const btn = o.button ? `<button ${o.btnId ? `id="${o.btnId}"` : ''} style="margin-top:4px;background:${o.btnPrimary ? '#4f8ef7' : '#23273a'};border:${o.btnPrimary ? 'none' : '1px solid #2e3347'};color:${o.btnPrimary ? '#fff' : '#e8eaf0'};border-radius:8px;padding:8px 15px;font-size:12.5px;font-weight:${o.btnPrimary ? '600' : '500'};cursor:pointer">${escHtml(o.button)}</button>` : '';
    return `<div style="border:1px solid ${bd};border-radius:12px;background:#1a1d27;padding:34px 22px;display:flex;flex-direction:column;align-items:center;text-align:center;gap:11px;min-height:230px;justify-content:center">
        <div style="width:44px;height:44px;border-radius:12px;background:${ib};color:${ifg};display:flex;align-items:center;justify-content:center"><svg width="22" height="22" fill="none" stroke="currentColor" viewBox="0 0 24 24">${_ESICON[o.icon]}</svg></div>
        <div style="font-size:15px;font-weight:600">${escHtml(o.title)}</div>
        <div style="font-size:12.5px;color:#8b90a4;line-height:1.55;max-width:290px;text-wrap:pretty">${o.body}</div>${btn}</div>`;
}
function _fileIcon(isDir) {
    return isDir
        ? `<svg class="sh-fico" width="14" height="14" fill="none" stroke="#f59e0b" viewBox="0 0 24 24" style="flex:none"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" stroke-width="2" stroke-linejoin="round"/></svg>`
        : `<svg class="sh-fico" width="14" height="14" fill="none" stroke="#8b90a4" viewBox="0 0 24 24" style="flex:none"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" stroke-width="2" stroke-linejoin="round"/><path d="M14 2v6h6" stroke-width="2" stroke-linejoin="round"/></svg>`;
}
// Header status pill: green "● Published · Nd left" or grey "○ Draft" (matches the shares list dot).
function _seStatusPill(m, meta) {
    const el = m.querySelector('#se-status-pill'); if (!el) return;
    const pub = (meta.active_links || 0) > 0;
    if (pub) {
        const d = meta.expires_in_days;
        const left = (d != null) ? ` · ${d}d left` : '';
        el.innerHTML = `<span style="display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;color:var(--success);background:rgba(34,197,94,.12);border:1px solid rgba(34,197,94,.3);border-radius:20px;padding:4px 11px"><span style="width:6px;height:6px;border-radius:50%;background:var(--success)"></span>Published${left}</span>`;
    } else {
        el.innerHTML = `<span style="display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;color:var(--muted);background:rgba(139,144,164,.12);border:1px solid var(--border);border-radius:20px;padding:4px 11px"><span style="width:6px;height:6px;border-radius:50%;background:var(--muted)"></span>Draft</span>`;
    }
}
async function openShareEditModal(id, name, prefill) {
    _ensureShareCss();
    const { m } = _nsModal(`
        <div class="sh-hd">
          <div><h3>${escHtml(name)}</h3><div class="sh-sub" id="se-loc"></div></div>
          <div style="display:flex;align-items:center;gap:10px">
            <span id="se-status-pill"></span>
            <button class="sh-x modal-close" aria-label="Close">&times;</button></div></div>
        <div class="sh-body">
          <div class="sh-tabs">
            <button class="sh-tab active" data-tab="files">Files</button>
            <button class="sh-tab" data-tab="recip">Recipients<span class="sh-tab-b" id="se-recip-count"></span></button>
            <button class="sh-tab" data-tab="access">Settings</button>
          </div>
          <div class="sh-tabpanel" data-panel="files">
            <div style="display:flex;align-items:flex-start;gap:10px;background:rgba(79,142,247,.07);border:1px solid rgba(79,142,247,.25);border-radius:10px;padding:10px 13px;margin-bottom:14px;font-size:12.5px;line-height:1.5;color:#b9bed0">
              <svg width="15" height="15" fill="none" stroke="#4f8ef7" viewBox="0 0 24 24" style="flex:none;margin-top:1px"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M12 11v5M12 8h.01" stroke-width="2" stroke-linecap="round"/></svg>
              <div><strong style="color:#e8eaf0;font-weight:600">Files you add go live immediately</strong> for current recipients. <strong style="color:#e8eaf0;font-weight:600">Recipients you add do not</strong> — they only appear on the next <em style="font-style:normal;color:#e8eaf0">publish</em>, because the audience is snapshotted when a share is published.</div>
            </div>
            <div>
              <div class="sh-panes">
                <div class="sh-pane">
                  <div class="sh-pane-hd"><b>Add from volume</b><span id="se-lvolname" class="sh-crumb"></span>
                    <span id="se-lcrumb" class="sh-crumb" style="flex-basis:100%"></span></div>
                  <div class="sh-pane-filter"><input id="se-lfilter" class="sh-inp sh-inp-sm" placeholder="Filter this folder…" autocomplete="off"/></div>
                  <div id="se-llist" class="sh-pane-body"><div class="loader"></div></div>
                  <div class="sh-pane-foot"><svg width="13" height="13" fill="none" stroke="currentColor" viewBox="0 0 24 24" style="flex:none"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M12 11v5M12 8h.01" stroke-width="2" stroke-linecap="round"/></svg>Readability is checked live, as each recipient — before you stage anything. Tick items, then press →.</div></div>
                <div class="sh-arrows">
                  <button class="sh-arrow add" id="se-toadd" title="Add selected to the share">→</button>
                  <button class="sh-arrow rm"  id="se-torm"  title="Remove selected from the share">←</button></div>
                <div class="sh-pane">
                  <div class="sh-pane-hd"><b>In this share</b>
                    <span id="se-rcrumb" class="sh-crumb"></span>
                    <span id="se-rcount" class="sh-crumb" style="margin-left:auto;flex:none"></span></div>
                  <div id="se-rlist" class="sh-pane-body"><div class="loader"></div></div>
                  <div class="sh-pane-foot">Hardlinked — adding costs no space, removing never touches the source.</div></div>
              </div>
            </div>
            <div id="se-staged" class="sh-stage" style="display:none"></div>
            <div class="sh-tb">
              <span class="sh-lab" style="margin:0">When adding</span>
              <label><input type="radio" name="se-struct" value="preserve" checked/> Preserve structure</label>
              <label><input type="radio" name="se-struct" value="flatten"/> Flatten</label>
              <span class="sep"></span>
              <label><input type="radio" name="se-link" value="hardlink" checked/> 🔗 Hardlink</label>
              <label class="dim" title="Coming soon"><input type="radio" name="se-link" value="symlink" disabled/> Symlink · soon</label>
            </div>
            <div class="sh-note"><details>
              <summary>About hardlinks — what gets shared, and what's skipped</summary>
              <strong>Hardlinks</strong> share the file's bytes with no copy, and the share keeps working even if the original is moved or deleted. Two caveats: they work only <strong>within the same Lustre volume</strong>, and a hardlink carries the file's own permissions but <strong>not the protection of the folders above it</strong> — so before adding, we check every recipient can already read each file at its real location. Files a recipient can't reach are <strong>skipped &amp; flagged</strong>, never shared. <em>(Symbolic links — a future option — keep folder permissions but break if the original moves.)</em>
            </details></div>
          </div>
          <div class="sh-tabpanel" data-panel="recip" hidden>
            <div id="se-recip-pub-banner" class="auth-warn" style="display:none;margin-bottom:14px">
              <svg width="16" height="16" fill="none" stroke="#f59e0b" viewBox="0 0 24 24" style="flex:none;margin-top:1px"><path d="M12 9v4M12 17h.01M10.3 3.9L2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
              <div>This share is <b>published</b>. Recipients you add here won't see it until you <b>re-publish</b> — the audience is snapshotted at publish time. Adding someone also re-runs the read pre-check against every already-linked file.</div>
            </div>
            <div id="se-recip"></div>
            <div id="se-recip-msg" class="sh-msg" style="color:var(--muted);margin-top:12px"></div>
          </div>
          <div class="sh-tabpanel" data-panel="access" hidden>
            <div class="sh-note" style="margin-bottom:14px">The browser portal always uses single sign-on. These settings only change how a recipient proves who they are from a <b style="color:#b9bed0;font-weight:600">mount</b> or the <b style="color:#b9bed0;font-weight:600">command line</b> — the login is always their directory username.</div>
            <div class="sh-lab" style="margin-bottom:6px">Connections — how recipients reach the share outside the browser</div>
            <div class="auth-cols">
              <div class="auth-box">
                <div class="auth-box-hd"><svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24"><rect x="4" y="10" width="16" height="10" rx="2" stroke-width="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke-width="2"/></svg> WebDAV (mount)</div>
                ${_wdavSelectHtml('se-wdav')}
              </div>
              <div class="auth-box">
                <div class="auth-box-hd"><svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18a15 15 0 0 1 0-18" stroke-width="2"/></svg> HTTPS download (CLI)</div>
                ${_httpsSelectHtml('se-https')}
              </div>
              <div class="auth-box">
                <div class="auth-box-hd"><svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24"><path d="M4 17l6-6-6-6M12 19h8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg> SFTP / SCP / rsync</div>
                ${_sftpSelectHtml('se-sftp')}
              </div>
            </div>
            <div id="se-auth-warn" class="auth-warn" style="display:none;margin-top:14px">
              <svg width="16" height="16" fill="none" stroke="#f59e0b" viewBox="0 0 24 24" style="flex:none;margin-top:1px"><path d="M12 9v4M12 17h.01M10.3 3.9L2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
              <div><b>Portal-only share.</b> Every connection is off, so recipients can browse and download in the web portal but cannot mount the share, pull it with <code style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#e8eaf0">curl</code>, or use SFTP. That's a legitimate choice — this flag just makes sure it was intentional.</div>
            </div>
            <div id="se-wdav-shared" class="auth-box" style="margin-top:14px;display:none">
              <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px">
                <b style="font-size:13px;font-weight:650">Shared TransferHUB password</b>
                <span class="auth-badge">READABLE BY EVERY RECIPIENT</span></div>
              <div style="display:flex;gap:9px;align-items:center">
                <input id="se-shpw-val" type="password" readonly value="" placeholder="—" style="flex:1;min-width:0;background:#23273a;border:1px solid var(--border);color:var(--text);border-radius:8px;padding:9px 12px;font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;outline:none"/>
                <button class="btn btn-secondary" id="se-shpw-eye" style="flex:none">Show</button>
                <button class="btn btn-secondary" id="se-shpw-copy" style="flex:none">Copy</button>
                <button id="se-wdav-rotate" style="flex:none;background:transparent;border:1px solid rgba(245,158,11,.5);color:#f59e0b;border-radius:8px;padding:9px 13px;font-size:12.5px;font-weight:600;cursor:pointer">Rotate…</button></div>
              <div class="sh-note" style="margin-top:9px">Anyone in a recipient group can reveal this from their own Connect dialog, <strong style="color:#e8eaf0">including people the directory adds to a targeted group later</strong>. Rotating invalidates it for every recipient at once. For per-recipient revocation, use <strong style="color:#b9bed0;font-weight:600">TransferHUB (per user)</strong> instead.</div>
            </div>
            <div id="se-wdav-peruser" class="sh-note" style="margin-top:14px;display:none">Recipients generate their own password from their portal (“Shared with me”). Nothing to distribute here.</div>
            <div class="auth-box" style="margin-top:14px">
              <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap">
                <b style="font-size:13px;font-weight:650">Uploads</b>
                <div class="sh-seg" id="se-access" data-v="ro">
                  <button type="button" data-v="ro" class="on">Read-only</button>
                  <button type="button" data-v="rw">Read-write</button>
                </div>
                <div style="flex:1;min-width:220px;font-size:11.5px;color:var(--muted);line-height:1.5">Recipients can contribute files into the share's <b style="color:#b9bed0;font-weight:600">incoming/</b> folder (the only writable spot). Every upload is quarantined off the share, AV-scanned, and held until an internal reviewer approves it. Add-only — a colliding name is refused, never overwritten.</div>
              </div>
              <div id="se-quota-box" style="margin-top:14px;padding-top:14px;border-top:1px solid var(--border);display:none">
                <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap">
                  <b style="font-size:13px;font-weight:650">Upload quota</b>
                  <div style="display:flex;align-items:center;gap:7px">
                    <input id="se-quota" type="number" min="0" step="1" placeholder="default"
                           style="width:110px;background:var(--surface2);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:8px 10px;font-size:13px" />
                    <span style="color:var(--muted);font-size:12.5px">MB</span>
                  </div>
                  <div style="flex:1;min-width:220px;font-size:11.5px;color:var(--muted);line-height:1.5">Caps the total size of the <b style="color:#b9bed0;font-weight:600">incoming/</b> folder. Blank = the system default, <b style="color:#b9bed0;font-weight:600">0</b> = unlimited. Uploads that would exceed it are refused (the contributor is told the folder is full).<span id="se-quota-usage" style="display:block;margin-top:4px;color:var(--body)"></span></div>
                </div>
              </div>
            </div>
          </div>
        </div>
        <div class="sh-foot">
          <span id="se-foot-hint" class="sh-msg" style="color:var(--muted);flex:1;min-width:0"></span>
          <span id="se-wdav-msg" class="sh-msg" style="color:var(--muted);flex:none;align-self:center"></span>
          <div style="display:flex;gap:10px;flex:none">
            <button class="btn btn-secondary" id="se-send" style="display:inline-flex;align-items:center;gap:7px"><svg width="13" height="13" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" stroke-width="2" stroke-linecap="round"/></svg>Publish…</button>
            <button class="btn btn-secondary" id="se-unpub" style="display:none" title="Pull this share back to Draft — recipients lose access immediately; hardlinks are kept">Unpublish…</button>
            <button class="btn btn-danger" id="se-req-deny" style="display:none">Deny…</button>
            <button class="btn btn-secondary modal-close-btn">Close</button>
            <button class="btn btn-primary" id="se-recip-save" style="display:none">Save recipients</button>
            <button class="btn btn-primary" id="se-wdav-save" style="display:none">Save authentication</button>
            <button class="btn btn-primary" id="se-apply" disabled>Apply changes</button>
            <button class="btn btn-primary" id="se-req-approve" style="display:none">Mark request approved</button></div>
        </div>`, '1180px');
    m.querySelector('.modal-content')?.classList.add('sh');

    let shareVol = '', lvol = '', lrel = '', rrel = '', leftTok = 0, lfilter = '', reviewMode = false;
    const lsel = new Map(), rsel = new Map(), stagedAdd = new Map(), stagedRemove = new Map();
    const applyLeftFilter = () => m.querySelectorAll('#se-llist .sh-row').forEach(r => {
        const nm = (r.querySelector('.sh-nm')?.textContent || '').toLowerCase();
        r.style.display = (!lfilter || nm.includes(lfilter)) ? '' : 'none';
    });
    const csrf = () => getCookie('fex_csrf');
    const flat = () => m.querySelector('input[name="se-struct"]:checked').value === 'flatten';

    let orgs = [];
    try { const r = await fetch('/api/orgs'); if (r.ok) orgs = (await r.json()).orgs || []; } catch {}
    // Tab-aware footer: Files → Publish… + Apply changes; Recipients → Save recipients; Auth → Save authentication.
    const syncFooter = tab => {
        const files = tab === 'files';
        m.querySelector('#se-send').style.display    = files ? '' : 'none';
        m.querySelector('#se-unpub').style.display   = (files && (meta.active_links || 0) > 0) ? '' : 'none';
        m.querySelector('#se-apply').style.display   = files ? '' : 'none';
        m.querySelector('#se-recip-save').style.display = tab === 'recip' ? '' : 'none';
        m.querySelector('#se-wdav-save').style.display  = tab === 'access' ? '' : 'none';
        m.querySelector('#se-req-deny').style.display    = (files && reviewMode) ? '' : 'none';
        m.querySelector('#se-req-approve').style.display = (files && reviewMode) ? '' : 'none';
        const fh = m.querySelector('#se-foot-hint');
        if (fh) {
            if (tab === 'recip') fh.textContent = 'Saving recipients re-runs the read pre-check against every linked file.';
            else if (tab === 'access') fh.textContent = 'The browser portal always uses single sign-on, whatever you set here.';
            else { const sa = stagedAdd.size, sr = stagedRemove.size; fh.textContent = (sa || sr) ? `${sa} to add · ${sr} to remove` : 'Nothing staged — tick items on the left, then press →'; }
        }
    };
    m.querySelectorAll('.sh-tab').forEach(t => t.onclick = () => {
        m.querySelectorAll('.sh-tab').forEach(x => x.classList.toggle('active', x === t));
        m.querySelectorAll('.sh-tabpanel').forEach(p => p.hidden = p.dataset.panel !== t.dataset.tab);
        syncFooter(t.dataset.tab);
    });
    const setRecipCount = () => { const b = m.querySelector('#se-recip-count');
        const n = recip ? recip.count() : 0;
        b.textContent = n || ''; b.style.display = n ? '' : 'none'; };

    // ── Access tab: WebDAV auth mode ───────────────────────────────────────
    (function initAuthTab() {
        const cur   = _sharesCache.find(s => String(s.id) === String(id)) || {};
        _authSet(m, 'se-wdav',  _wdavCurrentValue(cur.webdav_auth_mode || 'sssd', cur.webdav_pw_scope));
        _authSet(m, 'se-https', _httpsCurrentValue(cur.https_auth_mode || 'off', cur.https_pw_scope));
        _authSet(m, 'se-sftp',  cur.sftp_auth_mode === 'sssd' ? 'sssd' : 'off');
        const asel  = m.querySelector('#se-access');
        _segWire(asel); _segSet(asel, cur.access_mode === 'rw' ? 'rw' : 'ro');
        // Upload quota (R/W only): show the control when Read-write is selected, and load the current
        // per-share cap + live incoming/ usage from the share detail endpoint.
        (function initQuota() {
            const box = m.querySelector('#se-quota-box'), qin = m.querySelector('#se-quota');
            if (!box || !qin) return;
            const MB = 1048576;
            const fmt = b => b == null ? '—'
                : b >= MB ? (b / MB).toFixed(1) + ' MB'
                : b >= 1024 ? (b / 1024).toFixed(0) + ' KB' : b + ' B';
            const syncVis = () => { box.style.display = (asel.dataset.v === 'rw') ? 'block' : 'none'; };
            asel.querySelectorAll('button').forEach(b => b.addEventListener('click', syncVis));
            syncVis();
            (async () => {
                try {
                    const sd = await (await fetch('/api/share/' + id)).json();
                    if (sd.incoming_quota_bytes != null) qin.value = String(Math.round(sd.incoming_quota_bytes / MB));
                    const eff = sd.effective_quota_bytes || 0;
                    const usageEl = m.querySelector('#se-quota-usage');
                    if (usageEl) usageEl.textContent =
                        `Currently ${fmt(sd.incoming_used_bytes)} in incoming/ · cap ${eff > 0 ? fmt(eff) : 'unlimited'}.`;
                } catch { /* leave placeholder */ }
            })();
        })();
        const shared  = m.querySelector('#se-wdav-shared');
        const peruser = m.querySelector('#se-wdav-peruser');
        const msg     = m.querySelector('#se-wdav-msg');
        // The shared / per-recipient hints reflect EITHER channel (the secret store is cross-channel).
        const authWarnEl = m.querySelector('#se-auth-warn');
        const reflect = () => {
            const w = _parseWdav(_authGet(m, 'se-wdav')), h = _parseWdav(_authGet(m, 'se-https'));
            const anyShared  = (w.mode === 'app_password' && w.scope === 'shared')        || (h.mode === 'app_password' && h.scope === 'shared');
            const anyPeruser = (w.mode === 'app_password' && w.scope === 'per_recipient') || (h.mode === 'app_password' && h.scope === 'per_recipient');
            shared.style.display  = anyShared  ? 'block' : 'none';
            peruser.style.display = anyPeruser ? 'block' : 'none';
            const sftpOff = (_authGet(m, 'se-sftp') || 'off') === 'off';
            authWarnEl.style.display = (w.mode === 'off' && h.mode === 'off' && sftpOff) ? 'flex' : 'none';
            if (anyShared) loadSharedSecret();
        };
        // Reveal the current shared secret inline (fetched once when a shared channel is first shown).
        let _shSecretLoaded = false;
        const loadSharedSecret = async () => {
            if (_shSecretLoaded) return; _shSecretLoaded = true;
            try { const r = await fetch(`/action/share/${id}/shared-webdav-password`);
                if (r.ok) { const d = await r.json(); const inp = m.querySelector('#se-shpw-val'); if (inp && d.webdav_password) inp.value = d.webdav_password; } } catch {}
        };
        const shpwInp = m.querySelector('#se-shpw-val'), shpwEye = m.querySelector('#se-shpw-eye'), shpwCopy = m.querySelector('#se-shpw-copy');
        if (shpwEye) shpwEye.onclick = () => { const showing = shpwInp.type === 'text'; shpwInp.type = showing ? 'password' : 'text'; shpwEye.textContent = showing ? 'Show' : 'Hide'; };
        if (shpwCopy) shpwCopy.onclick = () => { navigator.clipboard.writeText(shpwInp.value).catch(() => {}); shpwCopy.textContent = 'Copied ✓'; setTimeout(() => { shpwCopy.textContent = 'Copy'; }, 1200); };
        _authWire(m, 'se-wdav', reflect); _authWire(m, 'se-https', reflect); _authWire(m, 'se-sftp', reflect); reflect();
        const setMsg = (t) => { const el = m.querySelector('#se-wdav-msg'); if (el) el.textContent = t; };
        m.querySelector('#se-wdav-save').onclick = async () => {
            const w = _parseWdav(_authGet(m, 'se-wdav')), h = _parseWdav(_authGet(m, 'se-https'));
            const fd = new FormData();
            fd.append('webdav_auth_mode', w.mode);
            if (w.scope) fd.append('webdav_pw_scope', w.scope);
            fd.append('https_auth_mode', h.mode);
            if (h.scope) fd.append('https_pw_scope', h.scope);
            fd.append('sftp_auth_mode', _authGet(m, 'se-sftp') || 'off');
            fd.append('csrf_token', csrf());
            setMsg('Saving…');
            const res = await fetch('/action/share/' + id + '/auth', { method: 'POST', body: fd });
            const d = await res.json().catch(() => ({}));
            if (!res.ok) { setMsg(d.detail || 'Failed.'); return; }
            // Persist the read-only / read-write choice alongside the auth modes.
            const afd = new FormData(); afd.append('access_mode', asel.dataset.v || 'ro'); afd.append('csrf_token', csrf());
            await fetch('/action/share/' + id + '/access-mode', { method: 'POST', body: afd }).catch(() => {});
            // Persist the incoming/ upload quota (blank = system default; a whole number of MB → bytes; 0 = unlimited).
            const qraw = (m.querySelector('#se-quota')?.value || '').trim();
            let quotaVal = null;
            if (qraw === '') quotaVal = 'default';
            else if (!isNaN(parseFloat(qraw))) quotaVal = String(Math.max(0, Math.round(parseFloat(qraw) * 1048576)));
            if (quotaVal !== null) {
                const qfd = new FormData(); qfd.append('quota_bytes', quotaVal); qfd.append('csrf_token', csrf());
                await fetch('/action/share/' + id + '/quota', { method: 'POST', body: qfd }).catch(() => {});
            }
            setMsg('Saved ✓');
            if (d.webdav_password)
                await _showSecretOnce(d.webdav_password, { title: 'Shared TransferHUB password',
                    note: 'Recipients authenticate with their own directory username and this one password.' });
            loadShares();
        };
        m.querySelector('#se-wdav-rotate').onclick = async () => {
            const fd = new FormData(); fd.append('csrf_token', csrf());
            const res = await fetch('/action/share/' + id + '/webdav-secret', { method: 'POST', body: fd });
            const d = await res.json().catch(() => ({}));
            if (res.ok && d.webdav_password) {
                const inp = m.querySelector('#se-shpw-val'); if (inp) inp.value = d.webdav_password;
                await _showSecretOnce(d.webdav_password, { title: 'New shared TransferHUB password',
                    note: 'The previous shared password no longer works.' });
            } else msg.textContent = d.detail || 'Rotate failed.';
        };
    })();

    const recip = initOrgSelect('se-recip', orgs, []);
    let meta = {}; try { meta = await (await fetch('/api/share/' + id)).json(); } catch {}
    shareVol = (meta.volume || '').replace(/^\//, '');
    recip && recip.preset(meta.recipient_orgs || []);
    recip && recip.onChange(setRecipCount);
    setRecipCount();
    m.querySelector('#se-lvolname').textContent = shareVol ? '/' + shareVol : '';
    const _seSlug = (meta.share_dir || '').split('/').filter(Boolean).pop() || '';
    m.querySelector('#se-loc').textContent = meta.volume ? `${meta.volume}/txhub_shares/${_seSlug}` : '';
    // Only a published share can be unpublished (Publish… stays for Draft / Re-publish). Header status pill.
    _seStatusPill(m, meta);
    if ((meta.active_links || 0) > 0) { const bn = m.querySelector('#se-recip-pub-banner'); if (bn) bn.style.display = 'flex'; }
    syncFooter('files');

    function sync() {
        const pills = (map, cls) => [...map.entries()].map(([k, nm]) =>
            `<span class="sh-pill ${cls}"><span>${escHtml(nm)}</span><button type="button" data-k="${escHtml(k)}">×</button></span>`).join('');
        const sa = stagedAdd.size, sr = stagedRemove.size, box = m.querySelector('#se-staged');
        if (!sa && !sr) { box.style.display = 'none'; box.innerHTML = ''; }
        else {
            box.style.display = 'flex';
            box.innerHTML =
                (sa ? `<div class="ln"><span style="color:#66cd88;font-weight:600">＋ Add ${sa}:</span> ${pills(stagedAdd, 'add')}</div>` : '') +
                (sr ? `<div class="ln"><span style="color:var(--danger);font-weight:600">－ Remove ${sr}:</span> ${pills(stagedRemove, 'rm')}</div>` : '');
            box.querySelectorAll('.sh-pill button').forEach(b => b.onclick = () => { stagedAdd.delete(b.dataset.k); stagedRemove.delete(b.dataset.k); sync(); renderRight(); });
        }
        m.querySelector('#se-apply').disabled = !(sa || sr);
        const fh = m.querySelector('#se-foot-hint');
        if (fh && !m.querySelector('.sh-tab.active[data-tab="recip"]') && !m.querySelector('.sh-tab.active[data-tab="access"]'))
            fh.textContent = (sa || sr) ? `${sa} to add · ${sr} to remove` : 'Nothing staged — tick items on the left, then press →';
        // Review mode: approval is bookkeeping, not the mutation — gate it on a clean stage.
        const appr = m.querySelector('#se-req-approve');
        if (appr) {
            appr.disabled = !!(sa || sr);
            appr.title = (sa || sr) ? 'Apply the staged changes first — approving only records the outcome' : '';
        }
    }

    async function renderLeft() {
        const tok = ++leftTok;
        const list = m.querySelector('#se-llist'); list.innerHTML = '<div class="loader"></div>';
        const atRoot = !lvol;
        m.querySelector('#se-lcrumb').innerHTML = atRoot ? ''
            : `<a class="se-lc" data-v="" data-r="">Volumes</a> / ${escHtml(lvol.replace(/^nfs:/, ''))}` + (lrel ? ' / ' + escHtml(lrel) : '');
        m.querySelectorAll('#se-lcrumb .se-lc').forEach(c => c.onclick = () => { lvol = c.dataset.v; lrel = c.dataset.r; renderLeft(); });
        let d; try { d = await (await fetch(atRoot ? '/api/files' : `/api/files?vol=${encodeURIComponent(lvol)}&path=${encodeURIComponent(lrel)}`)).json(); } catch { list.innerHTML = '<div class="sh-empty">Failed to load.</div>'; return; }
        let files = (d.files || []).filter(f => f.tier !== 'nfs');
        if (atRoot && shareVol) { const only = files.filter(f => (f.name || '') === shareVol); if (only.length) files = only; }
        list.innerHTML = files.length ? files.map((f, i) => {
            const isDir = f.type === 'directory' || f.tier;
            const cb = f.tier ? '<span style="width:15px;flex:none"></span>' : `<input type="checkbox" class="se-lcb" data-i="${i}" ${lsel.has(f.file_path) ? 'checked' : ''}/>`;
            const vd = isDir ? '' : `<span class="se-vd pending" data-p="${escHtml(f.file_path)}"></span>`;
            return `<div class="sh-row">${cb}${_fileIcon(isDir)}<span class="sh-nm${isDir ? ' nav' : ''}" data-i="${i}">${escHtml(f.name)}</span>${vd}<span class="sh-sz">${isDir ? '' : fxFmtSize(f.size)}</span></div>`;
        }).join('') : '<div class="sh-empty">Empty.</div>';
        list.querySelectorAll('.se-lcb').forEach(c => c.onchange = () => { const f = files[+c.dataset.i]; if (c.checked) lsel.set(f.file_path, f.name); else lsel.delete(f.file_path); });
        list.querySelectorAll('.sh-nm.nav').forEach(el => { const f = files[+el.dataset.i];
            if (f.tier) el.onclick = () => { lvol = f.vol; lrel = f.rel_path || ''; renderLeft(); };
            else if (f.type === 'directory') el.onclick = () => { lrel = f.rel_path; renderLeft(); }; });
        applyLeftFilter();
        seRunVerdicts(files.filter(f => !(f.type === 'directory' || f.tier)), tok);
    }

    // Live Amt-02 pre-check for the visible left-pane FILES: badge each with the current recipient set's
    // verdict (✓ all / N of M / ✕ blocked) so a curator never stages something that'd be silently skipped.
    // Batched per directory listing; `tok` guards against a stale response landing after navigation.
    async function seRunVerdicts(fileEntries, tok) {
        const badges = () => m.querySelectorAll('#se-llist .se-vd');
        const M = (meta.recipient_users || []).length + (meta.recipient_groups || []).length;
        if (!M) { badges().forEach(s => s.remove()); return; }          // no recipients yet → verdict is meaningless
        if (!fileEntries.length) return;
        const fd = new FormData();
        fileEntries.forEach(f => fd.append('paths', f.file_path));
        fd.append('flatten', 'false'); fd.append('csrf_token', csrf());
        let pc = null;
        try { pc = await (await fetch(`/action/share/${id}/precheck`, { method: 'POST', body: fd })).json(); } catch {}
        if (tok !== leftTok) return;                                    // user navigated away — drop the stale result
        if (!pc) { badges().forEach(s => { s.className = 'se-vd'; s.textContent = ''; }); return; }
        // Match by basename: the pre-check realpath()s each source, so its `src` (e.g. /mnt/…) won't equal
        // the mount-path we passed (e.g. /fz24/…). Filenames are unique within one directory listing.
        const base = s => (s || '').split('/').pop();
        const readable = new Set((pc.readable || []).map(base));
        const blocked = {}; (pc.unreadable || []).forEach(u => { blocked[base(u.src) || u.rel] = u.blocked_for || []; });
        badges().forEach(sp => {
            const p = base(sp.dataset.p);
            if (blocked[p]) {
                const bf = blocked[p], n = Math.max(0, M - bf.length);
                if (n === 0) { sp.className = 'se-vd blocked'; sp.textContent = '✕ blocked'; sp.title = `No recipient can read this at its real location — ${bf.join(', ')}`; }
                else { sp.className = 'se-vd partial'; sp.textContent = `${n} of ${M} readable`; sp.title = `Can't read: ${bf.join(', ')} — these recipients would be skipped`; }
            } else if (readable.has(p)) {
                sp.className = 'se-vd ok'; sp.textContent = '✓ all can read'; sp.title = 'Every recipient can already read this at its real location';
            } else { sp.className = 'se-vd'; sp.textContent = ''; }      // unknown/vanished — no claim
        });
    }

    async function renderRight() {
        const list = m.querySelector('#se-rlist'); list.innerHTML = '<div class="loader"></div>';
        m.querySelector('#se-rcrumb').innerHTML = `<a class="se-rc" data-r="">/</a>`
            + (rrel ? rrel.split('/').map((seg, i, a) => ` / <a class="se-rc" data-r="${escHtml(a.slice(0, i + 1).join('/'))}">${escHtml(seg)}</a>`).join('') : '');
        m.querySelectorAll('#se-rcrumb .se-rc').forEach(c => c.onclick = () => { rrel = c.dataset.r; renderRight(); });
        let d; try { d = await (await fetch(`/api/share/${id}?path=${encodeURIComponent(rrel)}`)).json(); } catch { list.innerHTML = '<div class="sh-empty">Failed to load.</div>'; return; }
        const files = d.files || [];
        const rc = m.querySelector('#se-rcount');
        if (rc) { const nf = files.length, tot = files.reduce((s, f) => s + (f.type === 'directory' ? 0 : (f.size || 0)), 0);
            rc.textContent = nf ? `${nf} item${nf === 1 ? '' : 's'}${tot ? ' · ' + fxFmtSize(tot) : ''}` : ''; }
        list.innerHTML = files.length ? files.map((f, i) => {
            const isDir = f.type === 'directory', staged = stagedRemove.has(f.rel_path);
            const gtag = f.granted ? ` <span class="se-gtag" title="Access GRANTED — a VCC shared this past the source ACL check">⚠ granted</span>` : '';
            return `<div class="sh-row${staged ? ' gone' : ''}"><input type="checkbox" class="se-rcb" data-i="${i}" ${rsel.has(f.rel_path) ? 'checked' : ''}/>${_fileIcon(isDir)}<span class="sh-nm${isDir ? ' nav' : ''}" data-i="${i}">${escHtml(f.name)}</span>${gtag}<span class="sh-sz">${isDir ? '' : fxFmtSize(f.size)}</span></div>`;
        }).join('') : '<div class="sh-empty">Nothing shared yet — add from the left.</div>';
        list.querySelectorAll('.se-rcb').forEach(c => c.onchange = () => { const f = files[+c.dataset.i]; if (c.checked) rsel.set(f.rel_path, f.name); else rsel.delete(f.rel_path); });
        list.querySelectorAll('.sh-nm.nav').forEach(el => { const f = files[+el.dataset.i]; if (f.type === 'directory') el.onclick = () => { rrel = f.rel_path; renderRight(); }; });
    }

    m.querySelector('#se-toadd').onclick = () => { if (!lsel.size) return; lsel.forEach((nm, p) => stagedAdd.set(p, nm)); lsel.clear(); renderLeft(); sync(); };
    m.querySelector('#se-torm').onclick  = () => { if (!rsel.size) return; rsel.forEach((nm, r) => stagedRemove.set(r, nm)); rsel.clear(); renderRight(); sync(); };
    m.querySelector('#se-send').onclick  = () => sendShareModal(id);
    m.querySelector('#se-unpub').onclick = async () => { await unpublishShare(id, name); m.querySelector('.modal-close')?.click(); };

    m.querySelector('#se-recip-save').onclick = async () => {
        const msg = m.querySelector('#se-recip-msg');
        const orgIds = recip.selected();
        if (!orgIds.length) { msg.style.color = 'var(--danger)'; msg.textContent = 'At least one organisation is required.'; return; }
        const origG = new Set(meta.recipient_groups || []);   // derived audience before this save
        const published = (meta.active_links || 0) > 0;
        msg.style.color = 'var(--muted)'; msg.textContent = 'Saving…';
        const fd = new FormData(); fd.append('recipient_orgs', orgIds.join(',')); fd.append('csrf_token', csrf());
        const res = await fetch(`/action/share/${id}/recipients`, { method: 'POST', body: fd });
        const d = await res.json().catch(() => ({}));
        if (res.ok) {
            // A published share's live audience is the snapshot from the last publish — a group newly
            // pulled in by the org change doesn't take effect until Re-publish. Detect that growth.
            const addedRecips = (d.recipient_groups || []).filter(x => !origG.has(x));
            meta.recipient_orgs = orgIds;
            meta.recipient_groups = d.recipient_groups || [];   // keep in sync so a 2nd save won't re-warn
            const dr = (d.dropped || []).length;
            msg.style.color = 'var(--muted)';
            msg.innerHTML = '✅ Recipients saved' + (dr ? ` · ${dr} item(s) removed (a new recipient couldn’t read them)` : '');
            if (published && addedRecips.length) {
                msg.innerHTML += `<div style="margin-top:10px;padding:10px 12px;border:1px solid var(--warning,#d9a441);border-radius:8px;background:rgba(217,164,65,.1);font-size:12.5px;line-height:1.55">
                    ⚠ <strong>Not live yet.</strong> ${addedRecips.length} newly-added recipient${addedRecips.length > 1 ? 's' : ''} won’t see this published share until you <strong>Re-publish</strong> — the live audience is the snapshot from the last publish. <em>(Files you add are visible immediately; recipients are not.)</em>
                    <div style="margin-top:8px"><button class="btn btn-sm btn-primary" id="se-recip-republish">🔗 Re-publish now</button></div></div>`;
                const rb = m.querySelector('#se-recip-republish');
                if (rb) rb.onclick = () => sendShareModal(id);
            }
            setRecipCount(); renderRight(); renderLeft(); loadShares();   // re-run left-pane verdicts for the new audience
        } else { msg.style.color = 'var(--danger)'; msg.textContent = d.detail || 'Failed to save recipients.'; }
    };

    m.querySelector('#se-apply').onclick = async () => {
        const flatten = flat();
        let force = false;
        if (stagedAdd.size) {
            const fd = new FormData(); [...stagedAdd.keys()].forEach(p => fd.append('paths', p));
            fd.append('flatten', flatten ? 'true' : 'false'); fd.append('csrf_token', csrf());
            let pc = null; try { pc = await (await fetch(`/action/share/${id}/precheck`, { method: 'POST', body: fd })).json(); } catch {}
            const un = (pc && pc.unreadable) || [];
            if (un.length) {
                const choice = await _shOverrideDialog(un);
                if (!choice || choice === 'cancel') return;
                force = choice === 'force';
            } else if (!confirm(`Apply changes?\n\n＋ ${stagedAdd.size} to add · － ${stagedRemove.size} to remove.`)) return;
        } else if (!confirm(`Apply changes?\n\n－ ${stagedRemove.size} to remove.`)) return;

        let added = 0, skipped = 0, removed = 0, granted = 0, err = '';
        try {
            if (stagedAdd.size) {
                const fd = new FormData(); [...stagedAdd.keys()].forEach(p => fd.append('paths', p));
                fd.append('flatten', flatten ? 'true' : 'false'); fd.append('force', force ? 'true' : 'false'); fd.append('csrf_token', csrf());
                const res = await fetch(`/action/share/${id}/add`, { method: 'POST', body: fd });
                const d = await res.json().catch(() => ({}));
                if (!res.ok) { err = d.detail || 'add failed'; } else { added = d.added || 0; skipped = (d.skipped || []).length; granted = (d.granted || []).length; }
            }
            if (!err && stagedRemove.size) {
                const fd = new FormData(); [...stagedRemove.keys()].forEach(r => fd.append('rels', r)); fd.append('csrf_token', csrf());
                const d = await (await fetch(`/action/share/${id}/remove`, { method: 'POST', body: fd })).json();
                removed = (d.removed || []).length;
            }
        } catch { showToast('❌ Apply failed'); return; }
        if (err) { showToast('❌ ' + err); return; }
        stagedAdd.clear(); stagedRemove.clear(); lsel.clear(); rsel.clear();
        showToast(`✅ Added ${added}${granted ? ` (${granted} ⚠ granted)` : ''}${skipped ? ` · ${skipped} skipped` : ''} · removed ${removed}`);
        sync(); renderLeft(); renderRight(); loadShares();
    };

    // Pre-fill from a 3P change-request: stage the requested adds/removes, reflect recipient
    // changes, and preset read-write — the VCC just reviews (ACL pre-check runs on Apply) and commits.
    if (prefill) {
        (prefill.add_files || []).forEach(it => { if (it && it.path) stagedAdd.set(it.path, it.name || it.path.split('/').pop()); });
        (prefill.remove_files || []).forEach(rel => { if (rel) stagedRemove.set(rel, String(rel).split('/').pop()); });
        const rc = prefill.recipients;
        if (rc) {
            const nu = new Set(meta.recipient_users || []), ng = new Set(meta.recipient_groups || []);
            (rc.add_users || []).forEach(u => nu.add(u)); (rc.remove_users || []).forEach(u => nu.delete(u));
            (rc.add_groups || []).forEach(g => ng.add(g)); (rc.remove_groups || []).forEach(g => ng.delete(g));
            recip && recip.preset([...nu], [...ng]); setRecipCount();
        }
        if (prefill.enable_uploads) _segSet(m.querySelector('#se-access'), 'rw');
        const req = prefill.request;
        if (req) {
            // Full-bleed review banner at the very top of the modal (prototype lines 652-663); the
            // Deny / Mark-request-approved actions live in the FOOTER, not the banner.
            const b = document.createElement('div');
            b.style.cssText = 'display:flex;align-items:flex-start;gap:12px;background:rgba(79,142,247,.12);border-bottom:1px solid rgba(79,142,247,.3);padding:14px 24px';
            b.innerHTML = `<div style="width:30px;height:30px;flex:none;border-radius:8px;background:rgba(79,142,247,.2);color:#4f8ef7;display:flex;align-items:center;justify-content:center"><svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" stroke-width="2" stroke-linejoin="round"/></svg></div>`
                + `<div style="flex:1;min-width:0"><div style="font-size:13px;font-weight:600;color:#e8eaf0">Reviewing a request from ${escHtml(req.requester || '')}</div>`
                + `<div style="font-size:12.5px;color:#b9bed0;line-height:1.55;margin-top:4px">“${escHtml(req.justification || '')}”</div>`
                + `<div style="font-size:11.5px;color:#8b90a4;margin-top:6px">Their picked files are staged below. Nothing is applied until you press Apply — approving only records the outcome.</div></div>`;
            m.querySelector('.modal-content.sh').prepend(b);
            reviewMode = true;
            const approve = m.querySelector('#se-req-approve'), deny = m.querySelector('#se-req-deny');
            if (approve) approve.onclick = () => resolveShareRequest(req.id, 'approved');
            if (deny) deny.onclick = () => resolveShareRequest(req.id, 'denied');
            syncFooter(m.querySelector('.sh-tab.active')?.dataset.tab || 'files');
        }
    }

    const lf = m.querySelector('#se-lfilter');
    if (lf) lf.oninput = () => { lfilter = lf.value.trim().toLowerCase(); applyLeftFilter(); };
    renderLeft(); renderRight(); sync();
}

async function sendShareModal(id) {
    const share = (_sharesCache || []).find(s => String(s.id) === String(id)) || {};
    const isRepub = (share.active_links || 0) > 0 || share.ever_published;
    const users = share.recipient_users || [], groups = share.recipient_groups || [];
    // Resolve group members for a real head-count ("N directly, plus M via <group> — T in total").
    let gm = {};
    try { const pr = await fetch('/api/principals'); if (pr.ok) gm = (await pr.json()).group_members || {}; } catch {}
    const direct = new Set(users.map(u => u.toLowerCase())), via = new Set();
    groups.forEach(g => (gm[g] || []).forEach(m => { const lm = m.toLowerCase(); if (!direct.has(lm)) via.add(lm); }));
    const total = new Set([...direct, ...via]).size;
    const reach = `${users.length} ${users.length === 1 ? 'person' : 'people'} directly`
        + (groups.length ? `, plus ${via.size} via ${escHtml(groups.join(', '))}` : '')
        + ` — ${total} account${total === 1 ? '' : 's'} in total.`;
    const chips = [
        ...users.map(u => `<span class="pub-chip user">${escHtml(u)}</span>`),
        ...groups.map(g => `<span class="pub-chip group">${escHtml(g)}</span>`),
    ].join('') || '<span style="font-size:12px;color:#6d7288">No recipients set — add some under Manage first.</span>';

    let ttlDays = 7, closed = false;
    const DURS = [[1, '24 hours'], [3, '3 days'], [7, '7 days'], [30, '30 days']];
    const slug = (share.location || share.name || '').split('/').pop();
    const ov = document.createElement('div');
    ov.className = 'pub-ov';
    ov.innerHTML = `<div class="pub-card">
        <div class="pub-hd">
          <div><h3 class="pub-title">${isRepub ? 'Re-publish share' : 'Publish share'}</h3>
            <div class="pub-slug">${escHtml(slug)}</div></div>
          <button class="pub-x" title="Close">&times;</button>
        </div>
        <div class="pub-body">
          <div>
            <div class="pub-lab">Visible for</div>
            <div class="pub-durs" id="pub-durs"></div>
            <div class="pub-ends" id="pub-ends"></div>
          </div>
          <div class="pub-panel">
            <div class="pub-lab" style="margin-bottom:10px">This publish will reach</div>
            <div class="pub-chips">${chips}</div>
            <div class="pub-reach">${reach}</div>
          </div>
          <div class="pub-note blue">
            <svg width="16" height="16" fill="none" stroke="#4f8ef7" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M12 11v5M12 8h.01" stroke-width="2" stroke-linecap="round"/></svg>
            <div>Publishing makes the share <em>discoverable</em>, not readable — each recipient is still served as their own account, so the kernel decides what they actually get.</div>
          </div>
        </div>
        <div class="pub-foot">
          <button class="pub-cancel">Cancel</button><div style="flex:1"></div>
          <button class="pub-go" id="pub-go"></button>
        </div>
      </div>`;
    document.body.appendChild(ov);
    const close = () => { if (!closed) { closed = true; ov.remove(); } };
    const renderDurs = () => {
        ov.querySelector('#pub-durs').innerHTML = DURS.map(([d, label]) =>
            `<button class="pub-dur${ttlDays === d ? ' on' : ''}" data-d="${d}">${label}</button>`).join('');
        ov.querySelectorAll('.pub-dur').forEach(b => b.onclick = () => { ttlDays = +b.dataset.d; renderDurs(); });
        ov.querySelector('#pub-ends').innerHTML = `Access ends <strong>${ttlDays === 1 ? 'tomorrow' : 'in ' + ttlDays + ' days'}</strong>, when the share drops back to Draft on its own. Re-publishing is always a deliberate act — there are no open-ended grants.`;
        ov.querySelector('#pub-go').textContent = `${isRepub ? 'Re-publish' : 'Publish'} for ${ttlDays === 1 ? '24 hours' : ttlDays + ' days'}`;
    };
    renderDurs();
    ov.querySelector('.pub-x').onclick = close;
    ov.querySelector('.pub-cancel').onclick = close;
    ov.addEventListener('click', e => { if (e.target === ov) close(); });
    ov.querySelector('#pub-go').onclick = async () => {
        const fd = new FormData();
        fd.append('link_type', 'https'); fd.append('ttl_h', String(ttlDays * 24));
        fd.append('csrf_token', getCookie('fex_csrf'));
        const res = await fetch('/action/share/' + id + '/send', { method: 'POST', body: fd });
        if (res.ok) { close(); showToast(`✅ Share ${isRepub ? 're-' : ''}published — recipients can now see it in their portal`); loadShares(); }
        else { const d = await res.json().catch(() => ({})); showToast(d.detail || 'Publish failed', 'error'); }
    };
}

async function unpublishShare(id, name) {
    if (!confirm(`Unpublish “${name}”?\n\nRecipients lose access immediately — it disappears from their “Shared with me” and any active mounts stop working. The share and its files are kept, so you can re-publish it later.`)) return;
    const fd = new FormData(); fd.append('csrf_token', getCookie('fex_csrf'));
    const res = await fetch('/action/share/' + id + '/unpublish', { method: 'POST', body: fd });
    if (res.ok) { showToast('✅ Share unpublished — back to Draft'); loadShares(); }
    else showToast('❌ Unpublish failed', 'error');
}

async function deleteShare(id, name) {
    if (!confirm(`Delete share “${name}”? Its links stop working and the hardlinks are removed (source files are untouched).`)) return;
    const fd = new FormData(); fd.append('csrf_token', getCookie('fex_csrf'));
    const res = await fetch('/action/share/' + id + '/delete', { method: 'POST', body: fd });
    if (res.ok) { showToast('✅ Share deleted'); loadShares(); }
    else showToast('❌ Delete failed', 'error');
}



// ── Activity (immutable audit trail, VCC-only) ──────────────────────────────
// ── Activity (redesign): triage tiles · segmented filters · day-grouped rows ──
let _actEvents = [], _actQuery = '', _actOutcome = 'all', _actCat = 'all', _actOverride = false;
const _actIsOverride = e => e.event_type === 'share.add' && e.detail && e.detail.forced;

async function loadActivity() {
    const groupsEl = document.getElementById('act-groups');
    if (!groupsEl) return;
    if (!groupsEl.querySelector('.act-row')) groupsEl.innerHTML = '<div class="act-empty"><div class="loader"></div></div>';
    let res;
    try { res = await fetch('/api/activity?limit=500'); }
    catch { groupsEl.innerHTML = '<div class="act-empty">Failed to load.</div>'; return; }
    if (_sessionLost(res)) { window.location.href = '/login.html'; return; }
    if (!res.ok) { groupsEl.innerHTML = '<div class="act-empty">Not available — audit access is VCC-only.</div>'; return; }
    _actEvents = (await res.json()).events || [];
    const s = document.getElementById('act-search');
    if (s && !s._wired) { s._wired = true; s.oninput = e => { _actQuery = e.target.value; _actRerender(); }; }
    _actRerender();
}

function _actRerender() { _actRenderTiles(); _actRenderToolbar(); _actRenderRows(); }

function _actRenderTiles() {
    const el = document.getElementById('act-tiles'); if (!el) return;
    const cut = Date.now() - 86400000;
    const in24 = _actEvents.filter(e => new Date(e.ts).getTime() >= cut);
    const actors = new Set(in24.map(e => e.actor || e.user).filter(Boolean)).size;
    const tiles = [
        { k: 'events',    label: 'Events · 24h',  value: in24.length,                                sub: `across ${actors} actor${actors === 1 ? '' : 's'}`, fg: '#e8eaf0', bd: '#2e3347' },
        { k: 'denials',   label: 'Denials',       value: in24.filter(e => e.outcome === 'denied').length, sub: 'ACL, scan, and auth',             fg: '#ef4444', bd: 'rgba(239,68,68,.28)' },
        { k: 'overrides', label: 'ACL overrides', value: in24.filter(_actIsOverride).length,          sub: 'VCC-granted, flagged in share',  fg: '#f59e0b', bd: 'rgba(245,158,11,.28)' },
        { k: 'admin',     label: 'Admin actions', value: in24.filter(e => e.category === 'admin').length, sub: 'publish, approve, override',     fg: '#4f8ef7', bd: '#2e3347' },
    ];
    const isAll = _actOutcome === 'all' && _actCat === 'all' && !_actOverride && !_actQuery;
    const on = k => (k === 'events' && isAll) || (k === 'denials' && _actOutcome === 'denied' && !_actOverride)
        || (k === 'overrides' && _actOverride) || (k === 'admin' && _actCat === 'admin' && !_actOverride);
    el.innerHTML = tiles.map(t => `<div class="act-tile${on(t.k) ? ' on' : ''}" data-k="${t.k}" style="border-color:${t.bd}"><div class="act-tile-lab">${t.label}</div><div class="act-tile-val" style="color:${t.fg}">${t.value}</div><div class="act-tile-sub">${t.sub}</div></div>`).join('');
    el.querySelectorAll('.act-tile').forEach(tl => tl.onclick = () => {
        const k = tl.dataset.k;
        _actOverride = k === 'overrides';
        _actOutcome = k === 'denials' ? 'denied' : 'all';
        _actCat = k === 'admin' ? 'admin' : 'all';
        if (k === 'events') { _actQuery = ''; const s = document.getElementById('act-search'); if (s) s.value = ''; }
        _actRerender();
    });
}

function _actRenderToolbar() {
    const outEl = document.getElementById('act-outcomes'), catEl = document.getElementById('act-cats');
    if (outEl) {
        outEl.innerHTML = [['all', 'All'], ['success', 'Success'], ['denied', 'Denied'], ['error', 'Error']].map(([k, l]) =>
            `<button class="${_actOutcome === k && !_actOverride ? 'on' + (k === 'denied' ? ' denied' : '') : ''}" data-o="${k}">${l}</button>`).join('');
        outEl.querySelectorAll('button').forEach(b => b.onclick = () => { _actOutcome = b.dataset.o; _actOverride = false; _actRerender(); });
    }
    if (catEl) {
        catEl.innerHTML = [['all', 'All'], ['auth', 'Auth'], ['access', 'Access'], ['transfer', 'Transfer'], ['admin', 'Admin']].map(([k, l]) =>
            `<button class="${_actCat === k && !_actOverride ? 'on' : ''}" data-c="${k}">${l}</button>`).join('');
        catEl.querySelectorAll('button').forEach(b => b.onclick = () => { _actCat = b.dataset.c; _actOverride = false; _actRerender(); });
    }
    // Keep Export CSV in sync with the current (server-compatible) filter.
    const exp = document.getElementById('act-export');
    if (exp) {
        const p = new URLSearchParams();
        if (_actOutcome !== 'all') p.set('outcome', _actOutcome);
        if (_actCat !== 'all') p.set('category', _actCat);
        if (_actQuery.trim()) p.set('target', _actQuery.trim());
        exp.href = '/action/activity/export?format=csv' + (p.toString() ? '&' + p.toString() : '');
    }
}

function _actRenderRows() {
    const el = document.getElementById('act-groups'); if (!el) return;
    const q = _actQuery.trim().toLowerCase();
    const rows = _actEvents.filter(e => {
        if (_actOverride) { if (!_actIsOverride(e)) return false; }
        else {
            if (_actOutcome !== 'all' && e.outcome !== _actOutcome) return false;
            if (_actCat !== 'all' && e.category !== _actCat) return false;
        }
        if (!q) return true;
        return `${e.actor || ''} ${e.target || ''} ${e.ip || ''}`.toLowerCase().includes(q);
    });
    const cntEl = document.getElementById('act-count');
    if (cntEl) cntEl.textContent = `${rows.length} of ${_actEvents.length} events`;
    if (!rows.length) { el.innerHTML = '<div class="act-empty">No matching events.</div>'; return; }
    const dotCol = o => o === 'denied' ? '#ef4444' : (o === 'error' ? '#f59e0b' : '#22c55e');
    const dayLabel = d => {
        const today = new Date(); today.setHours(0, 0, 0, 0);
        const dd = new Date(d); dd.setHours(0, 0, 0, 0);
        const diff = Math.round((today - dd) / 86400000);
        const rel = diff === 0 ? 'Today' : diff === 1 ? 'Yesterday' : null;
        const full = new Date(d).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
        return rel ? `${rel} · ${full}` : full;
    };
    const order = [], byDay = {};
    rows.forEach(e => { const key = (e.ts || '').slice(0, 10); if (!byDay[key]) { byDay[key] = []; order.push(key); } byDay[key].push(e); });
    const hhmm = ts => { const d = new Date(ts); return isNaN(d) ? '' : d.toTimeString().slice(0, 5); };
    el.className = '';
    el.innerHTML = order.map(key => `
        <div class="act-day">${escHtml(dayLabel(byDay[key][0].ts))}</div>
        <div class="act-card">${byDay[key].map(e => `
          <div class="act-row">
            <div class="act-time">${escHtml(hhmm(e.ts))}</div>
            <div><span class="act-dot" style="background:${dotCol(e.outcome)}"></span></div>
            <div class="act-ev"><div class="act-ev-name">${escHtml(e.event_type || '')}</div><div class="act-ev-cat">${escHtml(e.category || '')}</div></div>
            <div class="act-actor">${escHtml(e.actor || '—')}</div>
            <div class="act-target" title="${escHtml(e.target || '')}">${escHtml(e.target || '')}</div>
            <div class="act-ip">${escHtml(e.ip || '')}</div>
          </div>`).join('')}</div>`).join('');
}

document.addEventListener('click', (e) => {
    if (e.target && e.target.id === 'act-refresh') loadActivity();
});



// ── Folder action menu ─────────────────────────────────────────────────────

function showFolderMenu(card, path) {

    // Remove existing menus

    document.querySelectorAll('.action-menu').forEach(m => m.remove());



    const menu = document.createElement('div');

    menu.className = 'action-menu';

    menu.innerHTML = `

        <div class="action-menu-item" id="am-browse">📂 Browse folder contents</div>

        <div class="action-menu-item" id="am-link">🔗 Generate download/WebDAV link</div>

    `;



    // Position below the card

    const rect = card.getBoundingClientRect();

    menu.style.cssText = `

        position: fixed;

        top: ${rect.bottom + window.scrollY + 4}px;

        left: ${rect.left + window.scrollX}px;

        background: var(--surface2);

        border: 1px solid var(--border);

        border-radius: 8px;

        padding: 6px 0;

        z-index: 1000;

        min-width: 220px;

        box-shadow: 0 8px 24px rgba(0,0,0,.4);

    `;



    document.body.appendChild(menu);



    menu.querySelector('#am-browse').addEventListener('click', () => {

        menu.remove();

        browseFolderModal(path);

    });



    menu.querySelector('#am-link').addEventListener('click', () => {

        menu.remove();

        openForLink(path, 'directory');

    });

}



function escHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"]/g,
        c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

// Batch share link over several selected files/folders → one archive link,
// served setuid as the named recipient (kernel enforces their ACL).
function openBatchLinkModal(paths) {
    document.querySelectorAll('#batch-link-modal').forEach(m => m.remove());
    const inp = 'background:var(--surface2);border:1px solid var(--border);color:var(--text);border-radius:7px;padding:9px 12px;font-size:13px;width:100%';
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.id = 'batch-link-modal';
    modal.innerHTML = `
        <div class="modal-content glass" style="max-width:480px;">
            <div class="modal-header">
                <h3>🔗 Create link — ${paths.length} items</h3>
                <button class="modal-close">&times;</button>
            </div>
            <div class="modal-body">
                <p style="color:var(--muted);font-size:13px;margin:0 0 16px">Bundle the selected items into a single archive download link, served as the recipient — the kernel enforces their ACL, so only files they can read are included.</p>
                <div class="form-group">
                    <label>Recipient</label>
                    <input type="text" id="bl-recipient" placeholder="Recipient name (e.g. andwit)" style="${inp}" autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other"/>
                    <small style="color:var(--muted);font-size:11px;">Username or UPN whose access is enforced for this link.</small>
                </div>
                <div class="form-group">
                    <label>Archive format</label>
                    <select id="bl-type" style="${inp}">
                        <option value="https-zip">📦 ZIP</option>
                        <option value="https-tar">📦 TAR.GZ</option>
                    </select>
                </div>
                <div class="form-group">
                    <label>Link lifetime (hours)</label>
                    <input type="number" id="bl-ttl" value="24" min="1" max="168" style="${inp}"/>
                </div>
                <div id="bl-error" style="color:var(--danger);font-size:12px;margin-top:2px;display:none"></div>
            </div>
            <div class="modal-footer" style="display:flex;gap:1rem;justify-content:flex-end;">
                <button class="btn btn-secondary modal-close-btn">Cancel</button>
                <button class="btn btn-primary" id="bl-submit">🔗 Create link</button>
            </div>
        </div>`;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelector('.modal-close').onclick     = close;
    modal.querySelector('.modal-close-btn').onclick = close;
    modal.addEventListener('click', e => { if (e.target === modal) close(); });
    modal.querySelector('#bl-recipient').focus();
    const err  = modal.querySelector('#bl-error');
    const fail = m => { err.textContent = m; err.style.display = 'block'; };
    const submit = async () => {
        const recipient = (modal.querySelector('#bl-recipient').value || '').trim();
        const ttl = parseInt(modal.querySelector('#bl-ttl').value, 10);
        if (!recipient) return fail('Enter the recipient (username or UPN).');
        if (!ttl || ttl < 1 || ttl > 168) return fail('Lifetime must be between 1 and 168 hours.');
        err.style.display = 'none';
        const btn = modal.querySelector('#bl-submit');
        btn.disabled = true; btn.textContent = 'Creating…';
        const body = new FormData();
        paths.forEach(p => body.append('file_paths', p));
        body.append('link_type', modal.querySelector('#bl-type').value);
        body.append('ttl_h', ttl);
        body.append('recipient', recipient);
        body.append('csrf_token', getCookie('fex_csrf'));
        try {
            const res = await fetch('/action/link/batch', { method: 'POST', body });
            const data = await res.json().catch(() => ({}));
            if (res.ok && data.status === 'success') { close(); showLinkModal(data.link, data.link_type); loadDashboard(); }
            else { btn.disabled = false; btn.textContent = '🔗 Create link'; fail(data.detail || 'Failed to create link.'); }
        } catch { btn.disabled = false; btn.textContent = '🔗 Create link'; fail('Network error.'); }
    };
    modal.querySelector('#bl-submit').onclick = submit;
    modal.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
}

// A tag/token picker for recipient users or groups. Selected values show as
// removable chips; a "Quick add" row below offers one-click pills for known groups
// and people you've shared with before (live-filtered as you type). Free entry is
// always allowed (Enter / comma). Writes comma-joined values into a hidden input so
// the existing form submit picks them up unchanged.
function initChipPicker(boxId, hiddenId, kind, suggestions) {
    const box = document.getElementById(boxId);
    const hidden = document.getElementById(hiddenId);
    if (!box || !hidden) return null;
    const icon = kind === 'user' ? '\u{1F464}' : '\u{1F465}';
    const values = [];

    const field = document.createElement('input');
    field.type = 'text'; field.className = 'chip-field';
    // Keep password managers out of this field (they ignore autocomplete="off").
    field.setAttribute('autocomplete', 'off');
    field.setAttribute('data-lpignore', 'true');    // LastPass
    field.setAttribute('data-1p-ignore', 'true');   // 1Password
    field.setAttribute('data-bwignore', 'true');    // Bitwarden
    field.setAttribute('data-form-type', 'other');  // Dashlane / generic hint
    // Avoid the word "username"/"email" in the placeholder — password managers read
    // it as a login field and force their overlay in despite data-lpignore.
    field.placeholder = kind === 'user' ? 'Type a name…' : 'Type a group…';
    box.appendChild(field);

    const palette = document.createElement('div');
    palette.className = 'chip-palette';
    box.parentNode.insertBefore(palette, box.nextSibling);

    const norm = v => { v = (v || '').trim().toLowerCase(); return kind === 'user' ? v.split('@')[0].trim() : v; };
    const sync = () => { hidden.value = values.join(','); };

    function renderChips() {
        box.querySelectorAll('.chip').forEach(c => c.remove());
        values.forEach((v, i) => {
            const chip = document.createElement('span');
            chip.className = 'chip' + (kind === 'group' ? ' chip-group' : '');
            chip.innerHTML = `<span class="chip-ic">${icon}</span>${escHtml(v)}<button type="button" class="chip-x" aria-label="Remove ${escHtml(v)}">×</button>`;
            chip.querySelector('.chip-x').addEventListener('click', e => { e.stopPropagation(); values.splice(i, 1); renderChips(); });
            box.insertBefore(chip, field);
        });
        sync(); renderPalette();
    }
    function add(v) { const n = norm(v); if (n && !values.includes(n)) { values.push(n); renderChips(); } field.value = ''; renderPalette(); }
    function renderPalette() {
        const q = norm(field.value);
        const avail = suggestions.filter(s => !values.includes(s) && (!q || s.includes(q))).slice(0, 12);
        if (!avail.length) { palette.style.display = 'none'; palette.innerHTML = ''; return; }
        palette.style.display = 'flex';
        palette.innerHTML = '<span class="chip-palette-lbl">Quick add</span>' +
            avail.map(s => `<button type="button" class="chip-add${kind === 'group' ? ' chip-add-group' : ''}" data-v="${escHtml(s)}"><span class="chip-ic">${icon}</span>${escHtml(s)}</button>`).join('');
        palette.querySelectorAll('.chip-add').forEach(b => b.addEventListener('click', e => { e.preventDefault(); add(b.dataset.v); field.focus(); }));
    }
    field.addEventListener('input', renderPalette);
    field.addEventListener('focus', () => box.classList.add('focused'));
    field.addEventListener('blur', () => box.classList.remove('focused'));
    field.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ',') { if (field.value.trim()) { e.preventDefault(); add(field.value); } }
        else if (e.key === 'Backspace' && !field.value && values.length) { values.pop(); renderChips(); }
    });
    box.addEventListener('click', () => field.focus());
    renderPalette();
    return { clear: () => { values.length = 0; renderChips(); } };
}


// Fetch typeahead sources once and wire the Create-Link recipient pickers.
async function initLinkRecipientPickers() {
    if (!document.getElementById('chips-users')) return;
    let sug = { users: [], groups: [] };
    try { const r = await fetch('/api/link-recipients'); if (r.ok) sug = await r.json(); } catch {}
    initChipPicker('chips-users', 'f-recipient-users', 'user', sug.users || []);
    initChipPicker('chips-groups', 'f-recipient-groups', 'group', sug.groups || []);
}

// Confirmation for an AUTHENTICATED (group / multi-user) link — there's no copyable
// URL; recipients find it in their portal under "Shared with me" and download as
// themselves (kernel enforces each person's own ACL).
function showSharedLinkModal(recipients) {
    const chips = (arr, kind) => (arr || []).map(x =>
        `<span class="badge" style="background:var(--surface2);margin:2px 4px 2px 0;display:inline-block">${kind}${escHtml(x)}</span>`).join('') || '<span style="color:var(--muted)">—</span>';
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `
        <div class="modal-content glass" style="max-width:480px;">
            <div class="modal-header"><h3>🔗 Link shared</h3><button class="modal-close">&times;</button></div>
            <div class="modal-body">
                <p style="color:var(--muted);font-size:13px;margin:0 0 14px">There's no copyable URL for a group or multi-user link. The people below will see it in their portal under <strong>Shared with me</strong> and download it there — each served as themselves, so the kernel enforces their own access.</p>
                <div class="form-group"><label>Users</label><div>${chips(recipients && recipients.users, '👤 ')}</div></div>
                <div class="form-group"><label>Groups</label><div>${chips(recipients && recipients.groups, '👥 ')}</div></div>
            </div>
            <div class="modal-footer" style="display:flex;justify-content:flex-end">
                <button class="btn btn-primary modal-close-btn">Done</button>
            </div>
        </div>`;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelector('.modal-close').onclick = close;
    modal.querySelector('.modal-close-btn').onclick = close;
    modal.addEventListener('click', e => { if (e.target === modal) close(); });
}

// Reveal a role-gated nav item / stat card. Null-safe on purpose: a cached
// index.html that predates a new nav item must NOT let one missing element
// throw and abort loadDashboard — which would hide every menu revealed after it.
function reveal(id, disp = 'flex') {
    const el = document.getElementById(id);
    if (el) el.style.display = disp;
}




// ── Browse folder in modal ─────────────────────────────────────────────────

async function browseFolderModal(folderPath) {

    const modal = document.createElement('div');

    modal.className = 'modal-overlay';

    modal.id = 'browse-modal';

    modal.innerHTML = `

        <div class="modal-content glass" style="max-width:700px;max-height:80vh;display:flex;flex-direction:column;">

            <div class="modal-header">

                <h3 id="browse-modal-title">📂 ${escHtml(folderPath.split('/').pop())}</h3>

                <button class="modal-close">&times;</button>

            </div>

            <div id="browse-breadcrumb" style="padding:8px 20px;font-size:12px;color:var(--muted);border-bottom:1px solid var(--border)"></div>

            <div class="modal-body" style="overflow-y:auto;flex:1;padding:0;">

                <div style="text-align:center;padding:40px"><div class="loader"></div></div>

            </div>

        </div>

    `;

    document.body.appendChild(modal);

    modal.querySelector('.modal-close').onclick = () => modal.remove();



    let rootPath = null;

    const parts = folderPath.replace(/\/$/, '').split('/');

    if (parts.length >= 4) rootPath = parts.slice(0, 4).join('/');



    let allFilesCache = null;



    async function renderLevel(currentPath) {

        modal.querySelector('#browse-modal-title').textContent = '📂 ' + currentPath.split('/').pop();

        const body = modal.querySelector('.modal-body');

        body.innerHTML = '<div style="text-align:center;padding:40px"><div class="loader"></div></div>';



        try {

            if (!allFilesCache) {

                const res  = await fetch('/api/files');

                const data = await res.json();

                allFilesCache = data.files;

            }



            const children = allFilesCache.filter(f => {

                const parent = f.file_path.replace(/\/$/, '').split('/').slice(0, -1).join('/');

                return parent === currentPath.replace(/\/$/, '');

            });



            // Breadcrumb

            const bc = modal.querySelector('#browse-breadcrumb');

            const rel = rootPath ? currentPath.replace(rootPath, '').replace(/^\//, '') : '';

            const crumbs = rel ? rel.split('/') : [];

            let bcHtml = `<span class="crumb" data-path="${escHtml(rootPath || currentPath)}" style="cursor:pointer;color:var(--accent)">🏠 Root</span>`;

            let acc = rootPath || currentPath;

            crumbs.forEach(c => {

                acc += '/' + c;

                bcHtml += ` / <span class="crumb" data-path="${escHtml(acc)}" style="cursor:pointer;color:var(--accent)">${escHtml(c)}</span>`;

            });

            bc.innerHTML = bcHtml;

            bc.querySelectorAll('.crumb').forEach(el => {

                el.addEventListener('click', () => renderLevel(el.dataset.path));

            });



            if (children.length === 0) {

                body.innerHTML = '<div class="empty" style="padding:40px">Folder is empty or not synced yet</div>';

                return;

            }



            children.sort((a, b) => {

                const aDir = a.type === 'directory', bDir = b.type === 'directory';

                if (aDir !== bDir) return aDir ? -1 : 1;

                return (a.filename || a.name).localeCompare(b.filename || b.name);

            });



            body.innerHTML = `

                <table style="width:100%">

                    <thead><tr>

                        <th style="padding:12px 16px;font-size:11px;color:var(--muted);text-transform:uppercase;border-bottom:1px solid var(--border)">Name</th>

                        <th style="padding:12px 16px;font-size:11px;color:var(--muted);text-transform:uppercase;border-bottom:1px solid var(--border)">Type</th>

                        <th style="padding:12px 16px;font-size:11px;color:var(--muted);text-transform:uppercase;border-bottom:1px solid var(--border)">Size</th>

                        <th style="padding:12px 16px;font-size:11px;color:var(--muted);text-transform:uppercase;border-bottom:1px solid var(--border)">Action</th>

                    </tr></thead>

                    <tbody>

                        ${children.map((f, idx) => {

                            const isDir = f.type === 'directory';

                            const icon  = _fileIcon(isDir);

                            const size  = isDir ? '—' : (f.size !== undefined ? `${f.size} bytes` : '—');

                            const action = isDir

                                ? `<button class="btn btn-sm btn-open-folder" data-idx="${idx}">Open</button>

                                   <button class="btn btn-sm btn-primary btn-browse-link" data-idx="${idx}">🔗 Link</button>`

                                : `<button class="btn btn-sm btn-primary btn-browse-link" data-idx="${idx}">🔗 Link</button>`;

                            return `<tr style="border-bottom:1px solid var(--border)">

                                <td style="padding:10px 16px">${icon} ${escHtml(f.filename || f.name)}</td>

                                <td style="padding:10px 16px;color:var(--muted)">${isDir ? 'Folder' : 'File'}</td>

                                <td style="padding:10px 16px;color:var(--muted)">${size}</td>

                                <td style="padding:10px 16px">${action}</td>

                            </tr>`;

                        }).join('')}

                    </tbody>

                </table>

            `;



            body.querySelectorAll('.btn-open-folder').forEach(btn => {

                btn.addEventListener('click', () => {

                    const f = children[parseInt(btn.dataset.idx, 10)];

                    renderLevel(f.file_path);

                });

            });



            body.querySelectorAll('.btn-browse-link').forEach(btn => {

                btn.addEventListener('click', () => {

                    const f = children[parseInt(btn.dataset.idx, 10)];

                    modal.remove();

                    openForLink(f.file_path, f.type || 'file');

                });

            });



        } catch (err) {

            console.error('browseFolderModal error:', err);

            body.innerHTML = '<div class="empty" style="color:var(--danger);padding:40px">Failed to load folder contents</div>';

        }

    }



    renderLevel(folderPath);

}



// ── Select item for link generation ───────────────────────────────────────

function openForLink(path, type) {

    const isDir = type === 'directory';

    document.getElementById('f-path').value = path;

    document.getElementById('f-type').value = type || 'file';

    document.getElementById('btn-create-link').disabled = false;



    const proto = document.getElementById('f-protocol');

    if (proto) {

        proto.innerHTML = isDir

            ? `<option value="https-tar">📦 HTTPS — Download as TAR.GZ</option>

               <option value="webdav">📂 WebDAV — Mount as Network Drive</option>`

            : `<option value="https">⬇ HTTPS — Direct Download</option>

               <option value="webdav">📂 WebDAV — Browse Parent Folder</option>`;

    }

    showSection('create');

}



function copyUrl(btn, url) {

    navigator.clipboard.writeText(url);

    const oldText = btn.innerText;

    btn.innerText = "Copied!";

    setTimeout(() => btn.innerText = oldText, 2000);

}



// ── Toast ──────────────────────────────────────────────────────────────────

function showToast(msg, type = 'success') {

    const toast = document.getElementById('toast');

    toast.textContent = msg;

    toast.style.background  = type === 'success' ? 'rgba(34,197,94,.15)' : 'rgba(239,68,68,.15)';

    toast.style.borderColor = type === 'success' ? 'var(--success)' : 'var(--danger)';

    toast.style.color       = type === 'success' ? 'var(--success)' : 'var(--danger)';

    toast.classList.add('show');

    setTimeout(() => toast.classList.remove('show'), 3000);

}



// ── Dashboard ──────────────────────────────────────────────────────────────

async function loadDashboard() {

    try {

        const fileRes  = await fetch('/api/files');

        if (_sessionLost(fileRes)) return window.location.href = '/login.html';

        const fileData = await fileRes.json();



        document.getElementById('display-name').textContent  = fileData.user;

        // (Total Files vanity counter removed in the dashboard redesign)



        if (fileData.can_upload) reveal('nav-upload');

        if (fileData.can_view_audit) reveal('nav-activity');

        // The "3rd-Party Access" group is always shown — it holds Shares, Upload approvals,
        // and Share requests (curating and reviewing 3rd-party access).



        // Show only top-level entries

        const topLevel = fileData.files.filter(f => {

            const parts = f.file_path.replace(/\/$/, '').split('/');

            return parts.length === 5; // /mnt/remote_tmp/<user>_dir/<item>

        });



        // Legacy dashboard card grid — replaced by the fx-explorer in "My Files".
        // The element no longer exists in index.html, so guard it: without this
        // guard, `null.innerHTML =` throws and aborts loadDashboard before the
        // links render and the 3P-Requests nav reveal further down ever run.
        const grid = document.getElementById('dataset-grid');

        if (grid) grid.innerHTML = topLevel.map(f => {

            const name  = f.filename || f.name;

            const isDir = f.type === 'directory';

            const icon  = _fileIcon(isDir);

            const size  = isDir ? 'Folder — click to browse or create link' : (f.size !== undefined ? `${f.size} bytes` : '—');

            const badge = isDir

                ? '<span class="badge badge-folder">Folder</span>'

                : '<span class="badge badge-file">File</span>';

            return `

            <div class="dataset-card" data-path="${escHtml(f.file_path)}" data-type="${f.type || 'file'}">

                <h4>${icon} ${escHtml(name)}</h4>

                <div class="meta">${badge} <span style="font-family:monospace;font-size:11px;margin-left:6px">${escHtml(f.file_path)}</span></div>

                <div class="size">${size}</div>

            </div>`;

        }).join('') || '<div class="empty">No files found</div>';



        // ── Triage dashboard: stat cards + recently-published + recent-denials ──
        // Figures derive from the SAME sources as the sidebar badges, so they can't disagree.
        try { await renderDashboard(); } catch (e) { console.error('dashboard render failed', e); }



    } catch (e) {

        console.error("Failed to load dashboard", e);

        { const eg = document.getElementById('dataset-grid'); if (eg) eg.innerHTML = '<div class="empty" style="color:var(--danger)">Failed to connect to API</div>'; }

    }

}



// Renders the triage dashboard. Counts come from the same endpoints the sidebar badges use
// (/api/uploads + /api/share-requests), so the "Needs review" figure can never disagree with them.
async function renderDashboard() {
    const [sharesR, uploadsR, requestsR, activityR] = await Promise.all([
        fetch('/api/shares').then(r => r.ok ? r.json() : { shares: [] }).catch(() => ({ shares: [] })),
        fetch('/api/uploads').then(r => r.ok ? r.json() : { uploads: [] }).catch(() => ({ uploads: [] })),
        fetch('/api/share-requests').then(r => r.ok ? r.json() : { requests: [] }).catch(() => ({ requests: [] })),
        fetch('/api/activity?outcome=denied&limit=200').then(r => r.ok ? r.json() : null).catch(() => null),
    ]);
    const shData = sharesR.shares || [];
    _sharesCache = shData;
    const now = Date.now();
    const daysLeft = s => s.expires_at ? Math.ceil((new Date(s.expires_at).getTime() - now) / 86400000) : null;

    const pendingUploads = (uploadsR.uploads || []).filter(u => u.status === 'pending').length;
    const pendingReqs    = (requestsR.requests || []).filter(r => r.status === 'pending').length;
    const needsReview    = pendingUploads + pendingReqs;

    const published  = shData.filter(s => (s.active_links || 0) > 0);
    const expiring48 = published.filter(s => { const d = daysLeft(s); return d != null && d >= 0 && d <= 2; }).length;

    const denials = activityR && activityR.events ? activityR.events.filter(e => e.outcome === 'denied') : null;
    const denials24 = denials ? denials.filter(e => (now - new Date(e.ts).getTime()) <= 86400000).length : null;

    const ICON = {
        review:    'M9 12l2 2 4-4M12 3l7 4v5c0 4.4-3 8.5-7 9.5C8 20.5 5 16.4 5 12V7l7-4z',
        published: 'M2 6a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2zM2 10h20',
        denials:   'M12 9v4M12 17h.01M10.3 3.9L2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z',
    };
    const cards = [
        { goto: 'approvals', label: 'Needs review', value: needsReview, valFg: 'var(--warning)',
          sub: 'uploads and requests waiting on you', icon: ICON.review, iconBg: 'rgba(245,158,11,.14)', iconFg: '#f59e0b', bd: 'rgba(245,158,11,.3)' },
        { goto: 'shares', label: 'Published shares', value: published.length, valFg: 'var(--success)',
          sub: `${expiring48} expire${expiring48 === 1 ? 's' : ''} within 48h`, icon: ICON.published, iconBg: 'rgba(34,197,94,.14)', iconFg: '#22c55e', bd: 'var(--border)' },
        { goto: 'activity', label: 'Denials · 24h', value: denials24 == null ? '—' : (denials24 >= 200 ? '200+' : denials24), valFg: 'var(--text)',
          sub: denials24 == null ? 'audit trail is available to VCC reviewers' : 'kernel-refused reads — usually expected', icon: ICON.denials, iconBg: 'rgba(79,142,247,.14)', iconFg: '#4f8ef7', bd: 'var(--border)' },
    ];
    const statsEl = document.getElementById('dash-stats');
    if (statsEl) {
        statsEl.innerHTML = cards.map(c => `
            <div class="dash-card" data-goto="${c.goto}" style="border-color:${c.bd}">
              <div class="dash-card-top">
                <div class="dash-card-ic" style="background:${c.iconBg};color:${c.iconFg}">
                  <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="${c.icon}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
                </div>
                <span class="dash-card-label">${escHtml(c.label)}</span>
              </div>
              <div class="dash-card-value" style="color:${c.valFg}">${escHtml(String(c.value))}</div>
              <div class="dash-card-sub">${escHtml(c.sub)}</div>
            </div>`).join('');
        statsEl.querySelectorAll('.dash-card').forEach(el => el.onclick = () => showSection(el.dataset.goto));
    }

    const recentShares = published.slice().sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0)).slice(0, 5);
    const shEl = document.getElementById('dash-recent-shares');
    if (shEl) {
        shEl.innerHTML = recentShares.length ? recentShares.map(s => {
            const d = daysLeft(s), amber = d != null && d <= 2;
            const recip = [...(s.recipient_users || []), ...(s.recipient_groups || [])].map(escHtml).join(', ') || '—';
            const exp = d == null ? '—' : `expires in ${d}d`;
            return `<div class="dash-srow" data-id="${s.id}" data-name="${escHtml(s.name)}">
                <span class="dash-dot" style="background:${amber ? '#f59e0b' : '#22c55e'}"></span>
                <div class="dash-srow-main"><div class="dash-srow-name">${escHtml(s.name)}</div><div class="dash-srow-recip">${recip}</div></div>
                <span class="dash-srow-exp" style="color:${amber ? '#f59e0b' : '#6d7288'}">${escHtml(exp)}</span>
                <span class="dash-srow-by">${escHtml(s.created_by || '—')}</span>
            </div>`;
        }).join('') : '<div class="dash-note">No published shares yet — create one under “Shares”.</div>';
        shEl.querySelectorAll('.dash-srow').forEach(r => r.onclick = () => { showSection('shares'); openShareEditModal(r.dataset.id, r.dataset.name); });
    }

    const dEl = document.getElementById('dash-recent-denials');
    if (dEl) {
        if (denials == null) {
            dEl.innerHTML = '';
        } else {
            const top = denials.slice(0, 3);
            dEl.innerHTML = top.map(e => {
                const d = e.detail || {};
                const path = e.target || d.path || '';
                const reason = d.reason || '';
                const line2 = reason ? `${path}${path ? ' · ' : ''}${reason}` : path;
                return `
                <div class="dash-drow">
                  <div class="dash-drow-top"><span class="dash-drow-event">${escHtml(e.event_type || 'denied')}</span><span class="dash-drow-actor">${escHtml(e.actor || '')}</span></div>
                  <div class="dash-drow-target">${escHtml(line2)}</div>
                </div>`;
            }).join('');
        }
    }
}

// ── TTL Update Modal ───────────────────────────────────────────────────────

function showTtlModal(linkId) {

    const modal = document.createElement('div');

    modal.className = 'modal-overlay';

    modal.innerHTML = `

        <div class="modal-content glass" style="max-width:400px;">

            <div class="modal-header">

                <h3>⏱ Update Link TTL</h3>

                <button class="modal-close">&times;</button>

            </div>

            <div class="modal-body">

                <p style="color:var(--muted);margin-bottom:16px">Set new expiry from now:</p>

                <div class="form-group">

                    <label>New TTL (hours)</label>

                    <input type="number" id="ttl-input" value="24" min="1" max="720"

                        style="background:var(--surface2);border:1px solid var(--border);color:var(--text);border-radius:7px;padding:9px 12px;font-size:13px;width:100%"/>

                </div>

            </div>

            <div class="modal-footer" style="display:flex;gap:1rem;justify-content:flex-end;">

                <button class="btn btn-secondary modal-close-btn">Cancel</button>

                <button class="btn btn-primary" id="ttl-confirm">Update</button>

            </div>

        </div>

    `;

    document.body.appendChild(modal);

    modal.querySelector('.modal-close').onclick     = () => modal.remove();

    modal.querySelector('.modal-close-btn').onclick = () => modal.remove();

    modal.querySelector('#ttl-confirm').onclick = async () => {

        const ttlH = parseInt(modal.querySelector('#ttl-input').value);

        if (!ttlH || ttlH < 1) return showToast('Invalid TTL', 'error');

        const fd = new FormData();

        fd.append('csrf_token', csrfToken);

        fd.append('link_id', linkId);

        fd.append('ttl_h', ttlH);

        try {

            const res  = await fetch('/action/link/ttl', { method: 'POST', body: fd });

            const data = await res.json();

            if (data.status === 'updated') {

                modal.remove();

                showToast(`✅ TTL updated — expires ${new Date(data.expires_at).toLocaleString()}`);

                loadDashboard();

            } else {

                showToast('❌ Failed to update TTL', 'error');

            }

        } catch { showToast('❌ Network error', 'error'); }

    };

}



document.addEventListener('DOMContentLoaded', () => {

    loadDashboard();

    initLinkRecipientPickers();



    // ── Link Generation ────────────────────────────────────────────────────

    const linkForm = document.getElementById('link-form');

    if (linkForm) {

        linkForm.addEventListener('submit', async (e) => {

            e.preventDefault();

            const formData = new FormData(linkForm);

            const u = (formData.get('recipient_users') || '').trim();
            const g = (formData.get('recipient_groups') || '').trim();
            if (!u && !g) { showToast('❌ Add at least one recipient user or group', 'error'); return; }

            try {

                const res  = await fetch('/action/link/new', { method: 'POST', body: formData });

                const data = await res.json();

                if (data.status === 'success') {

                    if (data.authenticated) {
                        showSharedLinkModal(data.recipients);
                    } else {
                        showLinkModal(data.link, data.link_type);
                    }

                    loadDashboard();

                } else {

                    showToast('❌ ' + (data.detail || 'Failed to generate link'), 'error');

                }

            } catch { showToast('❌ Network error', 'error'); }

        });

    }



    // ── File Upload ────────────────────────────────────────────────────────

    const uploadForm  = document.getElementById('upload-form');

    const uploadInput = document.getElementById('upload-file-input');

    const dropZone    = document.getElementById('drop-zone');

    const uploadProgress = document.getElementById('upload-progress');

    const uploadStatus   = document.getElementById('upload-status');

    const uploadBar      = document.getElementById('upload-bar');



    if (dropZone && uploadInput) {

        dropZone.addEventListener('click', () => uploadInput.click());

        dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('dragover'); });

        dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));

        dropZone.addEventListener('drop', (e) => {

            e.preventDefault();

            dropZone.classList.remove('dragover');

            if (e.dataTransfer.files.length) {

                uploadInput.files = e.dataTransfer.files;

                updateDropZoneLabel(e.dataTransfer.files[0].name);

            }

        });

        uploadInput.addEventListener('change', () => {

            if (uploadInput.files.length) updateDropZoneLabel(uploadInput.files[0].name);

        });

    }



    function updateDropZoneLabel(name) {

        const label = document.getElementById('drop-zone-label');

        if (label) label.textContent = `Selected: ${name}`;

        document.getElementById('btn-upload').disabled = false;

    }



    if (uploadForm) {

        uploadForm.addEventListener('submit', async (e) => {

            e.preventDefault();

            const file = uploadInput.files[0];

            if (!file) return showToast('Please select a file first.', 'error');



            const initData = new FormData();

            initData.append('filename', file.name);

            initData.append('csrf_token', csrfToken);



            let initRes;

            try {

                const r = await fetch('/action/upload/init', { method: 'POST', body: initData });

                initRes = await r.json();

                if (!initRes.upload_url) throw new Error(initRes.detail || 'Init failed');

            } catch (err) {

                showToast('❌ Upload init failed: ' + err.message, 'error');

                return;

            }



            uploadProgress.style.display = 'block';

            uploadStatus.textContent = `Uploading ${file.name}...`;

            uploadBar.style.width = '0%';



            const xhr = new XMLHttpRequest();

            xhr.open('POST', initRes.upload_url, true);

            xhr.setRequestHeader('X-Upload-Token', initRes.upload_token);

            xhr.setRequestHeader('X-Filename', initRes.filename);



            xhr.upload.onprogress = (e) => {

                if (e.lengthComputable) {

                    const pct = Math.round((e.loaded / e.total) * 100);

                    uploadBar.style.width = pct + '%';

                    uploadStatus.textContent = `Uploading ${file.name}… ${pct}%`;

                }

            };



            xhr.onload = () => {

                if (xhr.status === 200) {

                    uploadBar.style.width = '100%';

                    uploadStatus.textContent = `✅ ${file.name} uploaded!`;

                    uploadStatus.style.color = 'var(--success)';

                    uploadInput.value = '';

                    document.getElementById('drop-zone-label').textContent = 'Drag & drop a file here, or click to select';

                    document.getElementById('btn-upload').disabled = true;

                    showToast('✅ File uploaded successfully!');

                    setTimeout(() => { uploadProgress.style.display = 'none'; uploadStatus.style.color = ''; loadDashboard(); }, 2000);

                } else {

                    uploadStatus.textContent = `❌ Upload failed (${xhr.status})`;

                    uploadStatus.style.color = 'var(--danger)';

                    showToast('❌ Upload failed', 'error');

                }

            };

            xhr.onerror = () => { uploadStatus.textContent = '❌ Network error'; uploadStatus.style.color = 'var(--danger)'; showToast('❌ Network error', 'error'); };

            xhr.send(file);

        });

    }



    // ── Link Modal ─────────────────────────────────────────────────────────

    function showLinkModal(url, linkType) {

        const isWebdav  = linkType === 'webdav';

        const isArchive = linkType === 'https-tar' || linkType === 'https-zip';

        const icon  = isWebdav ? '📂' : isArchive ? '📦' : '🎉';

        const title = isWebdav ? 'WebDAV Link Generated!' : isArchive ? 'Archive Link Generated!' : 'Link Generated!';

        const label = isWebdav ? '📂 Open / Mount' : isArchive ? '📦 Download TAR' : '⬇ Download';



        // For WebDAV, also show Windows mount instructions

        const extraInfo = isWebdav ? `

            <div style="margin-top:16px;padding:12px;background:var(--surface2);border-radius:8px;font-size:12px;color:var(--muted)">

                <strong style="color:var(--text)">Mount as Windows Network Drive:</strong><br>

                In File Explorer → Map Network Drive → enter:<br>

                <code style="color:var(--accent)">${escHtml(url)}</code>

            </div>` : '';



        const modal = document.createElement('div');

        modal.className = 'modal-overlay';

        modal.innerHTML = `

            <div class="modal-content glass">

                <div class="modal-header">

                    <h3>${icon} ${title}</h3>

                    <button class="modal-close">&times;</button>

                </div>

                <div class="modal-body">

                    <p>Your link is ready:</p>

                    <div class="link-display">

                        <input type="text" value="${escHtml(url)}" readonly id="modal-link-input">

                        <button class="btn btn-primary" id="modal-copy-btn">Copy</button>

                    </div>

                    ${extraInfo}

                </div>

                <div class="modal-footer" style="display:flex;gap:1rem;justify-content:center;">

                    <a href="${escHtml(url)}" target="_blank" class="btn btn-success" style="text-decoration:none;display:inline-block;flex:1;">${label}</a>

                    <button class="btn btn-secondary modal-close-btn" style="flex:1;">Close</button>

                </div>

            </div>

        `;

        document.body.appendChild(modal);

        modal.querySelector('.modal-close').onclick     = () => modal.remove();

        modal.querySelector('.modal-close-btn').onclick = () => modal.remove();

        modal.querySelector('#modal-copy-btn').onclick  = () => {

            modal.querySelector('#modal-link-input').select();

            document.execCommand('copy');

            modal.querySelector('#modal-copy-btn').textContent = 'Copied!';

        };

    }

});


// ============================================================================
// fx-explorer — mount-rooted file explorer (setuid-lister / StarFish backed)
// ============================================================================
let fxVol = '';
let fxRel = '';
let fxCanUpload = false;
let fxSel = new Set();   // selected file_paths in the current My-Files folder view
const FX_FILE_WARN_BYTES = 5 * 1024 ** 3;    // warn on files > 5 GiB
const FX_HUGE_BYTES      = 20 * 1024 ** 3;   // red warning > 20 GiB
const STARFISH_ICON = '<svg viewBox="0 0 24 24" width="12" height="12" aria-hidden="true" style="vertical-align:-1px;margin-right:4px"><path fill="#eaa25e" stroke="#c47f3f" stroke-width="1" stroke-linejoin="round" d="M12 2 L14.09 8.26 L20.66 8.26 L15.28 12.14 L17.37 18.4 L12 14.52 L6.63 18.4 L8.72 12.14 L3.34 8.26 L9.91 8.26 Z"/></svg>';

function fxFmtSize(n) {
    if (n == null) return '—';
    const u = ['B','KB','MB','GB','TB','PB']; let i = 0, x = n;
    while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
    return x.toFixed(x >= 10 || i === 0 ? 0 : 1) + ' ' + u[i];
}
function fxFmtDate(s) { if (!s) return '—'; const d = new Date(s); return isNaN(d) ? '—' : d.toLocaleDateString(); }
// POSIX mode integer (S_IMODE) -> "drwxr-x---". Returns '' when unknown (catalog listings carry no mode).
function fxMode(mode, type) {
    if (mode == null) return '';
    const t = type === 'directory' ? 'd' : type === 'symlink' ? 'l' : '-';
    const rwx = n => (n & 4 ? 'r' : '-') + (n & 2 ? 'w' : '-') + (n & 1 ? 'x' : '-');
    return t + rwx((mode >> 6) & 7) + rwx((mode >> 3) & 7) + rwx(mode & 7);
}
function fxFmtBytes(n) {
    if (n == null) return 'an unknown size';
    const u = ['B','KB','MB','GB','TB','PB']; let i = 0, x = n;
    while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
    return x.toFixed(x >= 10 || i === 0 ? 0 : 1) + ' ' + u[i];
}

async function fxNavigate(vol, rel) {
    fxVol = vol || ''; fxRel = rel || '';
    fxSel = new Set();   // selection is per-folder
    const list = document.getElementById('fx-list');
    if (!list) return;
    list.innerHTML = '<div class="fx-empty"><div class="loader"></div></div>';
    try {
        const url = fxVol ? `/api/files?vol=${encodeURIComponent(fxVol)}&path=${encodeURIComponent(fxRel)}` : '/api/files';
        const res = await fetch(url);
        if (_sessionLost(res)) { window.location.href = '/action/login'; return; }
        const data = await res.json();
        if (typeof data.can_upload === 'boolean') fxCanUpload = data.can_upload;
        fxRender(data);
    } catch (err) {
        console.error('explorer error:', err);
        list.innerHTML = '<div class="fx-empty" style="color:var(--danger)">Failed to load this folder.</div>';
    }
}

function fxRender(data) {
    const atRoot = !fxVol;
    const bc = document.getElementById('fx-breadcrumb');
    let html = `<span class="fx-crumb" data-vol="" data-rel="">🗄️ Volumes</span>`;
    if (fxVol) {
        const volLabel = fxVol.startsWith('nfs:') ? (fxVol.slice(4).replace(/^\//,'') || fxVol) : fxVol;
        html += ` <span class="fx-sep">/</span> <span class="fx-crumb" data-vol="${escHtml(fxVol)}" data-rel="">${escHtml(volLabel)}</span>`;
        let acc = '';
        (fxRel ? fxRel.split('/') : []).forEach(c => {
            acc = acc ? acc + '/' + c : c;
            html += ` <span class="fx-sep">/</span> <span class="fx-crumb" data-vol="${escHtml(fxVol)}" data-rel="${escHtml(acc)}">${escHtml(c)}</span>`;
        });
    }
    bc.innerHTML = html;
    bc.querySelectorAll('.fx-crumb').forEach(el => el.addEventListener('click', () => fxNavigate(el.dataset.vol, el.dataset.rel)));

    const up = document.getElementById('fx-up');
    up.disabled = atRoot;
    up.onclick = () => { if (!fxRel) fxNavigate('', ''); else fxNavigate(fxVol, fxRel.split('/').slice(0, -1).join('/')); };

    const upBtn = document.getElementById('fx-upload');
    const canUploadHere = fxCanUpload && fxVol.startsWith('nfs:') && !atRoot;
    upBtn.style.display = canUploadHere ? 'inline-flex' : 'none';
    if (canUploadHere) {
        const input = document.getElementById('fx-upload-input');
        upBtn.onclick = () => input.click();
        input.onchange = async () => {
            const f = input.files[0]; if (!f) return;
            const mount = fxVol.slice(4);
            const dir = fxRel ? mount + '/' + fxRel : mount;
            const fd = new FormData();
            fd.append('dir_path', dir); fd.append('csrf_token', csrfToken); fd.append('file', f);
            upBtn.textContent = '⬆ Uploading…'; upBtn.disabled = true;
            try {
                const r = await fetch('/action/upload/nfs', { method: 'POST', body: fd });
                if (r.ok) fxNavigate(fxVol, fxRel);
                else { const e = await r.json().catch(() => ({})); alert('Upload failed: ' + (e.error || e.detail || r.status)); }
            } finally { input.value = ''; upBtn.textContent = '⬆ Upload'; upBtn.disabled = false; }
        };
    }

    const files = (data.files || []).slice().sort((a, b) => {
        const ad = a.type === 'directory', bd = b.type === 'directory';
        if (ad !== bd) return ad ? -1 : 1;
        return (a.name || '').localeCompare(b.name || '');
    });
    const list = document.getElementById('fx-list');
    if (!files.length) { list.innerHTML = `<div class="fx-empty">${atRoot ? 'No volumes available.' : 'This folder is empty.'}</div>`; return; }

    const rows = files.map((f, i) => {
        if (atRoot) {
            const pending = f.pending === true;
            const isNfs = f.tier === 'nfs';
            const icon = pending ? '🔒' : '🗄️';
            const tag = isNfs ? `<span class="fx-tag">${pending ? 'pending scan' : 'NetApp NFS'}</span>` : `<span class="fx-tag">${STARFISH_ICON}Lustre</span>`;
            return `<tr class="fx-row ${pending ? 'is-locked' : 'is-dir'}" data-i="${i}">
                <td></td>
                <td><span class="fx-name"><span class="fx-icon">${icon}</span>${escHtml(f.name)}${tag}</span></td>
                <td class="fx-muted">${isNfs ? 'NetApp NFS volume' : 'Lustre volume'}</td>
                <td class="fx-muted">—</td><td class="fx-muted fx-mono">${escHtml(f.file_path)}</td><td></td></tr>`;
        }
        const isDir = f.type === 'directory';
        const dl = isDir
            ? `<button class="btn btn-sm fx-dl fx-dl-folder" data-path="${escHtml(f.file_path)}" data-name="${escHtml(f.name)}">⬇ Download</button>`
            : (f.size != null && f.size > FX_FILE_WARN_BYTES)
                ? `<button class="btn btn-sm fx-dl fx-dl-bigfile" data-path="${escHtml(f.file_path)}" data-name="${escHtml(f.name)}" data-size="${f.size}">⬇ Download</button>`
                : `<a class="btn btn-sm fx-dl" href="/action/download?path=${encodeURIComponent(f.file_path)}" download>⬇ Download</a>`;
        const checked = fxSel.has(f.file_path) ? ' checked' : '';
        // The kernel's own read verdict for this user: an unreadable entry can't be downloaded or
        // hardlinked into a share, so it's dimmed, flagged "no read", and its actions are withheld.
        const noRead = f.readable === false && !isDir;
        return `<tr class="fx-row ${isDir ? 'is-dir' : ''}${noRead ? ' fx-noread' : ''}" data-i="${i}">
            <td><input type="checkbox" class="fx-sel" data-i="${i}"${checked}${noRead ? ' disabled' : ''}></td>
            <td><span class="fx-name">${_fileIcon(isDir)}<span>${escHtml(f.name)}${noRead ? '<span class="fx-noread-badge">no read</span>' : ''}</span></span></td>
            <td class="fx-muted">${isDir ? 'Folder' : 'File'}</td>
            <td class="fx-muted">${isDir ? '—' : fxFmtSize(f.size)}</td>
            <td class="fx-muted">${fxFmtDate(f.mtime)}</td>
            <td class="fx-muted fx-mono" title="POSIX mode — what actually decides access">${escHtml(fxMode(f.mode, f.type) || '—')}</td>
            <td style="text-align:right;white-space:nowrap">${noRead ? '' : dl + `<button class="btn btn-sm btn-primary fx-link" data-i="${i}" style="margin-left:6px">🔗 Link</button>`}</td></tr>`;
    }).join('');

    const selHead = atRoot ? '<th></th>' : '<th style="width:32px"><input type="checkbox" id="fx-selall" title="Select all"></th>';
    const selbar = atRoot ? '' :
        `<div id="fx-selbar" class="fx-selbar" style="display:none">
            <span id="fx-selcount">0 selected</span>
            <div style="flex:1"></div>
            <select id="fx-addshare" class="fx-addshare"><option value="">Add to share…</option></select>
            <button class="btn btn-sm btn-primary" id="fx-add-go">Add</button>
            <button class="btn btn-sm" id="fx-selclear">Clear</button>
         </div>`;
    const permHead = atRoot ? '' : '<th>Permissions</th>';
    list.innerHTML = selbar + `<table class="fx-table"><thead><tr>${selHead}<th>Name</th><th>Type</th><th>Size</th><th>${atRoot ? 'Path' : 'Modified'}</th>${permHead}<th style="text-align:right">${atRoot ? '' : 'Actions'}</th></tr></thead><tbody>${rows}</tbody></table>`;

    list.querySelectorAll('.fx-row.is-dir .fx-name').forEach(el => {
        const f = files[parseInt(el.closest('.fx-row').dataset.i, 10)];
        el.addEventListener('click', () => atRoot ? fxNavigate(f.vol, f.rel_path || '') : fxNavigate(fxVol, f.rel_path));
    });
    list.querySelectorAll('.fx-link').forEach(btn => {
        btn.addEventListener('click', (e) => { e.stopPropagation(); const f = files[parseInt(btn.dataset.i, 10)]; openForLink(f.file_path, f.type || 'file'); });
    });

    if (!atRoot) {
        const selbarEl = document.getElementById('fx-selbar');
        const countEl  = document.getElementById('fx-selcount');
        const selall   = document.getElementById('fx-selall');
        const refresh = () => {
            const n = fxSel.size;
            selbarEl.style.display = n ? 'flex' : 'none';
            countEl.textContent = n + ' selected';
            if (selall) selall.checked = n > 0 && n === files.length;
        };
        list.querySelectorAll('.fx-sel').forEach(cb => {
            cb.addEventListener('change', () => {
                const f = files[parseInt(cb.dataset.i, 10)];
                if (cb.checked) fxSel.add(f.file_path); else fxSel.delete(f.file_path);
                refresh();
            });
        });
        if (selall) selall.addEventListener('change', () => {
            fxSel = new Set();
            if (selall.checked) files.forEach(f => fxSel.add(f.file_path));
            list.querySelectorAll('.fx-sel').forEach(cb => { cb.checked = selall.checked; });
            refresh();
        });
        document.getElementById('fx-selclear').addEventListener('click', () => {
            fxSel = new Set();
            list.querySelectorAll('.fx-sel').forEach(cb => { cb.checked = false; });
            if (selall) selall.checked = false;
            refresh();
        });
        const byPath = new Map(files.map(f => [f.file_path, f]));
        // [REVIEW FINDING] Add ticked files straight to a share — no need to open the editor and re-navigate.
        const shareSel = document.getElementById('fx-addshare');
        const fillShares = shares => {
            shareSel.innerHTML = '<option value="">Add to share…</option>'
                + shares.map(s => `<option value="${s.id}">${escHtml(s.name)}</option>`).join('')
                + '<option value="__new__">— New share from selection —</option>';
        };
        if (_sharesCache && _sharesCache.length) fillShares(_sharesCache);
        else fetch('/api/shares').then(r => r.json()).then(d => { _sharesCache = d.shares || []; fillShares(_sharesCache); }).catch(() => fillShares([]));
        document.getElementById('fx-add-go').addEventListener('click', async () => {
            const paths = [...fxSel]; if (!paths.length) return;
            const val = shareSel.value;
            if (!val) { showToast('Pick a share first', 'error'); return; }
            if (val === '__new__') {
                openNewShareModal({ add_files: paths.map(p => ({ path: p, name: (byPath.get(p) || {}).name || p.split('/').pop(), type: (byPath.get(p) || {}).type || 'file' })) });
                return;
            }
            const fd = new FormData(); paths.forEach(p => fd.append('paths', p)); fd.append('csrf_token', csrfToken);
            const res = await fetch(`/action/share/${val}/add`, { method: 'POST', body: fd });
            const d = await res.json().catch(() => ({}));
            if (res.ok) { showToast(`✅ Added ${d.added || 0} to the share${(d.skipped || []).length ? ` · ${d.skipped.length} skipped (unreadable at source)` : ''}`); fxSel = new Set(); fxNavigate(fxVol, fxRel); }
            else showToast(d.detail || 'Add failed', 'error');
        });
        refresh();
    }
}

function downloadWarnModal({ name, sizeInfo, isFolder, url, fname }) {
    document.querySelectorAll('#dl-warn-modal').forEach(m => m.remove());
    const huge = sizeInfo && (sizeInfo.capped || (sizeInfo.bytes || 0) > FX_HUGE_BYTES);
    const sizeText = sizeInfo
        ? (sizeInfo.capped
            ? `at least <strong>${fxFmtBytes(sizeInfo.bytes)}</strong> across ${(sizeInfo.files || 0).toLocaleString()}+ files — and still counting, so likely much larger`
            : `<strong>${fxFmtBytes(sizeInfo.bytes)}</strong>${isFolder ? ` across ${(sizeInfo.files || 0).toLocaleString()} files` : ''}`)
        : 'an unknown size';
    const modal = document.createElement('div');
    modal.className = 'modal-overlay'; modal.id = 'dl-warn-modal';
    modal.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;z-index:9999';
    modal.innerHTML = `<div class="card" style="max-width:480px;width:90%;padding:24px">
        <h3 style="margin-top:0">${huge ? '🛑' : '⚠️'} Download “${escHtml(name)}”?</h3>
        <p style="font-size:13px;color:var(--muted)">This ${isFolder ? 'folder archives to a single <code>.tar.gz</code> and is' : 'file is'} ${sizeText}.${huge ? ' <strong style="color:var(--danger)">That is very large</strong> — it may take a long time, saturate the network, and fill your disk.' : ' The download may take a while.'}</p>
        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:18px">
            <button class="btn btn-sm btn-secondary" id="dlw-cancel">Cancel</button>
            <button class="btn btn-sm ${huge ? 'btn-danger' : 'btn-primary'}" id="dlw-go">⬇ Download anyway</button>
        </div></div>`;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelector('#dlw-cancel').onclick = close;
    modal.addEventListener('click', ev => { if (ev.target === modal) close(); });
    modal.querySelector('#dlw-go').onclick = () => { const a = document.createElement('a'); a.href = url; a.download = fname; document.body.appendChild(a); a.click(); a.remove(); close(); };
}
async function warnFolderDownload(path, name) {
    document.querySelectorAll('#dl-warn-modal').forEach(m => m.remove());
    const measuring = document.createElement('div');
    measuring.className = 'modal-overlay'; measuring.id = 'dl-warn-modal';
    measuring.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;z-index:9999';
    measuring.innerHTML = `<div class="card" style="max-width:420px;width:90%;padding:28px;text-align:center"><div class="loader"></div><p style="color:var(--muted);font-size:13px;margin:12px 0 0">Measuring “${escHtml(name)}”…</p></div>`;
    document.body.appendChild(measuring);
    let sizeInfo = null;
    try { const r = await fetch('/action/folder-size?path=' + encodeURIComponent(path)); if (r.ok) sizeInfo = await r.json(); } catch (e) {}
    measuring.remove();
    downloadWarnModal({ name, sizeInfo, isFolder: true, url: '/action/download-archive?path=' + encodeURIComponent(path), fname: name + '.tar.gz' });
}
function warnLargeFile(path, name, size) {
    downloadWarnModal({ name, sizeInfo: { bytes: size, files: 1, capped: false }, isFolder: false, url: '/action/download?path=' + encodeURIComponent(path), fname: name });
}

// delegated download actions + load the explorer when My Files is opened
document.addEventListener('click', (e) => {
    const dlFolder = e.target.closest('.fx-dl-folder');
    if (dlFolder) { e.preventDefault(); warnFolderDownload(dlFolder.dataset.path, dlFolder.dataset.name); return; }
    const dlBig = e.target.closest('.fx-dl-bigfile');
    if (dlBig) { e.preventDefault(); warnLargeFile(dlBig.dataset.path, dlBig.dataset.name, parseInt(dlBig.dataset.size, 10)); return; }
    const showBtn = e.target.closest('.btn-show');
    if (showBtn) { showSection('datasets'); fxNavigate(showBtn.dataset.vol, showBtn.dataset.rel || ''); return; }
    const navDs = e.target.closest('#nav-datasets');
    if (navDs) { setTimeout(() => fxNavigate(fxVol || '', fxRel || ''), 0); }
});
