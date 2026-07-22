// ============================================================================
// External (3P) portal — sidebar + 3 sections (My Files / Download Links /
// Pending Requests), styled like the internal portal. 3P users only ever SEE
// files their account can read (kernel-enforced by the setuid lister) and can
// never self-serve — every item is REQUESTED and an approver grants a link.
// ============================================================================
function getCookie(name) {
    const value = `; ${document.cookie}`;
    const parts = value.split(`; ${name}=`);
    if (parts.length === 2) return parts.pop().split(';').shift();
    return "";
}
const csrfToken = getCookie("fex_csrf");

// ── section navigation ──────────────────────────────────────────────────────
function showSection(sec) {
    document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    document.getElementById('section-' + sec)?.classList.add('active');
    document.getElementById('nav-' + sec)?.classList.add('active');
}
document.addEventListener('click', (e) => {
    const nav = e.target.closest('.nav-item');
    if (nav && nav.dataset.section) showSection(nav.dataset.section);
});

// ── fx-explorer (Request variant) ───────────────────────────────────────────
let fxVol = '';
let fxRel = '';
const STARFISH_ICON = '<svg viewBox="0 0 24 24" width="12" height="12" aria-hidden="true" style="vertical-align:-1px;margin-right:4px"><path fill="#eaa25e" stroke="#c47f3f" stroke-width="1" stroke-linejoin="round" d="M12 2 L14.09 8.26 L20.66 8.26 L15.28 12.14 L17.37 18.4 L12 14.52 L6.63 18.4 L8.72 12.14 L3.34 8.26 L9.91 8.26 Z"/></svg>';
function fxFmtSize(n) { if (n == null) return '—'; const u = ['B','KB','MB','GB','TB','PB']; let i=0,x=n; while(x>=1024&&i<u.length-1){x/=1024;i++;} return x.toFixed(x>=10||i===0?0:1)+' '+u[i]; }
function fxFmtDate(s) { if (!s) return '—'; const d = new Date(s); return isNaN(d)?'—':d.toLocaleDateString(); }

async function fxNavigate(vol, rel) {
    fxVol = vol || ''; fxRel = rel || '';
    const list = document.getElementById('fx-list'); if (!list) return;
    list.innerHTML = '<div class="fx-empty"><div class="loader"></div></div>';
    try {
        const url = fxVol ? `/api/files?vol=${encodeURIComponent(fxVol)}&path=${encodeURIComponent(fxRel)}` : '/api/files';
        const res = await fetch(url);
        if (res.status === 401) { window.location.href = '/login.html'; return; }
        const data = await res.json();
        const nameEl = document.getElementById('display-name'); if (nameEl && data.user) nameEl.textContent = data.user;
        fxRender(data);
    } catch (err) { console.error('explorer error:', err); list.innerHTML = '<div class="fx-empty" style="color:var(--danger)">Failed to load this folder.</div>'; }
}

function fxRender(data) {
    const atRoot = !fxVol;
    const bc = document.getElementById('fx-breadcrumb');
    let html = `<span class="fx-crumb" data-vol="" data-rel="">🗄️ Volumes</span>`;
    if (fxVol) {
        const volLabel = fxVol.startsWith('nfs:') ? (fxVol.slice(4).replace(/^\//,'') || fxVol) : fxVol;
        html += ` <span class="fx-sep">/</span> <span class="fx-crumb" data-vol="${fxVol}" data-rel="">${volLabel}</span>`;
        let acc = '';
        (fxRel ? fxRel.split('/') : []).forEach(c => { acc = acc ? acc + '/' + c : c; html += ` <span class="fx-sep">/</span> <span class="fx-crumb" data-vol="${fxVol}" data-rel="${acc}">${c}</span>`; });
    }
    bc.innerHTML = html;
    bc.querySelectorAll('.fx-crumb').forEach(el => el.addEventListener('click', () => fxNavigate(el.dataset.vol, el.dataset.rel)));
    const up = document.getElementById('fx-up'); up.disabled = atRoot;
    up.onclick = () => { if (!fxRel) fxNavigate('', ''); else fxNavigate(fxVol, fxRel.split('/').slice(0, -1).join('/')); };

    const files = (data.files || []).slice().sort((a, b) => { const ad = a.type === 'directory', bd = b.type === 'directory'; if (ad !== bd) return ad ? -1 : 1; return (a.name || '').localeCompare(b.name || ''); });
    const list = document.getElementById('fx-list');
    if (!files.length) { list.innerHTML = `<div class="fx-empty">${atRoot ? 'No volumes available.' : 'Nothing here you can access.'}</div>`; return; }

    const rows = files.map((f, i) => {
        if (atRoot) {
            const isNfs = f.tier === 'nfs';
            const tag = isNfs ? `<span class="fx-tag">NetApp NFS</span>` : `<span class="fx-tag">${STARFISH_ICON}Lustre</span>`;
            return `<tr class="fx-row is-dir" data-i="${i}"><td><span class="fx-name"><span class="fx-icon">🗄️</span>${f.name}${tag}</span></td><td class="fx-muted">${isNfs ? 'NetApp NFS volume' : 'Lustre volume'}</td><td class="fx-muted">—</td><td class="fx-muted">—</td><td></td></tr>`;
        }
        const isDir = f.type === 'directory';
        return `<tr class="fx-row ${isDir ? 'is-dir' : ''}" data-i="${i}"><td><span class="fx-name"><span class="fx-icon">${isDir ? '📁' : '📄'}</span>${f.name}</span></td><td class="fx-muted">${isDir ? 'Folder' : 'File'}</td><td class="fx-muted">${isDir ? '—' : fxFmtSize(f.size)}</td><td class="fx-muted">${fxFmtDate(f.mtime)}</td><td style="text-align:right"><button class="btn btn-sm btn-primary fx-req" data-i="${i}">Request</button></td></tr>`;
    }).join('');

    list.innerHTML = `<table class="fx-table"><thead><tr><th>Name</th><th>Type</th><th>Size</th><th>${atRoot ? '' : 'Modified'}</th><th style="text-align:right">${atRoot ? '' : 'Action'}</th></tr></thead><tbody>${rows}</tbody></table>`;
    list.querySelectorAll('.fx-row.is-dir .fx-name').forEach(el => { const f = files[parseInt(el.closest('.fx-row').dataset.i, 10)]; el.addEventListener('click', () => atRoot ? fxNavigate(f.vol, f.rel_path || '') : fxNavigate(fxVol, f.rel_path)); });
    list.querySelectorAll('.fx-req').forEach(btn => { const f = files[parseInt(btn.dataset.i, 10)]; btn.addEventListener('click', (e) => { e.stopPropagation(); showFolderRequestModal(f.file_path); }); });
}

// ── dashboard: explorer + the two request-backed sections ───────────────────
async function loadDashboard() {
    await fxNavigate('', '');
    try {
        const reqData = await fetch('/api/requests').then(r => r.json()).catch(() => ({ requests: [] }));
        const reqs = reqData.requests || [];
        const linksBody = document.querySelector('#links-table tbody');
        const pendBody  = document.querySelector('#pending-table tbody');
        linksBody.innerHTML = ''; pendBody.innerHTML = '';

        const approved = reqs.filter(r => r.status === 'approved' && r.dm_token);
        const pending  = reqs.filter(r => r.status !== 'approved');

        approved.forEach(r => {
            const fileBase = (r.file_path || '').split('/').pop();
            let url, label;
            if (r.link_type === 'webdav')         { url = `/dav/${r.dm_token}/`;              label = '📂 Browse / Mount'; }
            else if (r.link_type === 'https-tar') { url = `/dl-archive/${r.dm_token}?fmt=tar`; label = '📦 Download TAR'; }
            else                                  { url = `/dl/${r.dm_token}`;                label = '⬇ Download'; }
            const exp = r.expires_at ? new Date(r.expires_at).toLocaleString() : '—';
            const tr = document.createElement('tr');
            tr.innerHTML = `<td>${fileBase}</td><td>${r.link_type}</td><td>${exp}</td><td><a href="${url}" class="btn btn-sm btn-primary" style="text-decoration:none" target="_blank">${label}</a></td>`;
            linksBody.appendChild(tr);
        });
        if (!approved.length) linksBody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--muted)">No download links yet.</td></tr>';

        pending.forEach(r => {
            const fileBase = (r.file_path || '').split('/').pop();
            const badge = r.status === 'denied' ? 'badge-revoked' : 'badge-pending';
            const note  = r.status === 'pending' ? '<i>Awaiting review</i>' : (r.review_comment || '—');
            const tr = document.createElement('tr');
            tr.innerHTML = `<td>${fileBase}</td><td><span class="badge ${badge}">${r.status}</span></td><td>${note}</td>`;
            pendBody.appendChild(tr);
        });
        if (!pending.length) pendBody.innerHTML = '<tr><td colspan="3" style="text-align:center;color:var(--muted)">No pending requests.</td></tr>';
    } catch (e) { console.error('loadDashboard', e); }
}

// ── request flow ────────────────────────────────────────────────────────────
async function submitRequest(formData) {
    try {
        const res = await fetch('/action/request/new', { method: 'POST', body: formData });
        const data = await res.json().catch(() => ({}));
        if (res.ok) { showToast('✅ Request submitted — awaiting approval'); loadDashboard(); }
        else { showToast('❌ ' + (data.detail || 'Failed to submit request'), 'error'); }
    } catch (err) { showToast('❌ Network error', 'error'); }
}

function showFolderRequestModal(targetPath) {
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;z-index:9999';
    modal.innerHTML = `
        <div class="card" style="max-width:440px;width:90%;padding:24px">
            <h3 style="margin-top:0">📦 Request access</h3>
            <p style="font-size:12px;color:var(--muted);word-break:break-all">${targetPath}</p>
            <div style="margin-bottom:12px">
                <label style="font-size:12px;display:block;margin-bottom:4px">Access type</label>
                <select id="req-type" style="width:100%;padding:.45rem">
                    <option value="https">HTTPS (download)</option>
                    <option value="https-tar">TAR (folder archive)</option>
                    <option value="webdav">WebDAV (browse / mount)</option>
                </select>
            </div>
            <div style="margin-bottom:12px">
                <label style="font-size:12px;display:block;margin-bottom:4px">Justification (min 10 chars)</label>
                <input id="req-just" type="text" style="width:100%;padding:.45rem" minlength="10" required>
            </div>
            <div style="margin-bottom:16px">
                <label style="font-size:12px;display:block;margin-bottom:4px">TTL (hours)</label>
                <input id="req-ttl" type="number" value="24" min="1" max="168" style="width:100%;padding:.45rem">
            </div>
            <div style="display:flex;gap:.5rem;justify-content:flex-end">
                <button class="btn btn-sm btn-secondary" id="req-cancel">Cancel</button>
                <button class="btn btn-sm btn-primary" id="req-submit">Submit Request</button>
            </div>
        </div>`;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelector('#req-cancel').onclick = close;
    modal.addEventListener('click', ev => { if (ev.target === modal) close(); });
    modal.querySelector('#req-submit').onclick = async () => {
        const just = modal.querySelector('#req-just').value;
        if (just.length < 10) { showToast('❌ Justification must be at least 10 characters', 'error'); return; }
        const fd = new FormData();
        fd.append('csrf_token', csrfToken);
        fd.append('file_path', targetPath);
        fd.append('link_type', modal.querySelector('#req-type').value);
        fd.append('justification', just);
        fd.append('ttl_h', modal.querySelector('#req-ttl').value);
        close();
        await submitRequest(fd);
    };
}

function showToast(msg, type = 'success') {
    let toast = document.getElementById('toast');
    if (!toast) { toast = document.createElement('div'); toast.id = 'toast'; document.body.appendChild(toast); }
    toast.textContent = msg;
    toast.style.borderColor = type === 'success' ? '#22c55e' : '#ef4444';
    toast.style.color       = type === 'success' ? '#22c55e' : '#ef4444';
    toast.classList.add('show'); toast.style.opacity = '1';
    setTimeout(() => { toast.classList.remove('show'); toast.style.opacity = '0'; }, 3000);
}

document.addEventListener('DOMContentLoaded', loadDashboard);
