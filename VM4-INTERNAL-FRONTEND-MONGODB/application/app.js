function getCookie(name) {

    const value = `; ${document.cookie}`;

    const parts = value.split(`; ${name}=`);

    if (parts.length === 2) return parts.pop().split(';').shift();

    return "";

}



const csrfToken = getCookie("fex_csrf");



document.addEventListener('DOMContentLoaded', () => {

    const csrfField = document.getElementById('csrf_create_link');

    if (csrfField) csrfField.value = csrfToken;

});



// ── Global click delegation ────────────────────────────────────────────────

document.addEventListener('click', (e) => {

    // Close any open action menus

    if (!e.target.closest('.action-menu') && !e.target.closest('.dataset-card')) {

        document.querySelectorAll('.action-menu').forEach(m => m.remove());

    }



    const navItem = e.target.closest('.nav-item');

    if (navItem && navItem.dataset.section) showSection(navItem.dataset.section);



    if (e.target.closest('#btn-new-link')) showSection('create');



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

}



// ── Activity (immutable audit trail, VCC-only) ──────────────────────────────
async function loadActivity() {
    const body = document.getElementById('activity-body');
    if (!body) return;
    const params = new URLSearchParams();
    const actor    = (document.getElementById('act-actor')    || {}).value || '';
    const target   = (document.getElementById('act-target')   || {}).value || '';
    const category = (document.getElementById('act-category') || {}).value || '';
    const outcome  = (document.getElementById('act-outcome')  || {}).value || '';
    if (actor.trim())  params.set('actor', actor.trim());
    if (target.trim()) params.set('target', target.trim());
    if (category)      params.set('category', category);
    if (outcome)       params.set('outcome', outcome);
    params.set('limit', '200');
    document.getElementById('act-export').href =
        '/action/activity/export?format=csv&' + params.toString();
    body.innerHTML = '<tr><td colspan="7" class="empty"><div class="loader"></div></td></tr>';
    let res;
    try { res = await fetch('/api/activity?' + params.toString()); }
    catch (e) { body.innerHTML = '<tr><td colspan="7" class="empty">Failed to load</td></tr>'; return; }
    if (res.status === 401) { window.location.href = '/login.html'; return; }
    if (!res.ok) { body.innerHTML = '<tr><td colspan="7" class="empty">Not available</td></tr>'; return; }
    const data = await res.json();
    const rows = data.events || [];
    const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g,
        c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const col = o => o === 'denied' ? '#c0392b' : (o === 'error' ? '#b9770e' : '#1e8449');
    const fmtTs = t => esc(String(t || '').replace('T', ' ').replace(/\..*$/, '').replace('Z', ''));
    body.innerHTML = rows.length ? rows.map(r => `
        <tr>
            <td style="font-family:monospace;font-size:12px;white-space:nowrap;">${fmtTs(r.ts)}</td>
            <td style="font-family:monospace;font-size:12px;">${esc(r.event_type)}</td>
            <td><span style="color:${col(r.outcome)};font-weight:600;">${esc(r.outcome)}</span></td>
            <td>${esc(r.actor || '—')}</td>
            <td>${esc(r.source || '')}</td>
            <td style="font-family:monospace;font-size:12px;">${esc(r.ip || '')}</td>
            <td style="font-family:monospace;font-size:12px;word-break:break-all;">${esc(r.target || '')}</td>
        </tr>`).join('') : '<tr><td colspan="7" class="empty">No activity yet</td></tr>';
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



// ── Browse folder in modal ─────────────────────────────────────────────────

async function browseFolderModal(folderPath) {

    const modal = document.createElement('div');

    modal.className = 'modal-overlay';

    modal.id = 'browse-modal';

    modal.innerHTML = `

        <div class="modal-content glass" style="max-width:700px;max-height:80vh;display:flex;flex-direction:column;">

            <div class="modal-header">

                <h3 id="browse-modal-title">📂 ${folderPath.split('/').pop()}</h3>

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

            let bcHtml = `<span class="crumb" data-path="${rootPath || currentPath}" style="cursor:pointer;color:var(--accent)">🏠 Root</span>`;

            let acc = rootPath || currentPath;

            crumbs.forEach(c => {

                acc += '/' + c;

                bcHtml += ` / <span class="crumb" data-path="${acc}" style="cursor:pointer;color:var(--accent)">${c}</span>`;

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

                            const icon  = isDir ? '📁' : '📄';

                            const size  = isDir ? '—' : (f.size !== undefined ? `${f.size} bytes` : '—');

                            const action = isDir

                                ? `<button class="btn btn-sm btn-open-folder" data-idx="${idx}">Open</button>

                                   <button class="btn btn-sm btn-primary btn-browse-link" data-idx="${idx}">🔗 Link</button>`

                                : `<button class="btn btn-sm btn-primary btn-browse-link" data-idx="${idx}">🔗 Link</button>`;

                            return `<tr style="border-bottom:1px solid var(--border)">

                                <td style="padding:10px 16px">${icon} ${f.filename || f.name}</td>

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

        if (fileRes.status === 401) return window.location.href = '/login.html';

        const fileData = await fileRes.json();



        document.getElementById('display-name').textContent  = fileData.user;

        document.getElementById('stat-datasets').textContent = fileData.files.length;



        if (fileData.can_upload) document.getElementById('nav-upload').style.display = 'flex';

        if (fileData.can_view_audit) document.getElementById('nav-activity').style.display = 'flex';



        // Show only top-level entries

        const topLevel = fileData.files.filter(f => {

            const parts = f.file_path.replace(/\/$/, '').split('/');

            return parts.length === 5; // /mnt/remote_tmp/<user>_dir/<item>

        });



        const grid = document.getElementById('dataset-grid');

        grid.innerHTML = topLevel.map(f => {

            const name  = f.filename || f.name;

            const isDir = f.type === 'directory';

            const icon  = isDir ? '📁' : '📄';

            const size  = isDir ? 'Folder — click to browse or create link' : (f.size !== undefined ? `${f.size} bytes` : '—');

            const badge = isDir

                ? '<span class="badge badge-folder">Folder</span>'

                : '<span class="badge badge-file">File</span>';

            return `

            <div class="dataset-card" data-path="${f.file_path}" data-type="${f.type || 'file'}">

                <h4>${icon} ${name}</h4>

                <div class="meta">${badge} <span style="font-family:monospace;font-size:11px;margin-left:6px">${f.file_path}</span></div>

                <div class="size">${size}</div>

            </div>`;

        }).join('') || '<div class="empty">No files found</div>';



        // ── Links ──────────────────────────────────────────────────────────

        const linkRes  = await fetch('/api/links');

        const linkData = await linkRes.json();

        const activeCount = linkData.links.filter(l => l.status === 'active').length;

        document.getElementById('stat-active').textContent = activeCount;



        const linkTbody   = document.getElementById('links-body');

        const recentTbody = document.getElementById('recent-links-body');



        const renderLinkRow = (l, includeActions) => {

            const fileBase   = l.file_path.split('/').pop();

            const badgeClass = l.status === 'active' ? 'badge-active' : 'badge-revoked';

            const isWebdav   = l.link_type === 'webdav';

            const isArchive  = l.link_type === 'https-tar' || l.link_type === 'https-zip';



            let actionBtn = '';

            if (l.status === 'active' && l.dm_token) {

                const baseUrl = window.location.protocol + '//' + window.location.host;

                let dlUrl, label;

                if (isWebdav) {

                    dlUrl = `${baseUrl}/dav/${l.dm_token}/`;

                    label = '📂 Browse / Mount';

                } else if (isArchive) {

                    dlUrl = `${baseUrl}/dl-archive/${l.dm_token}?fmt=tar`;

                    label = '📦 Download TAR';

                } else {

                    dlUrl = `${baseUrl}/dl/${l.dm_token}`;

                    label = '⬇ Download';

                }

                actionBtn = `<a href="${dlUrl}" target="_blank" class="btn btn-sm btn-success" style="text-decoration:none;">${label}</a>`;

            }



            const ttlBtn = l.status === 'active'

                ? `<button class="btn btn-sm btn-secondary btn-ttl" data-link-id="${l.id}" title="Update TTL">⏱ TTL</button>`

                : '';



            const actionHtml = l.status === 'active' ? `

                <div class="btn-row">

                    ${actionBtn}

                    ${ttlBtn}

                    <button class="btn btn-sm btn-danger btn-revoke" data-link-id="${l.id}">Revoke</button>

                </div>

            ` : '—';



            const typeLabel = isWebdav

                ? '<span class="badge" style="background:rgba(124,58,237,.15);color:#a78bfa">WebDAV</span>'

                : isArchive

                ? '<span class="badge" style="background:rgba(245,158,11,.15);color:var(--warning)">TAR</span>'

                : '<span class="badge" style="background:rgba(79,142,247,.15);color:var(--accent)">HTTPS</span>';



            return `

                <tr>

                    <td style="font-family:monospace;font-size:12px;" title="${l.file_path}">${fileBase}</td>

                    <td>${typeLabel}</td>

                    <td><span class="badge ${badgeClass}">${l.status}</span></td>

                    <td style="color:var(--muted)">${new Date(l.expires_at).toLocaleString()}</td>

                    ${includeActions ? `<td>${actionHtml}</td>` : ''}

                </tr>

            `;

        };



        linkTbody.innerHTML = linkData.links.length

            ? linkData.links.map(l => renderLinkRow(l, true)).join('')

            : '<tr><td colspan="5" class="empty">No links yet — create one!</td></tr>';



        recentTbody.innerHTML = linkData.links.slice(0, 5).length

            ? linkData.links.slice(0, 5).map(l => renderLinkRow(l, false)).join('')

            : '<tr><td colspan="4" class="empty">No links yet</td></tr>';



        // Revoke buttons

        document.querySelectorAll('.btn-revoke').forEach(btn => {

            btn.addEventListener('click', async () => {

                if (!confirm('Revoke this link? It will no longer be accessible.')) return;

                const fd = new FormData();

                fd.append('csrf_token', csrfToken);

                fd.append('link_id', btn.dataset.linkId);

                try {

                    const res  = await fetch('/action/link/revoke', { method: 'POST', body: fd });

                    const data = await res.json();

                    if (data.status === 'revoked') {

                        showToast('✅ Link revoked successfully');

                        loadDashboard();

                    } else {

                        showToast('❌ Failed to revoke', 'error');

                    }

                } catch { showToast('❌ Network error', 'error'); }

            });

        });



        // TTL update buttons

        document.querySelectorAll('.btn-ttl').forEach(btn => {

            btn.addEventListener('click', () => showTtlModal(btn.dataset.linkId));

        });



        // Requests

        if (fileData.can_approve_requests) {

            document.getElementById('nav-requests').style.display = 'flex';

            document.getElementById('stat-card-requests').style.display = 'block';



            const reqRes  = await fetch('/api/requests');

            const reqData = await reqRes.json();

            const pending = reqData.requests.filter(r => r.status === 'pending');

            document.getElementById('stat-requests').textContent = pending.length;



            document.getElementById('requests-body').innerHTML = pending.length

                ? pending.map(r => {

                    const fileBase = r.file_path.split('/').pop();

                    return `

                        <tr>

                            <td style="font-family:monospace;font-size:12px;">${fileBase}</td>

                            <td>${r.requester_email}</td>

                            <td>${r.justification}</td>

                            <td>${r.requested_ttl_h}</td>

                            <td>

                                <div class="btn-row">

                                    <button class="btn btn-sm btn-success btn-approve-req" data-request-id="${r.id}">Approve</button>

                                    <button class="btn btn-sm btn-danger btn-deny-req" data-request-id="${r.id}">Deny</button>

                                </div>

                            </td>

                        </tr>`;

                }).join('')

                : '<tr><td colspan="5" class="empty">No pending requests.</td></tr>';



            document.querySelectorAll('.btn-approve-req').forEach(btn => {

                btn.addEventListener('click', async () => {

                    const fd = new FormData();

                    fd.append('csrf_token', csrfToken);

                    fd.append('request_id', btn.dataset.requestId);

                    try {

                        const res  = await fetch('/action/request/approve', { method: 'POST', body: fd });

                        const data = await res.json().catch(() => ({}));

                        if (res.ok) {

                            showToast('✅ Request approved');

                            loadDashboard();

                        } else {

                            showToast('❌ ' + (data.detail || 'Failed to approve request'), 'error');

                        }

                    } catch { showToast('❌ Network error', 'error'); }

                });

            });



            document.querySelectorAll('.btn-deny-req').forEach(btn => {

                btn.addEventListener('click', async () => {

                    if (!confirm('Deny this request?')) return;

                    const fd = new FormData();

                    fd.append('csrf_token', csrfToken);

                    fd.append('request_id', btn.dataset.requestId);

                    try {

                        const res  = await fetch('/action/request/deny', { method: 'POST', body: fd });

                        const data = await res.json().catch(() => ({}));

                        if (res.ok) {

                            showToast('✅ Request denied');

                            loadDashboard();

                        } else {

                            showToast('❌ ' + (data.detail || 'Failed to deny request'), 'error');

                        }

                    } catch { showToast('❌ Network error', 'error'); }

                });

            });

        }



    } catch (e) {

        console.error("Failed to load dashboard", e);

        document.getElementById('dataset-grid').innerHTML = '<div class="empty" style="color:var(--danger)">Failed to connect to API</div>';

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



    // ── Link Generation ────────────────────────────────────────────────────

    const linkForm = document.getElementById('link-form');

    if (linkForm) {

        linkForm.addEventListener('submit', async (e) => {

            e.preventDefault();

            const formData = new FormData(linkForm);

            try {

                const res  = await fetch('/action/link/new', { method: 'POST', body: formData });

                const data = await res.json();

                if (data.status === 'success') {

                    showLinkModal(data.link, data.link_type);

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

                <code style="color:var(--accent)">${url}</code>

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

                        <input type="text" value="${url}" readonly id="modal-link-input">

                        <button class="btn btn-primary" id="modal-copy-btn">Copy</button>

                    </div>

                    ${extraInfo}

                </div>

                <div class="modal-footer" style="display:flex;gap:1rem;justify-content:center;">

                    <a href="${url}" target="_blank" class="btn btn-success" style="text-decoration:none;display:inline-block;flex:1;">${label}</a>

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
function fxFmtBytes(n) {
    if (n == null) return 'an unknown size';
    const u = ['B','KB','MB','GB','TB','PB']; let i = 0, x = n;
    while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
    return x.toFixed(x >= 10 || i === 0 ? 0 : 1) + ' ' + u[i];
}

async function fxNavigate(vol, rel) {
    fxVol = vol || ''; fxRel = rel || '';
    const list = document.getElementById('fx-list');
    if (!list) return;
    list.innerHTML = '<div class="fx-empty"><div class="loader"></div></div>';
    try {
        const url = fxVol ? `/api/files?vol=${encodeURIComponent(fxVol)}&path=${encodeURIComponent(fxRel)}` : '/api/files';
        const res = await fetch(url);
        if (res.status === 401) { window.location.href = '/action/login'; return; }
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
        html += ` <span class="fx-sep">/</span> <span class="fx-crumb" data-vol="${fxVol}" data-rel="">${volLabel}</span>`;
        let acc = '';
        (fxRel ? fxRel.split('/') : []).forEach(c => {
            acc = acc ? acc + '/' + c : c;
            html += ` <span class="fx-sep">/</span> <span class="fx-crumb" data-vol="${fxVol}" data-rel="${acc}">${c}</span>`;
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
                <td><span class="fx-name"><span class="fx-icon">${icon}</span>${f.name}${tag}</span></td>
                <td class="fx-muted">${isNfs ? 'NetApp NFS volume' : 'Lustre volume'}</td>
                <td class="fx-muted">—</td><td class="fx-muted fx-mono">${f.file_path}</td><td></td></tr>`;
        }
        const isDir = f.type === 'directory';
        const dl = isDir
            ? `<button class="btn btn-sm fx-dl fx-dl-folder" data-path="${f.file_path}" data-name="${f.name}">⬇ Download</button>`
            : (f.size != null && f.size > FX_FILE_WARN_BYTES)
                ? `<button class="btn btn-sm fx-dl fx-dl-bigfile" data-path="${f.file_path}" data-name="${f.name}" data-size="${f.size}">⬇ Download</button>`
                : `<a class="btn btn-sm fx-dl" href="/action/download?path=${encodeURIComponent(f.file_path)}" download>⬇ Download</a>`;
        return `<tr class="fx-row ${isDir ? 'is-dir' : ''}" data-i="${i}">
            <td><span class="fx-name"><span class="fx-icon">${isDir ? '📁' : '📄'}</span>${f.name}</span></td>
            <td class="fx-muted">${isDir ? 'Folder' : 'File'}</td>
            <td class="fx-muted">${isDir ? '—' : fxFmtSize(f.size)}</td>
            <td class="fx-muted">${fxFmtDate(f.mtime)}</td>
            <td style="text-align:right;white-space:nowrap">${dl}<button class="btn btn-sm btn-primary fx-link" data-i="${i}" style="margin-left:6px">🔗 Link</button></td></tr>`;
    }).join('');

    list.innerHTML = `<table class="fx-table"><thead><tr><th>Name</th><th>Type</th><th>Size</th><th>${atRoot ? 'Path' : 'Modified'}</th><th style="text-align:right">${atRoot ? '' : 'Actions'}</th></tr></thead><tbody>${rows}</tbody></table>`;

    list.querySelectorAll('.fx-row.is-dir .fx-name').forEach(el => {
        const f = files[parseInt(el.closest('.fx-row').dataset.i, 10)];
        el.addEventListener('click', () => atRoot ? fxNavigate(f.vol, f.rel_path || '') : fxNavigate(fxVol, f.rel_path));
    });
    list.querySelectorAll('.fx-link').forEach(btn => {
        btn.addEventListener('click', (e) => { e.stopPropagation(); const f = files[parseInt(btn.dataset.i, 10)]; openForLink(f.file_path, f.type || 'file'); });
    });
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
        <h3 style="margin-top:0">${huge ? '🛑' : '⚠️'} Download “${name}”?</h3>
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
    measuring.innerHTML = `<div class="card" style="max-width:420px;width:90%;padding:28px;text-align:center"><div class="loader"></div><p style="color:var(--muted);font-size:13px;margin:12px 0 0">Measuring “${name}”…</p></div>`;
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
