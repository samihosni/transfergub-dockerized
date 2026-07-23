function getCookie(name) {

    const value = `; ${document.cookie}`;

    const parts = value.split(`; ${name}=`);

    if (parts.length === 2) return parts.pop().split(';').shift();

    return "";

}

const csrfToken = getCookie("fex_csrf");



let allFiles = [];      // cached full flat file list from /api/files

let userRootPath = '';  // e.g. /mnt/remote_tmp/3puser_dir



async function loadDashboard() {

    try {

        const fileRes = await fetch('/api/files');

        if (fileRes.status === 401) return window.location.href = '/login.html';

        const fileData = await fileRes.json();

        document.getElementById('user-display').textContent = fileData.user;



        allFiles = fileData.files;



        // Determine the user's own root dir from any file path present

        if (allFiles.length) {

            const parts = allFiles[0].file_path.replace(/\/$/, '').split('/');

            userRootPath = parts.slice(0, 4).join('/'); // /mnt/remote_tmp/<user>_dir

        }



        renderFolderLevel(userRootPath);



        // ── My Requests ──────────────────────────────────────────────────

        const reqRes = await fetch('/api/requests');

        const reqData = await reqRes.json();

        const reqTbody = document.querySelector('#requests-table tbody');

        reqTbody.innerHTML = '';

        reqData.requests.forEach(r => {

            const tr = document.createElement('tr');

            const fileBase = r.file_path.split('/').pop();

            let badgeClass = 'badge-pending';

            if (r.status === 'approved') badgeClass = 'badge-active';

            if (r.status === 'denied') badgeClass = 'badge-revoked';

            let actionHtml = r.status === 'pending' ? '<i>Pending review</i>' : (r.review_comment || '');



            if (r.status === 'approved' && r.dm_token) {

                const isWebdav  = r.link_type === 'webdav';

                const isArchive = r.link_type === 'https-tar';

                let downloadUrl, label;

                if (isWebdav) {

                    downloadUrl = `/dav/${r.dm_token}/`;

                    label = '📂 Browse / Mount';

                } else if (isArchive) {

                    downloadUrl = `/dl-archive/${r.dm_token}?fmt=tar`;

                    label = '📦 Download TAR';

                } else {

                    downloadUrl = `/dl/${r.dm_token}`;

                    label = '⬇ Download';

                }

                actionHtml = `<a href="${downloadUrl}" class="btn btn-success" style="text-decoration:none; display:inline-block;" target="_blank">${label}</a> <br><small>${r.review_comment || ''}</small>`;

            }



            let expiresText = r.expires_at ? new Date(r.expires_at).toLocaleString() : '-';

            tr.innerHTML = `

                <td>${fileBase}</td>

                <td><span class="badge ${badgeClass}">${r.status}</span></td>

                <td>${expiresText}</td>

                <td>${actionHtml}</td>

            `;

            reqTbody.appendChild(tr);

        });



        if (!reqData.requests.length) {

            reqTbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--text-secondary)">No requests yet</td></tr>';

        }



    } catch (e) {

        console.error("Failed to load dashboard", e);

    }

}



// ── Render the file browser at a given folder path (breadcrumb navigation) ──

function renderFolderLevel(currentPath) {

    const wrapper = document.querySelector('#files-table').parentElement;



    // Direct children of currentPath only

    const children = allFiles.filter(f => {

        const parent = f.file_path.replace(/\/$/, '').split('/').slice(0, -1).join('/');

        return parent === currentPath.replace(/\/$/, '');

    });



    // Build breadcrumb

    const relPath = currentPath.replace(userRootPath, '').replace(/^\//, '');

    const crumbs = relPath ? relPath.split('/') : [];

    let breadcrumbHtml = `<span class="crumb" data-path="${userRootPath}" style="cursor:pointer;color:var(--accent)">🏠 Home</span>`;

    let acc = userRootPath;

    crumbs.forEach(c => {

        acc += '/' + c;

        breadcrumbHtml += ` / <span class="crumb" data-path="${acc}" style="cursor:pointer;color:var(--accent)">${c}</span>`;

    });



    let breadcrumbEl = document.getElementById('breadcrumb');

    if (!breadcrumbEl) {

        breadcrumbEl = document.createElement('div');

        breadcrumbEl.id = 'breadcrumb';

        breadcrumbEl.style.cssText = 'margin-bottom:12px;font-size:13px;color:var(--text-secondary)';

        wrapper.insertBefore(breadcrumbEl, wrapper.firstChild.nextSibling);

    }

    breadcrumbEl.innerHTML = breadcrumbHtml;

    breadcrumbEl.querySelectorAll('.crumb').forEach(el => {

        el.addEventListener('click', () => renderFolderLevel(el.dataset.path));

    });



    const tbody = document.querySelector('#files-table tbody');

    tbody.innerHTML = '';



    // Sort: folders first, then files, alphabetically

    children.sort((a, b) => {

        const aDir = a.type === 'directory', bDir = b.type === 'directory';

        if (aDir !== bDir) return aDir ? -1 : 1;

        return (a.filename || a.name).localeCompare(b.filename || b.name);

    });



    children.forEach(f => {

        const isDir    = f.type === 'directory';

        const filePath = f.file_path || f.path;

        const icon     = isDir ? '📁' : '📄';

        const name     = f.filename || f.name;

        const tr = document.createElement('tr');



        if (isDir) {

            // Folder row: Open button + Request button (separate actions)

            tr.innerHTML = `

                <td style="width: 30%; font-weight: 500; cursor:pointer;" class="folder-open" data-path="${filePath}">${icon} ${name}</td>

                <td style="display:flex; gap:0.5rem; align-items:center;">

                    <button class="btn btn-sm folder-open" data-path="${filePath}">Open</button>

                    <button class="btn btn-sm btn-primary folder-request" data-path="${filePath}">Request Folder</button>

                </td>

            `;

        } else {

            const btnHtml = `

                <form action="/action/request/new" method="POST" style="display:inline-flex; gap: 0.5rem; align-items: center; width: 100%;">

                    <input type="hidden" name="csrf_token" value="${csrfToken}">

                    <input type="hidden" name="file_path" value="${filePath}">

                    <input type="text" name="justification" placeholder="Reason (min 10 chars)" required minlength="10" style="padding:0.3rem; margin:0; flex-grow: 1;">

                    <select name="link_type" style="padding:0.3rem; margin:0; width:auto;"><option value="https">HTTPS</option><option value="webdav">WebDAV</option></select>

                    <input type="number" name="ttl_h" value="24" min="1" max="168" style="padding:0.3rem; width: 60px; margin:0;" title="TTL (hours)">

                    <button type="submit" class="btn btn-primary">Request</button>

                </form>

            `;

            tr.innerHTML = `<td style="width: 30%; font-weight: 500;">${icon} ${name}</td><td>${btnHtml}</td>`;

        }

        tbody.appendChild(tr);

    });



    if (!children.length) {

        tbody.innerHTML = '<tr><td colspan="2" style="text-align:center;color:var(--text-secondary)">This folder is empty</td></tr>';

    }



    // Folder navigation

    tbody.querySelectorAll('.folder-open').forEach(el => {

        el.addEventListener('click', () => renderFolderLevel(el.dataset.path));

    });



    // Folder request — open a small inline prompt for justification/type/ttl

    tbody.querySelectorAll('.folder-request').forEach(el => {

        el.addEventListener('click', () => showFolderRequestModal(el.dataset.path));

    });



    // File request forms

    tbody.querySelectorAll('form').forEach(form => {

        form.addEventListener('submit', async (e) => {

            e.preventDefault();

            const formData = new FormData(form);

            await submitRequest(formData);

        });

    });

}



async function submitRequest(formData) {

    try {

        const res = await fetch('/action/request/new', { method: 'POST', body: formData });

        const data = await res.json().catch(() => ({}));

        if (res.ok) {

            showToast('✅ Request submitted — awaiting VCC approval');

            loadDashboard();

        } else {

            showToast('❌ ' + (data.detail || 'Failed to submit request'), 'error');

        }

    } catch (err) {

        showToast('❌ Network error', 'error');

    }

}



function showFolderRequestModal(folderPath) {

    const modal = document.createElement('div');

    modal.className = 'modal-overlay';

    modal.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.5);display:flex;align-items:center;justify-content:center;z-index:9999';

    modal.innerHTML = `

        <div class="glass-panel" style="max-width:420px;width:90%;padding:24px;border-radius:12px;">

            <h3 style="margin-top:0">📦 Request Folder Access</h3>

            <p style="font-size:13px;color:var(--text-secondary);word-break:break-all">${folderPath}</p>

            <div style="margin-bottom:12px">

                <label style="font-size:12px;display:block;margin-bottom:4px">Access type</label>

                <select id="folder-req-type" style="width:100%;padding:0.4rem;">

                    <option value="https-tar">TAR (zero-copy download)</option>

                    <option value="webdav">WebDAV (browse/mount)</option>

                </select>

            </div>

            <div style="margin-bottom:12px">

                <label style="font-size:12px;display:block;margin-bottom:4px">Justification (min 10 chars)</label>

                <input id="folder-req-just" type="text" style="width:100%;padding:0.4rem;" minlength="10" required>

            </div>

            <div style="margin-bottom:16px">

                <label style="font-size:12px;display:block;margin-bottom:4px">TTL (hours)</label>

                <input id="folder-req-ttl" type="number" value="24" min="1" max="168" style="width:100%;padding:0.4rem;">

            </div>

            <div style="display:flex;gap:0.5rem;justify-content:flex-end">

                <button class="btn" id="folder-req-cancel">Cancel</button>

                <button class="btn btn-primary" id="folder-req-submit">Submit Request</button>

            </div>

        </div>

    `;

    document.body.appendChild(modal);

    modal.querySelector('#folder-req-cancel').onclick = () => modal.remove();

    modal.querySelector('#folder-req-submit').onclick = async () => {

        const justification = modal.querySelector('#folder-req-just').value;

        if (justification.length < 10) {

            showToast('❌ Justification must be at least 10 characters', 'error');

            return;

        }

        const fd = new FormData();

        fd.append('csrf_token', csrfToken);

        fd.append('file_path', folderPath);

        fd.append('link_type', modal.querySelector('#folder-req-type').value);

        fd.append('justification', justification);

        fd.append('ttl_h', modal.querySelector('#folder-req-ttl').value);

        modal.remove();

        await submitRequest(fd);

    };

}



function showToast(msg, type = 'success') {

    let toast = document.getElementById('toast');

    if (!toast) {

        toast = document.createElement('div');

        toast.id = 'toast';

        toast.style.cssText = `

            position: fixed; bottom: 28px; right: 28px;

            border: 1px solid; border-radius: 9px; padding: 12px 20px;

            font-size: 13px; opacity: 0; pointer-events: none;

            transition: opacity .3s; max-width: 320px; z-index: 9999;

            background: rgba(255,255,255,.95);

        `;

        document.body.appendChild(toast);

    }

    toast.textContent = msg;

    toast.style.borderColor = type === 'success' ? '#22c55e' : '#ef4444';

    toast.style.color       = type === 'success' ? '#22c55e' : '#ef4444';

    toast.style.opacity = '1';

    setTimeout(() => { toast.style.opacity = '0'; }, 3000);

}



document.addEventListener('DOMContentLoaded', loadDashboard);
