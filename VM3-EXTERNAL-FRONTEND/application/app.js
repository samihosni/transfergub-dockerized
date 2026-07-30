// ============================================================================
// External (3P) portal — sidebar sections (Requests / My Shares / My Activity).
// The 3P submits change-requests (a new share, or changes to one they hold) that a
// VCC reviews and applies with the normal share tools; nothing changes until approved.
// Shares are browsed and downloaded served AS the 3P, so the kernel enforces their own
// ACL (Amt-02) — they only ever see files their account can read.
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
    if (sec === 'activity') loadMyActivity();
    if (sec === 'shared') loadSharedLinks();
    if (sec === 'files') loadMyRequests();
}

// Feature flag (from /api/files capabilities): the partner change-request / approval flow can be
// turned off server-side (FEX_SHARE_REQUESTS_ENABLED). Hide its UI + land on My Shares when off.
let FEX_SHARE_REQUESTS = true;
async function _bootExternal() {
    try {
        const caps = await (await fetch('/api/files')).json();
        FEX_SHARE_REQUESTS = caps.share_requests_enabled !== false;
    } catch { /* keep default on */ }
    if (!FEX_SHARE_REQUESTS) {
        ['nav-files', 'btn-new-request'].forEach(id => { const el = document.getElementById(id); if (el) el.style.display = 'none'; });
        showSection('shared');   // Requests hidden -> land on My Shares
    } else {
        showSection('files');    // default landing: Requests
    }
}

// Links shared with the caller directly or via one of their IdP groups. Each is
// downloaded setuid AS THE CALLER (kernel enforces their own ACL).
function _xsAuth(mode, scope) {
    if (mode === 'app_password') return scope === 'per_recipient' ? 'your TransferHUB password' : 'shared TransferHUB password';
    if (mode === 'sssd') return 'your directory password';
    return 'disabled';
}
// A fetch() that hit an expired/missing session. The apihub's 401 handler (main.py) 303-redirects
// protected /api and /action calls to /login.html, which fetch() silently FOLLOWS — so the tell is a
// redirect that lands on the login page, not a 401 status. (Also honor a genuine 401, in case the API
// is later changed to content-negotiate and return 401 to XHR/fetch.)
function _sessionLost(res) {
    return res.status === 401 || (res.redirected && /\/login(\.html)?(\?|#|$)/i.test(res.url || ''));
}
async function loadSharedLinks() {
    const el = document.getElementById('shared-cards');
    if (!el) return;
    let data;
    try { const res = await fetch('/api/shared-links'); if (_sessionLost(res)) { window.location.href = '/login.html'; return; } data = await res.json(); }
    catch { el.className = ''; el.innerHTML = _emptyState({ icon: 'info', tint: 'muted', title: 'Couldn’t reach the storage service', body: 'Listings are temporarily unavailable. Your files are safe — this affects browsing only. Retry in a moment.', button: 'Retry', btnId: 'xs-retry' }); const r = el.querySelector('#xs-retry'); if (r) r.onclick = loadSharedLinks; return; }
    const links = (data.links || []).filter(l => l.is_share);
    if (!links.length) { el.className = ''; el.innerHTML = _emptyState({ icon: 'folder', tint: 'muted', title: 'No shares yet', body: 'When someone shares files with you or your group, they’ll appear here. Nothing is shared with you right now.', button: FEX_SHARE_REQUESTS ? 'Request a share' : undefined, btnId: 'xs-req', btnPrimary: false }); const rq = el.querySelector('#xs-req'); if (rq) rq.onclick = () => openRequestModal(); return; }
    const FOLDER = 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z';
    const LOCK = '<svg width="12" height="12" fill="none" stroke="#8b90a4" viewBox="0 0 24 24" style="flex:none"><rect x="4" y="10" width="16" height="10" rx="2" stroke-width="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke-width="2"/></svg>';
    const GLOBE = '<svg width="12" height="12" fill="none" stroke="#8b90a4" viewBox="0 0 24 24" style="flex:none"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18a15 15 0 0 1 0-18" stroke-width="2"/></svg>';
    el.className = 'xs-cards';
    el.innerHTML = links.map((l, i) => {
        const rw = l.access_mode === 'rw';
        const wd = l.webdav_auth_mode || 'sssd', ht = l.https_auth_mode || 'off';
        const sf = l.sftp_auth_mode || 'off';
        const canConnect = wd !== 'off' || ht !== 'off' || sf !== 'off';
        const day = l.expires_at ? Math.ceil((new Date(l.expires_at) - Date.now()) / 86400000) : null;
        const urgent = day != null && day <= 2;
        const slug = (l.location || '').replace(/\/+$/, '').split('/').pop();
        const loc = l.volume ? `${escHtml(l.volume)}${slug ? ' · ' + escHtml(slug) : ''}` : (slug ? escHtml(slug) : '—');
        const via = l.via && l.via.startsWith('group:') ? `via group “${escHtml(l.via.slice(6))}”` : 'shared directly';
        const expLong = day == null ? 'no expiry' : (day <= 0 ? 'expired' : `expires in ${day}d`);
        return `<div class="xs-card${urgent ? ' urgent' : ''}" data-i="${i}">
          <div class="xs-ic ${rw ? 'rw' : 'ro'}"><svg width="19" height="19" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="${FOLDER}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
          <div class="xs-body">
            <div class="xs-nameline"><span class="xs-name">${escHtml(l.file)}</span>${rw ? '<span class="xs-tag rw">YOU CAN UPLOAD</span>' : ''}${urgent ? `<span class="xs-tag exp">EXPIRES IN ${day}d</span>` : ''}</div>
            <div class="xs-loc">${loc}</div>
            <div class="xs-metaline"><span>Shared by <strong>${escHtml(l.shared_by || '—')}</strong></span><span>${via}</span><span style="color:${urgent ? '#f59e0b' : 'inherit'}">${expLong}</span></div>
            <div class="xs-chips"><span class="xs-chip">${LOCK} Mount: ${escHtml(_xsAuth(wd, l.webdav_pw_scope))}</span><span class="xs-chip">${GLOBE} CLI: ${escHtml(_xsAuth(ht, l.https_pw_scope))}</span>${sf !== 'off' ? `<span class="xs-chip">${GLOBE} SFTP/rsync</span>` : ''}</div>
          </div>
          <div class="xs-actions">
            <button class="xs-open" data-i="${i}">Open</button>
            ${canConnect ? `<button class="xs-connect" data-i="${i}"><svg width="13" height="13" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" stroke-width="2" stroke-linecap="round"/></svg>Connect</button>` : '<span class="xs-portalonly">Browser only — no mount or CLI</span>'}
          </div>
        </div>`;
    }).join('');
    const browse = l => {
        const d = l.expires_at ? Math.ceil((new Date(l.expires_at) - Date.now()) / 86400000) : null;
        openShareBrowser(l.token, l.file, { shareId: l.share_id, accessMode: l.access_mode, expired: d != null && d <= 0 });
    };
    el.querySelectorAll('.xs-card').forEach(c => c.onclick = (e) => { if (e.target.closest('button')) return; browse(links[+c.dataset.i]); });
    el.querySelectorAll('.xs-open').forEach(b => b.onclick = (e) => { e.stopPropagation(); browse(links[+b.dataset.i]); });
    el.querySelectorAll('.xs-connect').forEach(b => b.onclick = (e) => { e.stopPropagation(); openMountHelper(links[+b.dataset.i]); });
}

// Recipient-facing summary of how to authenticate to a share outside the browser, per channel.
function _recipAuthLine(l) {
    const cred = (mode, scope) => mode === 'app_password'
        ? (scope === 'per_recipient' ? 'your TransferHUB password' : 'a shared TransferHUB password')
        : 'your directory password';
    const parts = [];
    if (l.webdav_auth_mode && l.webdav_auth_mode !== 'off')
        parts.push(`🔒 Mount: ${cred(l.webdav_auth_mode, l.webdav_pw_scope)}`);
    if (l.https_auth_mode && l.https_auth_mode !== 'off')
        parts.push(`🌐 CLI: ${cred(l.https_auth_mode, l.https_pw_scope)}`);
    return parts.length ? parts.join(' · ') : '🖥 Browser-only — open here to download';
}

// Per-user TransferHUB password: obfuscated but revealable + copyable, with a reset.
// It's stored ENCRYPTED server-side (not just hashed), so it can be shown again — unlike a
// one-time secret. Only the owner (a recipient) can fetch their own.
async function fetchMyPw(shareId) {
    try {
        const r = await fetch(`/action/share/${shareId}/my-webdav-password`);
        if (!r.ok) return { pw: null, user: 'you' };
        const d = await r.json();
        return { pw: d.webdav_password || null, user: d.username || 'you' };
    } catch { return { pw: null, user: 'you' }; }
}
async function resetMyPw(shareId, box) {
    const fd = new FormData(); fd.append('csrf_token', csrfToken);
    const res = await fetch(`/action/share/${shareId}/my-webdav-password`, { method: 'POST', body: fd });
    const d = await res.json().catch(() => ({}));
    if (res.ok) renderPwSection(box, shareId, true);
    else box.innerHTML = `<div style="color:var(--danger)">${escHtml(d.detail || 'Failed.')}</div>`;
}
async function renderPwSection(box, shareId, justReset) {
    box.innerHTML = '<div class="fx-muted" style="font-size:12px">Loading…</div>';
    const { pw } = await fetchMyPw(shareId);
    const head = `<div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap"><b style="font-size:13px;font-weight:650">Your personal TransferHUB password</b><span class="mh-pw-badge" style="background:rgba(34,197,94,.14);color:#22c55e">YOURS — RESET ANYTIME</span></div>`;
    if (pw) {
        box.innerHTML = head + `
          <div style="display:flex;gap:9px;flex-wrap:wrap">
            <input id="mh-pw-val" type="${justReset ? 'text' : 'password'}" readonly value="${escHtml(pw)}" class="mh-inp" style="font-size:13px;min-width:200px"/>
            <button class="mh-dark" id="mh-pw-eye">${justReset ? 'Hide' : 'Show'}</button>
            <button class="mh-dark" id="mh-pw-copy">Copy</button>
            <button id="mh-pw-reset" style="background:transparent;border:1px solid rgba(245,158,11,.5);color:#f59e0b;border-radius:8px;padding:9px 13px;font-size:12.5px;font-weight:600;cursor:pointer;flex:none">Reset</button></div>
          <div style="font-size:11.5px;color:#6d7288;margin-top:10px;line-height:1.55">This is yours alone — resetting issues a new one and the old password stops working. No curator involved.</div>`;
        const inp = box.querySelector('#mh-pw-val'), eye = box.querySelector('#mh-pw-eye');
        eye.onclick = () => { const showing = inp.type === 'text'; inp.type = showing ? 'password' : 'text'; eye.textContent = showing ? 'Show' : 'Hide'; };
        box.querySelector('#mh-pw-copy').onclick = e => { navigator.clipboard.writeText(pw).catch(() => {}); e.target.textContent = 'Copied ✓'; };
        box.querySelector('#mh-pw-reset').onclick = () => resetMyPw(shareId, box);
    } else {
        box.innerHTML = head + `<div style="font-size:12.5px;color:#8b90a4;line-height:1.55;margin-bottom:12px">You don't have a personal TransferHUB password yet. Generate one here — no curator involved. It works for whichever channels this share sets to per-user.</div>
          <button id="mh-pw-gen" style="background:#4f8ef7;border:none;color:#fff;border-radius:8px;padding:9px 16px;font-size:13px;font-weight:600;cursor:pointer">Generate my TransferHUB password</button>`;
        box.querySelector('#mh-pw-gen').onclick = () => resetMyPw(shareId, box);
    }
}

// SHARED secret: the same password for every recipient of the share. Read-only here — the recipient
// can reveal/copy it anytime (it's kept encrypted at rest), but only the share administrator rotates it.
async function renderSharedPwSection(box, shareId) {
    box.innerHTML = '<div class="fx-muted" style="font-size:12px">Loading…</div>';
    let pw = null;
    try { const r = await fetch(`/action/share/${shareId}/shared-webdav-password`); if (r.ok) pw = (await r.json()).webdav_password; } catch {}
    const fld = 'flex:1;font-family:monospace;padding:8px;border:1px solid var(--border);border-radius:6px;background:var(--surface2,#111);color:inherit';
    const head = `<div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap"><b style="font-size:13px;font-weight:650">Shared TransferHUB password</b><span class="mh-pw-badge">READ-ONLY — CURATOR ROTATES IT</span></div>`;
    if (pw) {
        box.innerHTML = head + `
          <div style="display:flex;gap:9px;flex-wrap:wrap">
            <input id="mh-shpw-val" type="password" readonly value="${escHtml(pw)}" class="mh-inp" style="font-size:13px;min-width:200px"/>
            <button class="mh-dark" id="mh-shpw-eye">Show</button>
            <button class="mh-dark" id="mh-shpw-copy">Copy</button></div>
          <div style="font-size:11.5px;color:#6d7288;margin-top:10px;line-height:1.55">Available here anytime — it's kept encrypted. You can't reset it; ask your share administrator to rotate it if it leaks.</div>`;
        const inp = box.querySelector('#mh-shpw-val'), eye = box.querySelector('#mh-shpw-eye');
        eye.onclick = () => { const showing = inp.type === 'text'; inp.type = showing ? 'password' : 'text'; eye.textContent = showing ? 'Show' : 'Hide'; };
        box.querySelector('#mh-shpw-copy').onclick = e => { navigator.clipboard.writeText(pw).catch(() => {}); e.target.textContent = 'Copied ✓'; };
    } else {
        box.innerHTML = head + `<div style="font-size:12.5px;color:#8b90a4">Your share administrator hasn't set the shared password yet — ask them for it.</div>`;
    }
}

// WebDAV mount helper: the mount URL plus mode-specific credential guidance. Native mounts
// can't do single sign-on, so a share authenticates with either the directory password or an
// app-password. Per-recipient app-passwords are self-managed here (reveal / copy / reset).
// §1c empty/error-state card (prototype Login §1c gallery): centered icon tile + title + body + optional button.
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
// SVG line icons for file/folder rows (prototype uses stroke icons, not emoji). Folders amber, files muted.
function _fileIcon(isDir) {
    return isDir
        ? `<svg width="14" height="14" fill="none" stroke="#f59e0b" viewBox="0 0 24 24" style="flex:none"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" stroke-width="2" stroke-linejoin="round"/></svg>`
        : `<svg width="14" height="14" fill="none" stroke="#8b90a4" viewBox="0 0 24 24" style="flex:none"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" stroke-width="2" stroke-linejoin="round"/><path d="M14 2v6h6" stroke-width="2" stroke-linejoin="round"/></svg>`;
}
function openMountHelper(l) {
    _ensureShareCss();
    const origin = location.origin;
    const url    = `${origin}/dav/${l.token}/`;
    const arch   = `${origin}/share-archive/${l.token}?fmt=zip`;
    const fileEx = `${origin}/share-file/${l.token}?path=path/to/file`;
    const mode   = l.webdav_auth_mode || 'sssd', scope = l.webdav_pw_scope;
    const hmode  = l.https_auth_mode || 'off',   hscope = l.https_pw_scope;
    const perRecip = (mode === 'app_password' && scope === 'per_recipient') || (hmode === 'app_password' && hscope === 'per_recipient');
    const sharedPw = (mode === 'app_password' && scope === 'shared') || (hmode === 'app_password' && hscope === 'shared');
    const dirOnly  = !perRecip && !sharedPw && (mode === 'sssd' || hmode === 'sssd');
    const uname = (document.getElementById('display-name') || {}).textContent || 'your username';
    const credLabel = (md, sc) =>
        (md === 'app_password' && sc === 'per_recipient') ? 'your personal TransferHUB password'
      : (md === 'app_password')                           ? 'the shared TransferHUB password'
      : 'your usual directory (AD/LDAP) password';
    const PADLOCK = '<svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24"><rect x="4" y="10" width="16" height="10" rx="2" stroke-width="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke-width="2"/></svg>';
    const GLOBE   = '<svg width="15" height="15" fill="none" stroke="#8b90a4" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18a15 15 0 0 1 0-18" stroke-width="2"/></svg>';
    const copyBtn = val => `<button class="mh-copy mh-dark" data-v="${escHtml(val)}">Copy</button>`;
    const steps = arr => arr.map((t, i) => `<div class="mh-steprow"><span class="n">${i + 1}</span><span style="flex:1">${t}</span></div>`).join('');

    // Mount card (WebDAV) — shown when mounting is enabled.
    const cred = credLabel(mode, scope);
    const rcloneCmd = `rclone mount --webdav-url ${url} --webdav-vendor other --webdav-user <you> :webdav: ./share`;
    const mountCard = mode === 'off' ? '' : `
      <div class="mh-card">
        <div class="mh-card-hd">${PADLOCK}<b>Mount as a drive</b><span class="mh-cred">Sign in with ${cred}.</span></div>
        <div class="mh-card-bd">
          <div style="display:flex;gap:9px"><input class="mh-inp" readonly value="${escHtml(url)}"/>${copyBtn(url)}</div>
          <div class="mh-os-tabs">
            <button type="button" class="mh-os-tab on" data-os="mac">macOS · Finder</button>
            <button type="button" class="mh-os-tab" data-os="win">Windows · Explorer</button>
            <button type="button" class="mh-os-tab" data-os="rclone">rclone</button></div>
          <div class="mh-os-panel" data-os="mac">${steps(['Open <b>Finder</b>.', '<i>Go → Connect to Server</i> (⌘K).', 'Paste the address above and click <b>Connect</b>.', 'Sign in with your directory username and ' + cred + '.'])}</div>
          <div class="mh-os-panel" data-os="win" hidden>${steps(['Open <b>File Explorer</b>.', '<i>This PC → Map network drive</i>.', 'Paste the address as the folder; tick <i>Connect using different credentials</i>.', 'Sign in with your directory username and ' + cred + '.'])}</div>
          <div class="mh-os-panel" data-os="rclone" hidden><div style="display:flex;gap:9px"><code class="mh-code">${escHtml(rcloneCmd)}</code>${copyBtn(rcloneCmd)}</div></div>
        </div>
      </div>`;

    // Download card (CLI) — shown when direct HTTPS download is enabled.
    const zipCmd = `curl -u <you> "${arch}" -o share.zip`, fileCmd = `curl -u <you> "${fileEx}" -o file`;
    const dlCard = hmode === 'off' ? '' : `
      <div class="mh-card">
        <div class="mh-card-hd">${GLOBE}<b>Download from the command line</b><span class="mh-cred">Sign in with ${credLabel(hmode, hscope)}.</span></div>
        <div class="mh-card-bd">
          <div><div style="font-size:11.5px;color:#8b90a4;margin-bottom:5px">The whole share as a zip</div><div style="display:flex;gap:9px"><code class="mh-code">${escHtml(zipCmd)}</code>${copyBtn(zipCmd)}</div></div>
          <div><div style="font-size:11.5px;color:#8b90a4;margin-bottom:5px">A single file</div><div style="display:flex;gap:9px"><code class="mh-code">${escHtml(fileCmd)}</code>${copyBtn(fileCmd)}</div></div>
        </div>
      </div>`;

    // SFTP / SCP / rsync card — shown when SSH pull is enabled for the share.
    const sftpHost = location.hostname;
    const sftpPort = (window.FEX_SFTP_PORT || '2222');   // gateway/VIP port (deployment-specific)
    const slug     = l.slug || 'your-share';
    const sftpCmd  = `sftp -P ${sftpPort} ${uname}@${sftpHost}`;
    const rsyncCmd = `rsync -av -e 'ssh -p ${sftpPort}' ${uname}@${sftpHost}:${slug}/ ./${slug}/`;
    const scpCmd   = `scp -P ${sftpPort} ${uname}@${sftpHost}:${slug}/FILE .`;
    const sftpCard = (l.sftp_auth_mode === 'sssd') ? `
      <div class="mh-card">
        <div class="mh-card-hd">${GLOBE}<b>SFTP · SCP · rsync</b><span class="mh-cred">Sign in with your usual directory password.</span></div>
        <div class="mh-card-bd">
          <div style="font-size:11.5px;color:#8b90a4;line-height:1.55">You'll land in your <b style="color:#b9bed0;font-weight:600">My Shares</b> folder; this share is <code style="font-family:ui-monospace,Menlo,monospace;color:#e8eaf0">${escHtml(slug)}/</code>. Download-only.</div>
          <div><div style="font-size:11.5px;color:#8b90a4;margin:2px 0 5px">Browse interactively (then <code style="font-family:ui-monospace,Menlo,monospace">ls</code>)</div><div style="display:flex;gap:9px"><code class="mh-code">${escHtml(sftpCmd)}</code>${copyBtn(sftpCmd)}</div></div>
          <div><div style="font-size:11.5px;color:#8b90a4;margin:2px 0 5px">Pull the whole share with rsync</div><div style="display:flex;gap:9px"><code class="mh-code">${escHtml(rsyncCmd)}</code>${copyBtn(rsyncCmd)}</div></div>
          <div><div style="font-size:11.5px;color:#8b90a4;margin:2px 0 5px">One file with scp</div><div style="display:flex;gap:9px"><code class="mh-code">${escHtml(scpCmd)}</code>${copyBtn(scpCmd)}</div></div>
        </div>
      </div>` : '';

    // Password card (per-user or shared) — filled asynchronously below.
    const pwCard = (perRecip || sharedPw) ? `<div class="mh-card" id="mh-pwcard" style="padding:15px"><div class="fx-muted" style="font-size:12px">Loading…</div></div>` : '';
    // Directory-only info callout.
    const dirCard = dirOnly ? `<div style="display:flex;align-items:flex-start;gap:11px;background:rgba(79,142,247,.08);border:1px solid rgba(79,142,247,.28);border-radius:12px;padding:12px 14px">
        <svg width="16" height="16" fill="none" stroke="#4f8ef7" viewBox="0 0 24 24" style="flex:none;margin-top:1px"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M12 11v5M12 8h.01" stroke-width="2" stroke-linecap="round"/></svg>
        <div style="font-size:12.5px;color:#b9bed0;line-height:1.55">This share uses <strong style="color:#e8eaf0;font-weight:600">your usual directory password</strong> — the same one you sign in to your workstation with. There's no TransferHUB password to generate, and we never store your directory password.</div></div>` : '';

    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `<div class="card sh" style="max-width:720px;width:100%">
      <div class="sh-hd" style="border-bottom:1px solid var(--border);padding-bottom:14px">
        <div><h3>Connect to “${escHtml(l.file)}”</h3>
          <div class="sh-sub" style="font-family:inherit;font-size:12.5px;color:var(--muted);margin-top:5px;line-height:1.5;max-width:520px">Mounts and scripts can't use single sign-on, so they need their own credential. Your login is always your directory username, <strong style="color:#b9bed0;font-weight:600">${escHtml(uname)}</strong>.</div></div>
        <button class="sh-x" id="mh-close">&times;</button></div>
      <div class="sh-body" style="gap:18px">${mountCard}${dlCard}${sftpCard}${pwCard}${dirCard}</div>
    </div>`;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelector('#mh-close').onclick = close;
    modal.addEventListener('click', e => { if (e.target === modal) close(); });
    modal.querySelectorAll('.mh-copy').forEach(b => b.onclick = () => {
        navigator.clipboard.writeText(b.dataset.v).catch(() => {});
        const t = b.textContent; b.textContent = 'Copied ✓'; setTimeout(() => { b.textContent = t; }, 1200);
    });
    modal.querySelectorAll('.mh-os-tab').forEach(t => t.onclick = () => {
        modal.querySelectorAll('.mh-os-tab').forEach(x => x.classList.toggle('on', x === t));
        modal.querySelectorAll('.mh-os-panel').forEach(p => p.hidden = p.dataset.os !== t.dataset.os);
    });
    const pwcard = modal.querySelector('#mh-pwcard');
    if (pwcard && perRecip) renderPwSection(pwcard, l.share_id);
    else if (pwcard && sharedPw) renderSharedPwSection(pwcard, l.share_id);
}

// Scoped explorer over a shared share: browse the tree, download any file, tick several
// files/folders for ONE archive, or grab a whole folder — all served setuid as the caller
// (kernel-enforced), confined to the share. The format dropdown drives every archive action;
// the server adapts the compression level to the total size (huge selections drop to "store").
function openShareBrowser(token, name, opts = {}) {
    _ensureShareCss();
    const rw = opts.accessMode === 'rw';
    const shareId = opts.shareId;
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;z-index:9999;padding:20px';
    modal.innerHTML = `<div class="card sh" style="max-width:720px;width:100%;max-height:86vh;display:flex;flex-direction:column">
        <div class="sh-hd" style="border-bottom:1px solid var(--border);padding-bottom:14px"><div style="min-width:0">
            <div style="display:flex;align-items:center;gap:11px"><h3 style="margin:0">${escHtml(name)}</h3>${rw ? '<span class="nb-upbadge">YOU CAN UPLOAD</span>' : ''}</div>
            <div id="nb-loc" style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#6d7288;margin-top:4px"></div></div>
            <button class="sh-x" id="nb-close">&times;</button></div>
        <div style="background:var(--surface);border-bottom:1px solid var(--border)">
          <div style="display:flex;align-items:center;gap:11px;padding:11px 22px;flex-wrap:wrap">
            <span id="nb-crumb" style="flex:1;min-width:180px;display:flex;align-items:center;gap:3px;flex-wrap:wrap;font-size:13px"></span>
            ${rw ? `<button class="btn btn-sm btn-secondary" id="nb-myuploads">My uploads · 0</button>
            <button class="nb-upbtn" id="nb-upload" title="Files upload into this share's incoming/ folder, then are virus-scanned and held for approval before they appear."><svg width="13" height="13" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M12 19V5M6 11l6-6 6 6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>Upload to incoming/</button>
            <input type="file" id="nb-file" hidden/>` : ''}</div>
          <div id="nb-selbar" style="display:none;align-items:center;gap:11px;padding:9px 22px;border-top:1px solid var(--border);background:rgba(79,142,247,.1);flex-wrap:wrap">
            <span id="nb-sellabel" style="font-size:12.5px;font-weight:600;color:#4f8ef7"></span><div style="flex:1"></div>
            <select id="nb-fmt" style="background:var(--surface);border:1px solid var(--border);color:var(--text);border-radius:7px;padding:6px 10px;font-size:12.5px;cursor:pointer;outline:none"><option value="zip">as .zip</option><option value="tar.gz">as .tar.gz</option><option value="tar.xz">as .tar.xz</option></select>
            <button class="btn btn-sm btn-primary" id="nb-dlsel">Download as one archive</button>
            <button id="nb-selclear" style="background:none;border:0;color:#8b90a4;font-size:12.5px;cursor:pointer;padding:6px 4px">Clear</button>
          </div>
        </div>
        ${rw ? `<div id="nb-uploads" style="display:none;overflow:auto;padding:8px 22px;border-bottom:1px solid var(--border);max-height:34vh"></div>` : ''}
        <div id="nb-list" style="overflow:auto;flex:1"><div class="loader" style="margin:30px auto"></div></div>
        <div style="padding:11px 22px;display:flex;align-items:center;gap:10px;font-size:11.5px;color:#6d7288;flex-wrap:wrap;border-top:1px solid var(--border)">
          <svg width="13" height="13" fill="none" stroke="#6d7288" viewBox="0 0 24 24" style="flex:none"><circle cx="12" cy="12" r="9" stroke-width="2"/><path d="M12 11v5M12 8h.01" stroke-width="2" stroke-linecap="round"/></svg>
          Served as your own account — you only ever receive files your account can read, and you can't navigate above the share root.
          <div style="flex:1"></div>
          <button class="btn btn-sm btn-secondary" id="nb-dlall" style="flex:none">Download whole share</button>
        </div></div>`;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelector('#nb-close').onclick = close;
    modal.addEventListener('click', e => { if (e.target === modal) close(); });
    let rel = '';
    let sel = new Set();
    const fmt = () => modal.querySelector('#nb-fmt').value || 'zip';
    const dl  = p => window.location.href = `/action/share/${encodeURIComponent(token)}/download?path=${encodeURIComponent(p)}`;
    const archiveUrl = items => {
        const q = new URLSearchParams(); q.set('fmt', fmt());
        (items || []).forEach(it => { if (it) q.append('item', it); });
        return `/action/share/${encodeURIComponent(token)}/archive?${q.toString()}`;
    };
    const arch = items => window.location.href = archiveUrl(items);
    const syncSel = () => {
        const bar = modal.querySelector('#nb-selbar'); bar.style.display = sel.size ? 'flex' : 'none';
        modal.querySelector('#nb-sellabel').textContent = `${sel.size} selected`;
    };
    modal.querySelector('#nb-dlsel').onclick = () => { if (sel.size) arch([...sel]); };
    modal.querySelector('#nb-selclear').onclick = () => { sel = new Set(); modal.querySelectorAll('.nb-chk').forEach(c => c.checked = false); syncSel(); };
    modal.querySelector('#nb-dlall').onclick = () => arch(rel ? [rel] : []);
    async function nav(r) {
        rel = r || ''; sel = new Set(); syncSel();
        const list = modal.querySelector('#nb-list'); list.innerHTML = '<div class="loader"></div>';
        // Breadcrumb: share name → folders; the last (current) segment is inert. The destination is the
        // breadcrumb, which is why the Upload button names it explicitly (easy to get wrong otherwise).
        const segs = rel ? rel.split('/') : [];
        const crumb = modal.querySelector('#nb-crumb');
        crumb.innerHTML = `<a class="nb-cr" data-r="">${escHtml(name)}</a>` + segs.map((s, i) => {
            const path = segs.slice(0, i + 1).join('/'), last = i === segs.length - 1;
            return ` <span class="nb-crsep">/</span> ` + (last ? `<span class="nb-crcur">${escHtml(s)}</span>` : `<a class="nb-cr" data-r="${escHtml(path)}">${escHtml(s)}</a>`);
        }).join('');
        crumb.querySelectorAll('.nb-cr').forEach(a => a.onclick = () => nav(a.dataset.r));
        const locEl = modal.querySelector('#nb-loc');
        if (locEl) locEl.textContent = (opts.loc || name) + (rel ? ' · /' + rel : '');
        const upBtnEl = modal.querySelector('#nb-upload');
        if (upBtnEl) {
            const folder = rel ? rel.split('/').pop() : name;
            const short = folder.length > 20 ? folder.slice(0, 18) + '…' : folder;
            upBtnEl.innerHTML = `<svg width="13" height="13" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M12 19V5M6 11l6-6 6 6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>Upload to ${escHtml(short)}`;
            upBtnEl.title = `Upload into /${rel} — quarantined, AV-scanned, and reviewer-approved before it appears`;
        }
        let d; try {
            const res = await fetch(`/api/share/${encodeURIComponent(token)}/list?path=${encodeURIComponent(rel)}`);
            if (_sessionLost(res)) {
                // Expired/missing session — an auth problem, NOT a revoked share. Prompt re-login
                // instead of the alarming "withdrawn" message (which is reserved for 403/404/410).
                list.innerHTML = _emptyState({ icon: 'lock', tint: 'blue', title: 'Your session expired', body: 'You’ve been signed out for security. Sign in again to keep browsing — your access to this share hasn’t changed.', button: 'Sign in again', btnId: 'nb-signin', btnPrimary: true });
                const s = list.querySelector('#nb-signin'); if (s) s.onclick = () => { window.location.href = '/login.html'; };
                return;
            }
            if (res.status === 403 || res.status === 404 || res.status === 410) {
                list.innerHTML = _emptyState({ icon: 'warning', tint: 'red', title: 'Access was withdrawn', body: 'This share is no longer available to your account. The data owner may have unpublished it or removed your access. Contact them if you think this is a mistake.' });
                return;
            }
            d = await res.json();
        }
        catch { list.innerHTML = _emptyState({ icon: 'info', tint: 'muted', title: 'Couldn’t reach the storage service', body: 'This share is temporarily unavailable. Your files are safe — this affects browsing only. Retry in a moment.', button: 'Retry', btnId: 'nb-retry' }); const r = list.querySelector('#nb-retry'); if (r) r.onclick = () => nav(rel); return; }
        const files = (d.files || []).slice().sort((a, b) => { const ad = a.type === 'directory', bd = b.type === 'directory'; if (ad !== bd) return ad ? -1 : 1; return (a.name || '').localeCompare(b.name || ''); });
        const fmtWhen = t => { if (!t) return ''; const d = new Date(typeof t === 'number' ? t * 1000 : t); return isNaN(d) ? '' : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }); };
        list.innerHTML = files.length ? files.map((f, i) => {
            const isDir = f.type === 'directory';
            return `<div class="nb-row">
                <input type="checkbox" class="nb-chk" data-i="${i}" style="accent-color:var(--accent);width:16px;height:16px;flex:none;cursor:pointer"/>
                ${_fileIcon(isDir)}
                <span class="nb-name${isDir ? ' nav' : ''}" data-i="${i}" style="flex:1;font-size:13.5px;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:${isDir ? 'pointer' : 'default'}">${escHtml(f.name)}</span>
                <span style="font-size:11.5px;color:#6d7288;flex:none;width:70px;text-align:right;font-variant-numeric:tabular-nums">${isDir ? '' : fxFmtSize(f.size)}</span>
                <span style="font-size:11.5px;color:#6d7288;flex:none;width:96px;text-align:right">${escHtml(fmtWhen(f.mtime))}</span>
                <button class="nb-dl-btn" data-i="${i}" data-dir="${isDir ? 1 : 0}">Download</button></div>`;
        }).join('') : (rel
            ? '<div class="sh-empty" style="padding:30px;text-align:center;color:var(--muted);font-size:13px">This folder is empty.</div>'
            : _emptyState({ icon: 'lock', tint: 'blue', title: 'Nothing here you can read', body: 'This share exists, but none of its files are readable by your account right now. Downloads are served as you, so you only ever see files your account is permitted to open.' }));
        list.querySelectorAll('.nb-name.nav').forEach(el => { const f = files[+el.dataset.i]; el.onclick = () => nav(f.rel_path); });
        list.querySelectorAll('.nb-dl-btn').forEach(b => b.onclick = () => { const f = files[+b.dataset.i]; b.dataset.dir === '1' ? arch([f.rel_path]) : dl(f.rel_path); });
        list.querySelectorAll('.nb-chk').forEach(c => c.onchange = () => {
            const rp = files[+c.dataset.i].rel_path;
            if (c.checked) sel.add(rp); else sel.delete(rp);
            syncSel();
        });
    }

    // ── Uploads (R/W shares only): contribute into the current folder ──────────
    // Every file is quarantined + AV-scanned and needs internal approval before it
    // joins the share; nothing the recipient uploads is ever visible to others until then.
    if (rw) {
        const upBtn = modal.querySelector('#nb-upload');
        const fileInput = modal.querySelector('#nb-file');
        const panel = modal.querySelector('#nb-uploads');
        const myBtn = modal.querySelector('#nb-myuploads');
        let panelOpen = false;

        async function loadMyUploads() {
            panel.innerHTML = '<div class="loader"></div>';
            let d;
            try { d = await (await fetch(`/api/share/${encodeURIComponent(token)}/my-uploads`)).json(); }
            catch { panel.innerHTML = '<div class="fx-muted" style="font-size:12px">Failed to load your uploads.</div>'; return; }
            const ups = d.uploads || [];
            myBtn.textContent = `My uploads · ${ups.length}`;
            if (!ups.length) { panel.innerHTML = `<div class="fx-muted" style="font-size:12px">You haven't uploaded anything to this share yet.</div>`; return; }
            const badge = s => {
                const map = { scanning: ['#8a8a8a', '⏳ Scanning'], pending: ['#d9a441', '⏳ Pending approval'],
                    approved: ['#3fa55d', '✓ Approved — now in the share'], rejected: ['#8a8a8a', '✕ Rejected'],
                    infected: ['#e5534b', 'Blocked (infected)'], error: ['#d9a441', 'Scan error'] };
                const [c, t] = map[s] || ['#8a8a8a', s];
                return `<span style="color:${c};font-weight:600;font-size:12px;white-space:nowrap">${escHtml(t)}</span>`;
            };
            panel.innerHTML = `<div class="fx-muted" style="font-size:12px;margin-bottom:6px">Your uploads to this share</div>` +
                ups.map(u => `<div style="display:flex;align-items:center;gap:10px;padding:6px 4px;border-bottom:1px solid var(--border)">
                    <span style="flex:1;min-width:0">📄 ${escHtml(u.filename)}<div class="fx-muted" style="font-size:11px;font-family:monospace;overflow:hidden;text-overflow:ellipsis">→ ${escHtml(u.path || '')}</div></span>
                    ${badge(u.status)}</div>`).join('');
        }

        upBtn.onclick = () => fileInput.click();
        fileInput.onchange = async () => {
            const f = fileInput.files && fileInput.files[0];
            if (!f) return;
            const old = upBtn.textContent;
            upBtn.disabled = true; upBtn.textContent = '⏳ Scanning…';
            // Writes are confined to the share's incoming/ folder. If the recipient is browsing inside
            // incoming/ keep that subpath; otherwise the file lands at the incoming/ root.
            const upDest = /^incoming(\/|$)/.test(rel || '') ? rel : 'incoming';
            const fd = new FormData();
            fd.append('file', f); fd.append('path', upDest); fd.append('csrf_token', csrfToken);
            let d = {}, ok = false;
            try {
                const res = await fetch(`/action/share/${shareId}/upload`, { method: 'POST', body: fd });
                d = await res.json().catch(() => ({}));
                ok = res.ok;
                if (!ok) throw new Error(d.detail || 'Upload failed');
            } catch (err) {
                showToast(err.message || 'Upload failed', 'error');
            }
            fileInput.value = ''; upBtn.disabled = false; upBtn.textContent = old;
            if (ok) {
                if (d.status === 'infected') showToast('🦠 Blocked — the file failed the virus scan and was discarded', 'error');
                else if (d.status === 'pending') showToast('✅ Uploaded to incoming/ — pending internal approval before it appears in the share');
                else showToast('Uploaded — status: ' + (d.status || 'unknown'));
                if (!panelOpen) { panelOpen = true; panel.style.display = ''; myBtn.classList.add('btn-primary'); }
                loadMyUploads();
            }
        };
        myBtn.onclick = () => {
            panelOpen = !panelOpen;
            panel.style.display = panelOpen ? '' : 'none';
            myBtn.classList.toggle('btn-primary', panelOpen);
            if (panelOpen) loadMyUploads();
        };
        // Show the count up front (My uploads · N) without forcing the panel open.
        (async () => { try { const d = await (await fetch(`/api/share/${encodeURIComponent(token)}/my-uploads`)).json();
            const n = (d.uploads || []).length; myBtn.textContent = `My uploads · ${n}`; } catch {} })();
    }

    if (opts.expired) {
        modal.querySelector('#nb-list').innerHTML = _emptyState({ icon: 'clock', tint: 'amber', title: 'This share has expired', body: 'The data owner set an expiry date and it has passed, so the files are no longer available. Ask them to extend it if you still need access.', button: 'Request an extension', btnId: 'nb-extend' });
        const eb = modal.querySelector('#nb-extend');
        if (eb) eb.onclick = () => { modal.remove(); openRequestModal(); };
        modal.querySelector('#nb-crumb').innerHTML = `<span class="nb-crcur">${escHtml(name)}</span>`;
    } else {
        nav('');
    }
}

// A 3P's OWN audit trail. The endpoint is strictly self-scoped server-side
// (actor = the signed-in user), so this only ever shows the caller's own events.
async function loadMyActivity() {
    const el = document.getElementById('activity-cards');
    if (!el) return;
    let data;
    try { const res = await fetch('/api/my-activity'); if (_sessionLost(res)) { window.location.href = '/login.html'; return; } data = await res.json(); }
    catch { el.className = ''; el.innerHTML = '<div class="xs-empty">Failed to load.</div>'; return; }
    const events = data.events || [];
    if (!events.length) { el.className = ''; el.innerHTML = '<div class="xs-empty">No activity recorded yet — your sign-ins, requests, and downloads will appear here.</div>'; return; }
    const outCol = o => (o === 'denied' || o === 'error') ? '#ef4444' : '#22c55e';
    el.className = '';
    el.innerHTML = `<div class="xa-card">
      ${events.map(e => `
      <div class="xa-row">
        <div class="xa-time">${escHtml(e.ts ? new Date(e.ts).toLocaleString() : '—')}</div>
        <div class="xa-ev">${escHtml(e.event_type || '')}</div>
        <div class="xa-out" style="color:${outCol(e.outcome)}">${escHtml(e.outcome || '')}</div>
        <div class="xa-res" title="${escHtml(e.target || '')}">${escHtml(e.target || '—')}</div>
      </div>`).join('')}</div>`;
}

function escHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"]/g,
        c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

// ── Share change-requests (3P) ──────────────────────────────────────────────
// A 3P asks the data owners to create or change a share (add/remove files, change
// recipients, extend, enable uploads) as one bundled request; a VCC reviews and applies it.
function _reqSummaryText(r) {
    const s = r.summary || {}, parts = [];
    if (s.new_share) parts.push('New share');
    if (s.add_files) parts.push(`add ${s.add_files} file(s)`);
    if (s.remove_files) parts.push(`remove ${s.remove_files} file(s)`);
    if (s.add_recipients) parts.push(`+${s.add_recipients} recipient(s)`);
    if (s.rm_recipients) parts.push(`−${s.rm_recipients} recipient(s)`);
    if (s.extend_h) parts.push(`extend ${Math.round(s.extend_h / 24)}d`);
    if (s.enable_uploads) parts.push('enable uploads');
    return parts.join(' · ') || '—';
}

async function loadMyRequests() {
    const el = document.getElementById('requests-cards');
    if (!el) return;
    let d;
    try { d = await (await fetch('/api/my-share-requests')).json(); }
    catch { el.className = ''; el.innerHTML = '<div class="xs-empty">Failed to load.</div>'; return; }
    const reqs = d.requests || [];
    if (!reqs.length) { el.className = ''; el.innerHTML = '<div class="xs-empty">No requests yet — click “New request” to ask a data owner for a share or a change.</div>'; return; }
    const STATUS = { pending: ['rgba(245,158,11,.16)', '#f59e0b', 'PENDING'], approved: ['rgba(34,197,94,.16)', '#22c55e', 'APPROVED'], denied: ['rgba(239,68,68,.16)', '#ef4444', 'DENIED'] };
    const fmtDate = iso => { if (!iso) return '—'; const dt = new Date(iso); return isNaN(dt) ? '—' : dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }); };
    el.className = 'xr-cards';
    el.innerHTML = reqs.map(r => {
        const s = r.summary || {};
        const [stBg, stFg, stLabel] = STATUS[r.status] || ['rgba(255,255,255,.06)', 'var(--muted)', (r.status || '').toUpperCase()];
        const title = r.target_kind === 'new' ? `New share: ${escHtml(r.target_share_name || '—')}` : `Changes to ${escHtml(r.target_share_name || '—')}`;
        const pills = [];
        if (s.new_share) pills.push(['set', 'new share']);
        if (s.add_files) pills.push(['add', `+ ${s.add_files} file${s.add_files === 1 ? '' : 's'}`]);
        if (s.remove_files) pills.push(['rm', `− ${s.remove_files} file${s.remove_files === 1 ? '' : 's'}`]);
        if (s.add_recipients) pills.push(['add', `+ ${s.add_recipients} recipient${s.add_recipients === 1 ? '' : 's'}`]);
        if (s.rm_recipients) pills.push(['rm', `− ${s.rm_recipients} recipient${s.rm_recipients === 1 ? '' : 's'}`]);
        if (s.extend_h) pills.push(['set', `extend ${Math.round(s.extend_h / 24)}d`]);
        if (s.enable_uploads) pills.push(['set', 'enable uploads']);
        const pillsHtml = pills.map(([c, l]) => `<span class="xr-pill ${c}">${l}</span>`).join('') || '<span class="xr-pill set">no changes</span>';
        const note = (r.status !== 'pending' && r.review_comment) ? `<div class="xr-note"><b>Reviewer:</b> “${escHtml(r.review_comment)}”</div>` : '';
        return `<div class="xr-card">
            <div class="xr-titleline"><span class="xr-title">${title}</span><span class="xr-badge" style="background:${stBg};color:${stFg}">${stLabel}</span></div>
            <div class="xr-meta">target <span class="mono">${escHtml(r.target_share_name || '—')}</span> · submitted ${fmtDate(r.created_at)}</div>
            <div class="xr-pills">${pillsHtml}</div>
            <div class="xr-why">“${escHtml(r.justification || '')}”</div>
            ${note}
          </div>`;
    }).join('');
}

function _ensureShareCss() {}  // sh-* chrome ships in shared.css (loaded via <link>)

function _mkChips(mount, cls, placeholder) {
    const vals = [];
    const pre = cls === 'add' ? '＋ ' : cls === 'rm' ? '－ ' : '';
    const input = document.createElement('input');
    input.className = 'sh-chipin'; input.placeholder = placeholder; input.style.minWidth = '200px';
    const render = () => {
        mount.querySelectorAll('.sh-pill').forEach(c => c.remove());
        vals.forEach((v, i) => {
            const pill = document.createElement('span');
            pill.className = 'sh-pill ' + cls;
            pill.innerHTML = `<span>${pre}${escHtml(v)}</span><button title="Remove">×</button>`;
            pill.querySelector('button').onclick = () => { vals.splice(i, 1); render(); mount.dispatchEvent(new Event('input', { bubbles: true })); };
            mount.insertBefore(pill, input);
        });
    };
    const add = () => {
        input.value.split(',').map(x => x.trim()).filter(Boolean).forEach(v => { if (!vals.includes(v)) vals.push(v); });
        input.value = ''; render(); mount.dispatchEvent(new Event('input', { bubbles: true }));
    };
    input.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); add(); } });
    input.addEventListener('blur', add);
    mount.appendChild(input);
    return { values: () => vals.slice() };
}

async function openRequestModal() {
    _ensureShareCss();
    let shares = [];
    try {
        const d = await (await fetch('/api/shared-links')).json();
        shares = (d.links || []).filter(l => l.is_share).map(l => ({ id: l.share_id, name: l.file, token: l.token }));
    } catch {}
    const shareOpts = shares.length ? shares.map((s, i) => `<option value="${i}">${escHtml(s.name)}</option>`).join('') : '<option value="">(no shares yet)</option>';
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;z-index:9999;padding:20px';
    modal.innerHTML = `<div class="card sh" style="max-width:640px;width:100%;max-height:92vh;display:flex;flex-direction:column">
      <div class="sh-hd"><div><h3>New request</h3><div style="font-size:12.5px;color:var(--muted);margin-top:4px">One request can carry several changes. A reviewer applies them together.</div></div>
        <button class="sh-x" id="rq-x">&times;</button></div>
      <div class="sh-body" style="overflow:auto">
        <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
          <span class="sh-lab" style="margin:0">Target</span>
          <div class="sh-seg" id="rq-target"><button data-t="existing" class="on">An existing share</button><button data-t="new">A new share</button></div>
          <div id="rq-existing" style="margin-top:10px"><select class="sh-inp" id="rq-share">${shareOpts}</select></div>
          <div id="rq-new" style="margin-top:10px;display:none"><input class="sh-inp" id="rq-name" placeholder="Name for the new share (e.g. Project Falcon test data)"/></div>
        </div>
        <div>
          <div class="sh-tabs">
            <button class="sh-tab active" data-tab="files">Files<span class="sh-tab-b" id="rq-b-files" style="display:none"></span></button>
            <button class="sh-tab" data-tab="recip">Recipients<span class="sh-tab-b" id="rq-b-recip" style="display:none"></span></button>
            <button class="sh-tab" data-tab="settings">Settings</button>
          </div>
          <div class="sh-tabpanel" data-panel="files">
            <div style="display:flex;align-items:flex-start;gap:11px;background:rgba(34,197,94,.07);border:1px solid rgba(34,197,94,.28);border-radius:10px;padding:11px 14px;margin-bottom:13px">
              <svg width="16" height="16" fill="none" stroke="#22c55e" viewBox="0 0 24 24" style="flex:none;margin-top:1px"><path d="M9 12l2 2 4-4" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="12" r="9" stroke-width="2"/></svg>
              <div style="font-size:12.5px;color:#b9bed0;line-height:1.55">This picker only shows files <strong style="color:#e8eaf0;font-weight:600">your own account can already read</strong>. You can't request access you don't have — so nothing you pick here can widen your access.</div>
            </div>
            <label class="sh-lab">Add files &amp; folders</label>
            <div style="border:1px solid var(--border);border-radius:12px;background:#191d29;overflow:hidden">
              <div style="padding:10px 14px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:9px;flex-wrap:wrap">
                <b style="font-size:12.5px;font-weight:650">Browse &amp; pick</b>
                <span id="rq-fp-crumb" style="font-size:11px;color:#8b90a4;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;display:flex;align-items:center;gap:4px;flex-wrap:wrap"></span>
              </div>
              <div id="rq-fp-list" style="max-height:230px;overflow:auto;padding:4px 0"><div class="loader" style="margin:22px auto"></div></div>
            </div>
            <div id="rq-picked" class="sh-picked"></div>
            <div id="rq-remove-wrap" style="margin-top:18px">
              <label class="sh-lab">Remove from the share</label>
              <div id="rq-remove-list" class="sh-note">Select a share to load its current contents…</div>
            </div>
          </div>
          <div class="sh-tabpanel" data-panel="recip" hidden>
            <div style="font-size:12.5px;color:var(--muted);line-height:1.55;margin-bottom:13px">Ask for people or groups to be added to or removed from this share. The reviewer re-runs the read pre-check for anyone added.</div>
            <div style="border:1px solid var(--border);border-radius:12px;background:#191d29;padding:15px;display:flex;flex-direction:column;gap:13px">
              <div><label class="sh-lab" style="display:block;margin-bottom:8px">Add</label><div class="sh-chips" id="rq-add"></div></div>
              <div><label class="sh-lab" style="display:block;margin-bottom:8px">Remove</label><div class="sh-chips" id="rq-rm"></div></div>
            </div>
          </div>
          <div class="sh-tabpanel" data-panel="settings" hidden>
            <div style="border:1px solid var(--border);border-radius:12px;background:#191d29;padding:15px;display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:13px">
              <b style="font-size:13px;font-weight:650">Extend</b>
              <label style="display:inline-flex;align-items:center;gap:9px;font-size:13px"><input type="checkbox" id="rq-extend-on"/> Request a new lifetime of
                <select class="sh-inp" id="rq-ttl" style="width:auto;padding:8px 10px"><option value="7">another 7 days</option><option value="14">another 14 days</option><option value="30" selected>another 30 days</option></select></label>
              <span style="font-size:11.5px;color:#6d7288;flex:1;min-width:180px">The reviewer sets the new window when they re-publish.</span>
            </div>
            <div style="border:1px solid var(--border);border-radius:12px;background:#191d29;padding:15px;display:flex;align-items:center;gap:14px;flex-wrap:wrap">
              <b style="font-size:13px;font-weight:650">Uploads</b>
              <label style="display:inline-flex;align-items:center;gap:9px;font-size:13px;cursor:pointer"><input type="checkbox" id="rq-uploads"/> Ask for this share to be made read-write</label>
              <span style="font-size:11.5px;color:#6d7288;flex:1;min-width:220px;line-height:1.5">Your uploads would still be quarantined, virus-scanned, and held for approval before joining the share.</span>
            </div>
          </div>
        </div>
        <div>
          <label class="sh-lab">Justification <span style="color:var(--danger);text-transform:none;letter-spacing:normal">·  required</span></label>
          <textarea class="sh-inp" id="rq-just" rows="2" placeholder="Why do you need this? The reviewer sees this verbatim."></textarea>
        </div>
        <div id="rq-err" class="sh-msg" style="color:var(--danger);display:none"></div>
      </div>
      <div class="sh-foot"><div style="flex:1;min-width:0;display:flex;align-items:center;gap:8px;flex-wrap:wrap"><span class="sh-lab" style="margin:0">Request</span><span class="sh-msg" id="rq-sum" style="color:var(--muted)"></span></div>
        <div style="display:flex;gap:10px;flex:none"><button class="btn btn-secondary" id="rq-cancel">Cancel</button><button class="btn btn-primary" id="rq-submit">Submit request</button></div></div>
    </div>`;
    document.body.appendChild(modal);
    const close = () => modal.remove();
    modal.querySelector('#rq-x').onclick = close;
    modal.querySelector('#rq-cancel').onclick = close;
    modal.addEventListener('click', e => { if (e.target === modal) close(); });
    const showErr = m => { const el = modal.querySelector('#rq-err'); el.textContent = m; el.style.display = m ? 'block' : 'none'; };

    // tabs
    modal.querySelectorAll('.sh-tab').forEach(t => t.onclick = () => {
        modal.querySelectorAll('.sh-tab').forEach(x => x.classList.toggle('active', x === t));
        modal.querySelectorAll('.sh-tabpanel').forEach(p => p.hidden = p.dataset.panel !== t.dataset.tab);
    });

    const addRec = _mkChips(modal.querySelector('#rq-add'), 'add', 'username or group, then Enter');
    const rmRec  = _mkChips(modal.querySelector('#rq-rm'),  'rm', 'username or group, then Enter');
    // A request just names people/groups; classify each entry for the backend contract. Partner AD
    // groups follow the grp-<…> convention; everything else is an individual directory user.
    const _isGroup = v => /^grp[-_]/i.test(v);
    const _splitRec = arr => ({ users: arr.filter(v => !_isGroup(v)), groups: arr.filter(_isGroup) });

    let addFilesSel = [], removeSel = [], target = 'existing';
    const curShare = () => shares[Number(modal.querySelector('#rq-share').value)] || null;

    const fpInSel = fp => addFilesSel.some(it => it.path === fp);
    const renderPicked = () => {
        const box = modal.querySelector('#rq-picked');
        box.innerHTML = addFilesSel.length
            ? addFilesSel.map((it, i) => `<span class="sh-pill add" data-i="${i}"><span style="display:inline-flex;align-items:center;gap:6px">${_fileIcon(it.type === 'directory')}${escHtml(it.name)}</span><button title="Remove">×</button></span>`).join('')
            : '<span class="sh-note" style="margin:0">No files picked yet.</span>';
        box.querySelectorAll('.sh-pill button').forEach((b, i) => b.onclick = () => { addFilesSel.splice(i, 1); renderPicked(); updateSummary(); });
        modal.querySelectorAll('.rq-fp-chk').forEach(c => { c.checked = fpInSel(c.dataset.fp); });  // keep the inline list in sync
    };

    // Inline browse-and-pick over /api/files — the 3P only ever sees entries their own account can read
    // (setuid, kernel-enforced), so anything picked here already passes the Amt-02 read pre-check.
    let fpVol = '', fpRel = '';
    async function fpNav(vol, rel) {
        fpVol = vol || ''; fpRel = rel || '';
        const list = modal.querySelector('#rq-fp-list');
        list.innerHTML = '<div class="loader" style="margin:22px auto"></div>';
        const segs = fpRel ? fpRel.split('/') : [];
        const crumb = modal.querySelector('#rq-fp-crumb');
        crumb.innerHTML = `<span class="rq-cr" data-v="" data-r="" style="cursor:pointer">Volumes</span>`
            + (fpVol ? ` › <span class="rq-cr" data-v="${escHtml(fpVol)}" data-r="" style="cursor:pointer">${escHtml(fpVol.replace(/^nfs:/, ''))}</span>` : '')
            + segs.map((s, i) => ` › <span class="rq-cr" data-v="${escHtml(fpVol)}" data-r="${escHtml(segs.slice(0, i + 1).join('/'))}" style="cursor:pointer">${escHtml(s)}</span>`).join('');
        crumb.querySelectorAll('.rq-cr').forEach(a => a.onclick = () => fpNav(a.dataset.v, a.dataset.r));
        let data;
        try {
            const url = fpVol ? `/api/files?vol=${encodeURIComponent(fpVol)}&path=${encodeURIComponent(fpRel)}` : '/api/files';
            const res = await fetch(url);
            if (_sessionLost(res)) { window.location.href = '/login.html'; return; }
            data = await res.json();
        } catch { list.innerHTML = '<div style="padding:20px;text-align:center;color:var(--muted);font-size:12.5px">Failed to load.</div>'; return; }
        const atRoot = !fpVol;
        const files = (data.files || []).slice().sort((a, b) => { const ad = a.type === 'directory', bd = b.type === 'directory'; if (ad !== bd) return ad ? -1 : 1; return (a.name || '').localeCompare(b.name || ''); });
        if (!files.length) { list.innerHTML = `<div style="padding:24px;text-align:center;color:var(--muted);font-size:12.5px">${atRoot ? 'No volumes available.' : 'Nothing here you can access.'}</div>`; return; }
        list.innerHTML = files.map((f, i) => {
            if (atRoot) return `<div class="rq-fp-open" data-i="${i}" style="display:flex;align-items:center;gap:11px;padding:8px 14px;cursor:pointer">${_fileIcon(true)}<span style="flex:1;font-size:13px">${escHtml(f.name)}</span><span style="font-size:11px;color:#6d7288">open ›</span></div>`;
            const isDir = f.type === 'directory';
            return `<div style="display:flex;align-items:center;gap:11px;padding:8px 14px">
                <input type="checkbox" class="rq-fp-chk" data-fp="${escHtml(f.file_path)}" data-i="${i}" ${fpInSel(f.file_path) ? 'checked' : ''} style="accent-color:var(--accent);width:15px;height:15px;flex:none;cursor:pointer"/>
                ${_fileIcon(isDir)}
                <span class="rq-fp-name${isDir ? ' nav' : ''}" data-i="${i}" style="flex:1;font-size:13px;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:${isDir ? 'pointer' : 'default'}">${escHtml(f.name)}</span>
                <span style="font-size:11px;color:#6d7288;flex:none;font-variant-numeric:tabular-nums">${isDir ? '' : fxFmtSize(f.size)}</span></div>`;
        }).join('');
        if (atRoot) {
            list.querySelectorAll('.rq-fp-open').forEach(row => { const f = files[+row.dataset.i]; row.onclick = () => fpNav(f.vol, f.rel_path || ''); });
        } else {
            list.querySelectorAll('.rq-fp-name.nav').forEach(el => { const f = files[+el.dataset.i]; el.onclick = () => fpNav(fpVol, f.rel_path); });
            list.querySelectorAll('.rq-fp-chk').forEach(c => c.onchange = () => {
                const f = files[+c.dataset.i];
                if (c.checked) { if (!fpInSel(f.file_path)) addFilesSel.push({ path: f.file_path, name: f.name, type: f.type, vol: f.vol || fpVol }); }
                else addFilesSel = addFilesSel.filter(it => it.path !== f.file_path);
                renderPicked(); updateSummary();
            });
        }
    }
    renderPicked();
    fpNav('', '');

    async function loadRemoveList() {
        const box = modal.querySelector('#rq-remove-list');
        const sh = curShare();
        if (!sh || !sh.token) { box.textContent = 'Select a share first.'; return; }
        box.innerHTML = '<div class="loader"></div>';
        let files = [];
        try { const d = await (await fetch(`/api/share/${encodeURIComponent(sh.token)}/list?path=`)).json(); files = d.files || []; }
        catch { box.textContent = 'Failed to load contents.'; return; }
        if (!files.length) { box.textContent = 'This share is empty.'; return; }
        box.innerHTML = files.map(f => `<div class="sh-row"><input type="checkbox" class="rq-rm-chk" data-rel="${escHtml(f.rel_path)}"/><span class="sh-nm" style="display:inline-flex;align-items:center;gap:8px">${_fileIcon(f.type === 'directory')}${escHtml(f.name)}</span></div>`).join('');
        box.querySelectorAll('.rq-rm-chk').forEach(c => c.onchange = () => {
            removeSel = [...box.querySelectorAll('.rq-rm-chk:checked')].map(x => x.dataset.rel);
            updateSummary();
        });
    }
    modal.querySelector('#rq-share').onchange = () => { removeSel = []; loadRemoveList(); };

    const setTarget = t => {
        target = t;
        modal.querySelectorAll('#rq-target button').forEach(b => b.classList.toggle('on', b.dataset.t === t));
        modal.querySelector('#rq-existing').style.display = t === 'existing' ? '' : 'none';
        modal.querySelector('#rq-new').style.display = t === 'new' ? '' : 'none';
        modal.querySelector('#rq-remove-wrap').style.display = t === 'existing' ? '' : 'none';
        if (t === 'existing') loadRemoveList();
        updateSummary();
    };
    modal.querySelectorAll('#rq-target button').forEach(b => b.onclick = () => setTarget(b.dataset.t));

    function buildPayload() {
        const p = {};
        if (target === 'new') p.new_share = { name: modal.querySelector('#rq-name').value.trim() };
        if (addFilesSel.length) p.add_files = addFilesSel;
        if (target === 'existing' && removeSel.length) p.remove_files = removeSel;
        const _a = _splitRec(addRec.values()), _r = _splitRec(rmRec.values());
        const rec = { add_users: _a.users, remove_users: _r.users, add_groups: _a.groups, remove_groups: _r.groups };
        if (rec.add_users.length || rec.remove_users.length || rec.add_groups.length || rec.remove_groups.length) p.recipients = rec;
        if (modal.querySelector('#rq-extend-on').checked) p.extend = { ttl_h: Number(modal.querySelector('#rq-ttl').value) * 24 };
        if (modal.querySelector('#rq-uploads').checked) p.enable_uploads = true;
        return p;
    }
    function changeCount(p) {
        const r = p.recipients || {};
        const nr = (r.add_users || []).length + (r.remove_users || []).length + (r.add_groups || []).length + (r.remove_groups || []).length;
        return [(p.add_files || []).length, (p.remove_files || []).length, nr, p.extend, p.enable_uploads].filter(Boolean).length;
    }
    function updateSummary() {
        const p = buildPayload(), parts = [];
        if (p.new_share && p.new_share.name) parts.push('new share');
        if (p.add_files) parts.push(`add ${p.add_files.length} file(s)`);
        if (p.remove_files) parts.push(`−${p.remove_files.length} file(s)`);
        const r = p.recipients || {};
        const na = (r.add_users || []).length + (r.add_groups || []).length, nrm = (r.remove_users || []).length + (r.remove_groups || []).length;
        if (na) parts.push(`+${na} recipient(s)`); if (nrm) parts.push(`−${nrm} recipient(s)`);
        if (p.extend) parts.push(`extend ${Math.round(p.extend.ttl_h / 24)}d`);
        if (p.enable_uploads) parts.push('enable uploads');
        modal.querySelector('#rq-sum').textContent = parts.length ? `${parts.length} change${parts.length > 1 ? 's' : ''} · ${parts.join(' · ')}` : 'Nothing requested yet — pick files, recipients, or settings above';
        const nf = (addFilesSel.length + removeSel.length), nrec = na + nrm;
        const bf = modal.querySelector('#rq-b-files'), br = modal.querySelector('#rq-b-recip');
        bf.textContent = nf || ''; bf.style.display = nf ? '' : 'none';
        br.textContent = nrec || ''; br.style.display = nrec ? '' : 'none';
    }
    modal.addEventListener('input', updateSummary);
    setTarget('existing');

    modal.querySelector('#rq-submit').onclick = async () => {
        showErr('');
        const just = modal.querySelector('#rq-just').value.trim();
        const p = buildPayload();
        if (target === 'new' && !(p.new_share && p.new_share.name)) return showErr('Give the new share a name.');
        if (target === 'existing' && !curShare()) return showErr('Pick a share to change.');
        if (target === 'existing' && changeCount(p) === 0) return showErr('Add at least one change.');
        if (!just) return showErr('A justification is required.');
        const fd = new FormData();
        fd.append('target_kind', target);
        if (target === 'existing') fd.append('share_id', curShare().id);
        fd.append('payload', JSON.stringify(p));
        fd.append('justification', just);
        fd.append('csrf_token', csrfToken);
        const btn = modal.querySelector('#rq-submit'); btn.disabled = true; btn.textContent = 'Submitting…';
        let d = {}, ok = false;
        try { const res = await fetch('/action/share-request', { method: 'POST', body: fd }); d = await res.json().catch(() => ({})); ok = res.ok; } catch {}
        if (ok) { close(); showToast('✅ Request submitted — a reviewer will action it'); loadMyRequests(); }
        else { btn.disabled = false; btn.textContent = 'Submit request'; showErr(d.detail || 'Failed to submit.'); }
    };
}

// A setuid, ACL-enforced file/folder picker over /api/files. The 3P only ever sees entries their
// own account can read (kernel-enforced by the storage-broker), so anything they pick is by
// construction hardlinkable into a share (it already passes the Amt-02 read pre-check).
async function openFilePicker(seed, onDone) {
    _ensureShareCss();
    const picked = new Map();
    (seed || []).forEach(it => picked.set(it.path, it));
    const m = document.createElement('div');
    m.className = 'modal-overlay';
    m.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;z-index:10000;padding:20px';
    m.innerHTML = `<div class="card sh" style="max-width:600px;width:100%;max-height:88vh;display:flex;flex-direction:column">
      <div class="sh-hd"><div><h3>Pick files &amp; folders</h3><div class="sh-sub">You only see what your account can read.</div></div><button class="sh-x" id="fp-x">&times;</button></div>
      <div style="display:flex;align-items:center;gap:10px;padding:8px 20px;border-top:1px solid var(--border);border-bottom:1px solid var(--border)">
        <button class="btn btn-sm" id="fp-up" title="Up">⬆</button><span class="sh-crumb" id="fp-crumb" style="flex:1"></span></div>
      <div id="fp-list" class="sh-pane-body" style="flex:1;overflow:auto;padding:6px 6px"></div>
      <div class="sh-foot"><span class="sh-msg" id="fp-sum" style="color:var(--muted)"></span>
        <div style="display:flex;gap:10px"><button class="btn" id="fp-cancel">Cancel</button><button class="btn btn-primary" id="fp-done">Add selected</button></div></div>
    </div>`;
    document.body.appendChild(m);
    const close = () => m.remove();
    m.querySelector('#fp-x').onclick = close; m.querySelector('#fp-cancel').onclick = close;
    m.addEventListener('click', e => { if (e.target === m) close(); });
    const sum = () => { m.querySelector('#fp-sum').textContent = picked.size ? `${picked.size} selected` : 'Nothing selected'; };

    async function nav(vol, rel) {
        vol = vol || ''; rel = rel || '';
        const list = m.querySelector('#fp-list'); list.innerHTML = '<div class="sh-empty" style="padding:24px;text-align:center;color:var(--muted)"><div class="loader"></div></div>';
        const up = m.querySelector('#fp-up');
        up.disabled = !vol;
        up.onclick = () => { if (!rel) nav('', ''); else nav(vol, rel.split('/').slice(0, -1).join('/')); };
        let data;
        try {
            const url = vol ? `/api/files?vol=${encodeURIComponent(vol)}&path=${encodeURIComponent(rel)}` : '/api/files';
            const res = await fetch(url);
            if (_sessionLost(res)) { window.location.href = '/login.html'; return; }
            data = await res.json();
        } catch { list.innerHTML = '<div style="padding:20px;color:var(--muted)">Failed to load.</div>'; return; }
        const atRoot = !vol;
        m.querySelector('#fp-crumb').textContent = vol ? `${vol.replace(/^nfs:/, '')}${rel ? '/' + rel : ''}` : '🗄️ Volumes';
        const files = (data.files || []).slice().sort((a, b) => { const ad = a.type === 'directory', bd = b.type === 'directory'; if (ad !== bd) return ad ? -1 : 1; return (a.name || '').localeCompare(b.name || ''); });
        if (!files.length) { list.innerHTML = `<div style="padding:24px;text-align:center;color:var(--muted);font-size:12.5px">${atRoot ? 'No volumes available.' : 'Nothing here you can access.'}</div>`; return; }
        list.innerHTML = files.map((f, i) => {
            if (atRoot) return `<div class="sh-row" data-i="${i}"><span class="sh-nm nav">🗄️ ${escHtml(f.name)}</span><span class="sh-sz">open ›</span></div>`;
            const isDir = f.type === 'directory', ck = picked.has(f.file_path) ? 'checked' : '';
            return `<div class="sh-row"><input type="checkbox" class="fp-chk" data-i="${i}" ${ck}/><span class="sh-nm ${isDir ? 'nav' : ''}" data-i="${i}" style="display:inline-flex;align-items:center;gap:8px">${_fileIcon(isDir)}${escHtml(f.name)}</span><span class="sh-sz">${isDir ? '' : fxFmtSize(f.size)}</span></div>`;
        }).join('');
        if (atRoot) {
            list.querySelectorAll('.sh-row').forEach(row => { const f = files[Number(row.dataset.i)]; row.onclick = () => nav(f.vol, f.rel_path || ''); });
        } else {
            list.querySelectorAll('.sh-nm.nav').forEach(el => { const f = files[Number(el.dataset.i)]; el.onclick = () => nav(vol, f.rel_path); });
            list.querySelectorAll('.fp-chk').forEach(c => c.onchange = () => {
                const f = files[Number(c.dataset.i)];
                if (c.checked) picked.set(f.file_path, { path: f.file_path, name: f.name, type: f.type, vol: f.vol || vol });
                else picked.delete(f.file_path);
                sum();
            });
        }
    }
    m.querySelector('#fp-done').onclick = () => { onDone([...picked.values()]); close(); };
    sum(); nav('', '');
}
document.addEventListener('click', (e) => {
    const nav = e.target.closest('.nav-item');
    if (nav && nav.dataset.section) showSection(nav.dataset.section);
    if (e.target.closest('#btn-new-request')) openRequestModal();
});

// ── fx-explorer (Request variant) ───────────────────────────────────────────
function fxFmtSize(n) { if (n == null) return '—'; const u = ['B','KB','MB','GB','TB','PB']; let i=0,x=n; while(x>=1024&&i<u.length-1){x/=1024;i++;} return x.toFixed(x>=10||i===0?0:1)+' '+u[i]; }


function showToast(msg, type = 'success') {
    let toast = document.getElementById('toast');
    if (!toast) { toast = document.createElement('div'); toast.id = 'toast'; document.body.appendChild(toast); }
    toast.textContent = msg;
    toast.style.borderColor = type === 'success' ? '#22c55e' : '#ef4444';
    toast.style.color       = type === 'success' ? '#22c55e' : '#ef4444';
    toast.classList.add('show'); toast.style.opacity = '1';
    setTimeout(() => { toast.classList.remove('show'); toast.style.opacity = '0'; }, 3000);
}

document.addEventListener('DOMContentLoaded', _bootExternal);
