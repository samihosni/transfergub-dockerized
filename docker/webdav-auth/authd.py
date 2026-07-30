#!/usr/bin/env python3
"""FEX WebDAV auth broker.

OAuth2 works for the browser portal but not for native WebDAV mounts (Finder,
Windows Explorer, rclone) — they speak HTTP Basic. This sidecar is the WebDAV
door: datamover-nginx `auth_request`s us for every /dav/<token>/... request.

We (1) authenticate the Basic credentials against the directory via PAM ->
pam_sss -> SSSD (StartTLS to OpenLDAP in dev, AD/LDAPS in prod) — we never
verify passwords ourselves; (2) resolve the caller's groups from NSS/SSSD (the
SAME identity source the setuid lister uses, so auth and the kernel ACL agree);
and (3) ask apihub whether that caller is a recipient of the token's share.

On success we hand nginx the X-User / X-File-Path / X-Broker-Secret it needs to
proxy the request to the setuid lister. The URL token is now only a share
selector — useless without valid directory credentials AND recipient membership.
"""
import base64
import grp
import json
import os
import pwd
import ssl
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ForkingMixIn

import pam_auth

PAM_SERVICE   = os.environ.get("FEX_PAM_SERVICE", "fex-webdav")
APIHUB_URL    = os.environ.get("FEX_APIHUB_URL", "https://apihub-nginx:8443")
APIHUB_CA     = os.environ.get("FEX_APIHUB_CA", "/etc/sssd/fex-ca.crt")
LISTEN_PORT   = int(os.environ.get("FEX_WEBDAV_AUTH_PORT", "8080"))
# Must be latin-1 encodable: http.server encodes header values as latin-1, so a
# stray em-dash/smart-quote here raises mid-response and drops the 401.
REALM         = os.environ.get("FEX_WEBDAV_REALM", "FEX WebDAV - sign in with your directory account")

# TLS context to talk to apihub-nginx (verifies the demo/prod CA).
_apihub_ctx = ssl.create_default_context(cafile=APIHUB_CA)


def _groups_for(username):
    """Supplementary + primary group NAMES via NSS (SSSD). Same source the lister
    uses for setgroups(), so recipient-group checks match kernel enforcement."""
    pw = pwd.getpwnam(username)
    names = []
    for gid in os.getgrouplist(username, pw.pw_gid):
        try:
            names.append(grp.getgrgid(gid).gr_name)
        except KeyError:
            pass
    return names


def _verify_recipient(token, username, groups, channel="webdav"):
    """Ask apihub whether `username` (or one of `groups`) is a recipient of the
    share behind `token`. Returns (status, headers_dict). Network + CA gated;
    apihub returns the lister coordinates on success."""
    req = urllib.request.Request(
        f"{APIHUB_URL}/internal/verify-share-webdav"
        f"?token={urllib.parse.quote(token)}&channel={urllib.parse.quote(channel)}",
        headers={
            "X-Webdav-User":   username,
            "X-Webdav-Groups": ",".join(groups),
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=10, context=_apihub_ctx) as r:
            # Return the headers object itself: it is case-insensitive, so the
            # caller's .get("X-File-Path") matches nginx's lowercased "x-file-path".
            return r.status, r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.headers
    except Exception:
        return 502, None


def _verify_apppw(token, username, password, channel="webdav"):
    """Verify an app-password with apihub (mode='app_password'). The directory is
    never involved — apihub checks the presented secret against the hash it stored
    for this channel's scope. Returns True only on a 200."""
    data = json.dumps({"token": token, "user": username,
                       "password": password, "channel": channel}).encode("utf-8")
    req = urllib.request.Request(
        f"{APIHUB_URL}/internal/verify-webdav-apppw",
        data=data, headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10, context=_apihub_ctx) as r:
            return r.status == 200
    except Exception:
        return False


def _peek_mode(token, username, channel="webdav"):
    """Ask apihub for ONLY the channel's auth mode for `token` (stage=mode: no recipiency, no audit), so
    we can authenticate the credential BEFORE authorizing (Finding 2). Returns (status, mode|None)."""
    req = urllib.request.Request(
        f"{APIHUB_URL}/internal/verify-share-webdav"
        f"?token={urllib.parse.quote(token)}&channel={urllib.parse.quote(channel)}&stage=mode",
        headers={"X-Webdav-User": username, "X-Webdav-Groups": ""},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=10, context=_apihub_ctx) as r:
            return r.status, (r.headers.get("X-Share-Auth-Mode") or "sssd").lower()
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return 502, None


def _token_from_uri(uri):
    # /dav/<token>/...  |  /share-archive/<token>  |  /share-file/<token>  |  /share-upload/<token>/...
    parts = (uri or "").lstrip("/").split("/", 2)
    if len(parts) >= 2 and parts[0] in ("dav", "share-archive", "share-file", "share-upload"):
        return parts[1].split("?", 1)[0]
    return ""


class Handler(BaseHTTPRequestHandler):
    server_version = "fex-webdav-auth"

    def _deny(self, code, challenge=False):
        self.send_response(code)
        if challenge:
            self.send_header("WWW-Authenticate", f'Basic realm="{REALM}"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _ok(self, headers):
        self.send_response(200)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/health"):
            self.send_response(200); self.send_header("Content-Length", "2")
            self.end_headers(); self.wfile.write(b"ok"); return
        if not self.path.startswith("/authnz"):
            self._deny(404); return

        # 1) Basic credentials — challenge if absent so native clients prompt.
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            self._deny(401, challenge=True); return
        try:
            user, _, pw = base64.b64decode(auth[6:]).decode("utf-8").partition(":")
        except Exception:
            self._deny(401, challenge=True); return
        if not user or not pw:
            self._deny(401, challenge=True); return

        # The datamover tags which channel this is (WebDAV mount vs direct HTTPS
        # download); a share can authenticate each independently.
        channel = (self.headers.get("X-Fex-Channel") or "webdav").lower()
        if channel not in ("webdav", "https"):
            channel = "webdav"

        # 2) Resolve the token + the caller's directory identity (groups via NSS/SSSD — the SAME source
        #    the setuid lister uses). An absent token / unknown user look identical to the client (401).
        token = _token_from_uri(self.headers.get("X-Original-URI", self.path))
        if not token:
            self._deny(401, challenge=True); return
        try:
            groups = _groups_for(user)
        except KeyError:
            self._deny(401, challenge=True); return

        # 3) Peek the channel's auth mode (NO recipiency check, NO audit) so we can AUTHENTICATE FIRST.
        #    This closes the pre-auth enumeration / forged-audit hole (Finding 2): recipiency and the
        #    share.authorize audit now happen only after the credential authenticates (step 5). A
        #    disabled channel is share config (not a per-user secret) and may still surface as 403.
        pstatus, mode = _peek_mode(token, user, channel)
        if pstatus == 404:
            self._deny(404); return
        if pstatus != 200 or not mode or mode == "off":
            self._deny(403); return

        # 4) Authenticate the presented password per the mode:
        #    'sssd'         -> the directory password, verified via PAM/pam_sss (we never see a stored
        #                      secret; SSSD binds to the directory).
        #    'app_password' -> a secret we issued, verified by apihub against its hash (AD is untouched).
        if mode == "app_password":
            authed = _verify_apppw(token, user, pw, channel)
        else:
            authed = pam_auth.authenticate(user, pw, PAM_SERVICE)
        if not authed:
            # Wrong password / locked — don't distinguish to the client.
            self._deny(401, challenge=True); return

        # 5) Authorize (recipiency) + audit — ONLY now, post-authentication. A non-recipient's 403 is
        #    thus reachable only WITH valid credentials, and the audit row is written only on a real auth.
        status, hdrs = _verify_recipient(token, user, groups, channel)
        if status == 404:
            self._deny(404); return
        if status != 200:
            self._deny(403); return          # not a recipient (or channel toggled off mid-flight)

        # 6) Success: relay the setuid-lister coordinates for nginx to forward.
        self._ok({
            "X-User":          hdrs.get("X-User", user.split("@")[0]),
            "X-File-Path":     hdrs.get("X-File-Path", ""),
            "X-Broker-Secret": hdrs.get("X-Broker-Secret", ""),
        })

    # Quiet default logging (one line per request, no bodies/creds).
    def log_message(self, fmt, *args):
        pass


class _ForkingHTTPServer(ForkingMixIn, HTTPServer):
    # One process per request: keeps a slow pam_sss check (SSSD imposes a delay
    # on failed auth) from head-of-line-blocking other mounts, and contains any
    # pamtester/PAM misbehaviour to a single request. Mirrors the setuid lister.
    max_children = int(os.environ.get("FEX_WEBDAV_AUTH_MAX_CHILDREN", "64"))
    daemon_threads = True


if __name__ == "__main__":
    _ForkingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler).serve_forever()
