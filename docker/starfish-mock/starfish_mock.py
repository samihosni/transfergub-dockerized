#!/usr/bin/env python3
"""Dev-only StarFish REST mock.

Answers StarFish's ASYNC query contract (the 3-hop flow app/catalog.py speaks), computed LIVE
from the seeded Lustre mount — so the dev stack exercises the real catalog client path
(apihub httpx -> submit -> poll -> fetch) and its output can be compared against the datamover's
`lfs find` fallback. Stands in for StarFish's privileged metadata crawl: runs as root, reads the
whole mount, returns every entry a user OWNS (downloads stay setuid/kernel-enforced, so an
advisory listing is safe). NOT for production.

  1) POST /api/v1/async/query  {"queries":"username=<u>"|"uid=<n>", ...}
        -> {"query_id":"<id>", "location":"/api/v1/async/query/<id>"}
  2) GET  /api/v1/async/query/<id>         -> {"is_done":true, "error":"",
                                               "location":"/api/v1/async/query_result/<id>"}
  3) GET  /api/v1/async/query_result/<id>  -> {"results":[{volume, mount_path, full_path, fn,
                                               size, mt, type_hum, ino, nlinks}, ...]}
"""
import json
import os
import pwd
import stat as statmod
import sys
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, unquote

VOLUME = os.getenv("MOCK_VOLUME", "fex")
MOUNT  = os.path.realpath(os.getenv("MOCK_MOUNT", "/mnt/remote_tmp"))
PORT   = int(os.getenv("MOCK_PORT", "8080"))

# The volume names the explorer expects at the root. In dev every volume maps to the same
# seeded MOUNT (there's one stand-in mount), so browsing any of them shows the seeded tree.
def _storage_volumes():
    raw = os.getenv("STARFISH_VOLUMES", "") or VOLUME
    names, seen = [], set()
    for entry in raw.replace("[", "").replace("]", "").replace('"', "").split(","):
        v = entry.strip().split(":", 1)[0].strip()
        if v and v not in seen:
            seen.add(v)
            names.append(v)
    return names

_JOBS = {}          # query_id -> result rows (single-threaded server, so a plain dict is safe)
_SEQ = 0


def _ident_for(queries):
    """Parse the query's identity filter -> (uid_or_None, username_or_None). username -> uid via NSS
    (the sssd sidecar) like StarFish's usermap when available; if NSS can't resolve it (no sidecar,
    root-owned demo files) we keep the username and fall back to <username>_dir path matching."""
    uid = username = None
    for tok in queries.split():
        k, _, v = tok.partition("=")
        if k == "uid":
            uid = int(v)
        elif k == "username":
            username = v
            try:
                uid = pwd.getpwnam(v).pw_uid
            except KeyError:
                uid = None
    return uid, username


def _results(uid, username):
    # A file matches if it is owned by the user's uid (real StarFish semantics) OR — when the uid can't
    # be resolved (offline demo, root-owned seed) — if it lives under the user's <username>_dir.
    userdir = os.path.join(MOUNT, "%s_dir" % username) if username else None
    def _matches(full, st):
        if uid is not None and st.st_uid == uid:
            return True
        return bool(userdir and (full == userdir or full.startswith(userdir + os.sep)))
    out = []
    for root, dirs, files in os.walk(MOUNT, onerror=lambda e: None):
        for name in files + dirs:
            full = os.path.join(root, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not _matches(full, st):
                continue
            out.append({
                "volume":     VOLUME,
                "mount_path": full,                        # FULL absolute path, like real StarFish
                "full_path":  full[len(MOUNT):].lstrip("/"),  # path within the volume, no leading /
                "fn":         name,
                "size":       st.st_size,
                "mt":         int(st.st_mtime),
                "type_hum":   "d" if os.path.isdir(full) else "f",
                "ino":        st.st_ino,
                "nlinks":     st.st_nlink,
            })
    return out


# ── native directory browser (/api/v1/storage) ──────────────────────────────
def _storage_item(full, name):
    st = os.lstat(full)
    return {
        "Basename":  name,
        "Type":      statmod.S_IFMT(st.st_mode),    # 16384 dir / 32768 file, like real StarFish
        "Mode":      statmod.S_IMODE(st.st_mode),    # perm bits as int (e.g. 493 = 0o755)
        "File-Mode": statmod.filemode(st.st_mode),
        "User-Id":   st.st_uid,
        "Group-Id":  st.st_gid,
        "Size":      st.st_size,
        "MTime":     formatdate(st.st_mtime, usegmt=True),
    }


def _storage_browse(subpath):
    """Immediate children of MOUNT/<subpath> as StarFish storage items. The volume name is
    ignored (dev has one stand-in mount, so every volume browses the same seeded tree). Returns
    None if the path escapes MOUNT or isn't a directory."""
    sub = (subpath or "").strip("/")
    target = os.path.realpath(os.path.join(MOUNT, sub)) if sub else MOUNT
    if target != MOUNT and not target.startswith(MOUNT + os.sep):
        return None
    if not os.path.isdir(target):
        return None
    items = []
    for name in sorted(os.listdir(target)):
        try:
            items.append(_storage_item(os.path.join(target, name), name))
        except OSError:
            continue
    return items


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        payload = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        if urlparse(self.path).path.rstrip("/") != "/api/v1/async/query":
            self.send_error(404)
            return
        global _SEQ
        n = int(self.headers.get("Content-Length", 0))
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            uid, username = _ident_for(body.get("queries", ""))
            rows = _results(uid, username) if (uid is not None or username) else []
        except KeyError:
            rows = []                             # unknown user -> empty (like StarFish)
        except Exception as e:                    # noqa: BLE001
            self.send_error(500, str(e))
            return
        _SEQ += 1
        qid = "mock_%d" % _SEQ
        _JOBS[qid] = rows                         # computed now; served (already done) on the poll
        self._json({"query_id": qid, "location": "/api/v1/async/query/%s" % qid})

    def do_GET(self):
        path = urlparse(self.path).path.rstrip("/")
        if path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
            return
        # result fetch (check first — its prefix contains "query")
        if path.startswith("/api/v1/async/query_result/"):
            qid = path.rsplit("/", 1)[-1]
            self._json({"results": _JOBS.get(qid, [])})
            return
        # status poll: the job is computed synchronously, so it's always done
        if path.startswith("/api/v1/async/query/"):
            qid = path.rsplit("/", 1)[-1]
            if qid not in _JOBS:
                self.send_error(404)
                return
            self._json({"query_id": qid, "is_done": True, "error": "",
                        "location": "/api/v1/async/query_result/%s" % qid})
            return
        # native directory browser: /api/v1/storage[/<vol>[/<subpath...>]]
        if path == "/api/v1/storage":
            self._json({"version": "1.0", "href": "/api/v1/storage",
                        "items": [{"name": v, "href": "/api/v1/storage/%s" % v}
                                  for v in _storage_volumes()]})
            return
        if path.startswith("/api/v1/storage/"):
            rest = unquote(path[len("/api/v1/storage/"):])
            parts = rest.split("/", 1)                 # <vol>[/<subpath>]
            items = _storage_browse(parts[1] if len(parts) > 1 else "")
            if items is None:
                self.send_error(404)
                return
            self._json({"version": "1.0", "href": path, "items": items})
            return
        self.send_error(404)


if __name__ == "__main__":
    sys.stderr.write("starfish-mock: volume=%s mount=%s :%d\n" % (VOLUME, MOUNT, PORT))
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
