#!/usr/bin/env python3
"""Privileged NFS directory lister — the setuid heart of the NetApp/NFS "My Files" tier.

`/api/files` on the apihub cannot read the NFS mounts: user homes are 0700 (+ named POSIX ACLs)
and /shared subdirs are group-gated. So listing must happen AS the user, on the box that has the
mounts, where the kernel (and, over sec=sys NFSv4, the filer) enforces access exactly as it would
for that user — including named ACLs a metadata index can't see. This service does that:

  GET /list?path=<abs>   headers: X-User: <username>, X-Lister-Secret: <secret>
     -> resolve the user's uid + supplementary groups via NSS (SSSD/AD in prod; a baked
        /etc/passwd in the dev image)
     -> fork; the CHILD drops to that identity (setgroups + setgid + setuid, irreversible) and
        readdir's ONE level; the parent stays privileged and only relays the child's JSON
     -> {"entries":[{name,type,size,mtime,mode,uid,gid}]}  (or {"error":...})

Security model: runs as root on the datamover, on the isolated internal network only. It is NEVER
exposed to the app/browser plane — only the apihub calls it, and only ever with the AUTHENTICATED
session user's name. The shared secret is defence-in-depth on top of network isolation. The path is
confined to the configured NFS mounts; the actual access decision is the kernel's, in the dropped
child. Lists one directory level (no recursion) — the explorer browses level by level.
"""
import grp  # noqa: F401  (kept: NSS group db must be importable for getgrouplist to resolve)
import hmac
import json
import os
import pwd
import re
import stat
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote

PORT   = int(os.getenv("LISTER_PORT", "9002"))
SECRET = os.getenv("FEX_LISTER_SECRET", "")
# The filesystem roots this lister may serve, setuid-per-request. Covers BOTH tiers — the NetApp
# NFS mounts AND the Lustre mount roots — so Lustre browse/read is kernel-enforced exactly like NFS.
_MOUNTS_RAW = os.getenv("FEX_LISTER_MOUNTS", "") or os.getenv("FEX_NFS_MOUNTS", "")
MOUNTS = [os.path.realpath(p.strip().rstrip("/"))
          for p in _MOUNTS_RAW.replace("\n", ",").split(",") if p.strip()]
MIN_UID = int(os.getenv("LISTER_MIN_UID", "1000"))   # refuse to act as root/system accounts

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _under_mounts(rp):
    return any(rp == m or rp.startswith(m + os.sep) for m in MOUNTS)


def _resolve(username):
    """username -> (uid, gid, [supplementary gids]) via NSS. Raises KeyError if unknown."""
    pw = pwd.getpwnam(username)
    gids = os.getgrouplist(username, pw.pw_gid)   # includes the primary gid
    return pw.pw_uid, pw.pw_gid, gids


def _list_as_user(uid, gid, gids, path):
    """Fork; the child drops to (uid, gid, gids) and lists `path`, streaming JSON back over a pipe.
    The parent (root) never touches the path — the kernel enforces access against the dropped
    identity, so a dir the user can't reach yields PermissionError, not a leak."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        # ── child: drop ALL privilege, then read ──────────────────────────────
        try:
            os.close(r)
            os.setgroups(gids[:])          # supplementary groups FIRST (needs privilege)
            os.setgid(gid)                 # then primary gid
            os.setuid(uid)                 # then uid — irreversible; must be last
            if os.getuid() != uid or os.geteuid() != uid:
                os._exit(3)
            entries = []
            with os.scandir(path) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)   # lstat: never follow out of the tree
                    except OSError:
                        continue
                    m = st.st_mode
                    kind = ("directory" if stat.S_ISDIR(m)
                            else "symlink" if stat.S_ISLNK(m)
                            else "file")
                    entries.append({
                        "name":  e.name,
                        "type":  kind,
                        "size":  st.st_size,
                        "mtime": int(st.st_mtime),
                        "mode":  stat.S_IMODE(m),
                        "uid":   st.st_uid,
                        "gid":   st.st_gid,
                    })
            payload = {"entries": entries}
        except PermissionError:
            payload = {"error": "permission denied"}
        except FileNotFoundError:
            payload = {"error": "not found"}
        except NotADirectoryError:
            payload = {"error": "not a directory"}
        except Exception as ex:            # noqa: BLE001 — last resort, reported not raised
            payload = {"error": "list failed: %s" % ex}
        try:
            os.write(w, json.dumps(payload).encode())
        except Exception:
            pass
        os._exit(0)

    # ── parent: relay the child's output, then reap ──────────────────────────
    os.close(w)
    buf = b""
    while True:
        chunk = os.read(r, 65536)
        if not chunk:
            break
        buf += chunk
    os.close(r)
    os.waitpid(pid, 0)
    try:
        return json.loads(buf) if buf else {"error": "no output from child"}
    except Exception:
        return {"error": "bad child output"}


def _readn(fd, n):
    """Read exactly n bytes from fd (or fewer at EOF)."""
    buf = b""
    while len(buf) < n:
        c = os.read(fd, n - len(buf))
        if not c:
            break
        buf += c
    return buf


def _write_as_user(uid, gid, gids, path, data):
    """Fork; the child drops to (uid, gid, gids) and writes `data` to `path` (O_CREAT|O_TRUNC).
    The kernel enforces write access — a dir the user can't write yields PermissionError, and the
    new file is owned by the user. Returns {"ok":bytes} or {"error":...}."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
            if os.getuid() != uid:
                os.write(w, b'{"error":"privdrop failed"}'); os._exit(0)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.write(w, json.dumps({"ok": len(data)}).encode())
        except PermissionError:
            try: os.write(w, b'{"error":"permission denied"}')
            except Exception: pass
        except (IsADirectoryError, FileNotFoundError, NotADirectoryError):
            try: os.write(w, b'{"error":"bad target"}')
            except Exception: pass
        except Exception as ex:            # noqa: BLE001
            try: os.write(w, json.dumps({"error": "write failed: %s" % ex}).encode())
            except Exception: pass
        os._exit(0)
    os.close(w)
    buf = _readn(r, 65536)
    os.close(r); os.waitpid(pid, 0)
    try:
        return json.loads(buf) if buf else {"error": "no output"}
    except Exception:
        return {"error": "bad child output"}


_DU_CAP_FILES = int(os.getenv("LISTER_DU_CAP_FILES", "2000000"))
_DU_CAP_BYTES = int(os.getenv("LISTER_DU_CAP_BYTES", str(200 * 1024 ** 3)))   # 200 GiB
_DU_CAP_SECS  = float(os.getenv("LISTER_DU_CAP_SECS", "10"))


def _du_as_user(uid, gid, gids, path):
    """Fork; the child drops to the user and totals the recursive size of `path` (regular-file sizes),
    with file/byte/time caps so a gigantic tree can't hang the request. Returns
    {bytes, files, capped}: `capped` means the real total is AT LEAST `bytes` (probably far more) —
    the caller warns hard rather than pretending to know the exact size."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
            if os.getuid() != uid:
                os.write(w, b'{"error":"privdrop failed"}'); os._exit(0)
            total = 0; nfiles = 0; capped = False
            deadline = time.monotonic() + _DU_CAP_SECS
            if not os.path.isdir(path):
                try:
                    total = os.lstat(path).st_size; nfiles = 1
                except OSError:
                    pass
            else:
                for root, _dirs, files in os.walk(path, onerror=lambda e: None):
                    for name in files:
                        try:
                            st = os.lstat(os.path.join(root, name))
                        except OSError:
                            continue
                        if stat.S_ISREG(st.st_mode):
                            total += st.st_size
                        nfiles += 1
                        if (nfiles >= _DU_CAP_FILES or total >= _DU_CAP_BYTES
                                or (nfiles % 4096 == 0 and time.monotonic() > deadline)):
                            capped = True
                            break
                    if capped:
                        break
            payload = {"bytes": total, "files": nfiles, "capped": capped}
        except PermissionError:
            payload = {"error": "permission denied"}
        except Exception as ex:                # noqa: BLE001
            payload = {"error": "du failed: %s" % ex}
        try:
            os.write(w, json.dumps(payload).encode())
        except Exception:
            pass
        os._exit(0)
    os.close(w)
    buf = _readn(r, 65536)
    os.close(r); os.waitpid(pid, 0)
    try:
        return json.loads(buf) if buf else {"error": "no output"}
    except Exception:
        return {"error": "bad child output"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authz(self, u):
        """Shared gate for /list, /read, /write: secret + username + path-under-mounts + NSS resolve.
        Returns (username, realpath, uid, gid, gids) or None (having already sent the error)."""
        if not SECRET or not hmac.compare_digest(self.headers.get("X-Lister-Secret", ""), SECRET):
            self._json(403, {"error": "forbidden"}); return None
        username = (self.headers.get("X-User", "") or "").strip()
        if not username or not USERNAME_RE.match(username):
            self._json(400, {"error": "bad user"}); return None
        path = unquote((parse_qs(u.query).get("path") or [""])[0])
        if not path:
            self._json(400, {"error": "missing path"}); return None
        rp = os.path.realpath(path)                    # resolves symlinks in the path itself
        if not _under_mounts(rp):
            self._json(403, {"error": "path outside allowed NFS mounts"}); return None
        try:
            uid, gid, gids = _resolve(username)
        except KeyError:
            self._json(404, {"error": "unknown user"}); return None
        if uid < MIN_UID:
            self._json(403, {"error": "refusing to act as a system/root account"}); return None
        return username, rp, uid, gid, gids

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path.rstrip("/")
        if p == "/healthz":
            self.send_response(200); self.send_header("Content-Length", "2")
            self.end_headers(); self.wfile.write(b"ok"); return
        if p not in ("/list", "/read", "/tar", "/du"):
            return self._json(404, {"error": "not found"})
        authz = self._authz(u)
        if not authz:
            return
        _username, rp, uid, gid, gids = authz
        if p == "/read":
            return self._read(uid, gid, gids, rp)
        if p == "/tar":
            return self._tar(uid, gid, gids, rp)
        if p == "/du":
            return self._json(200, _du_as_user(uid, gid, gids, rp))
        result = _list_as_user(uid, gid, gids, rp)
        if "entries" in result:
            code = 200
        elif result.get("error") == "permission denied":
            code = 403
        elif result.get("error") in ("not found", "not a directory"):
            code = 404
        else:
            code = 500
        return self._json(code, result)

    def do_PUT(self):
        u = urlparse(self.path)
        if u.path.rstrip("/") != "/write":
            return self._json(404, {"error": "not found"})
        authz = self._authz(u)
        if not authz:
            return
        _username, rp, uid, gid, gids = authz
        n = int(self.headers.get("Content-Length", 0) or 0)
        data = self.rfile.read(n) if n else b""
        res = _write_as_user(uid, gid, gids, rp, data)
        if "ok" in res:
            return self._json(200, res)
        return self._json(403 if res.get("error") == "permission denied" else 400, res)

    def _read(self, uid, gid, gids, path):
        """Stream `path` back to the caller, read AS the user via a dropped child (kernel-enforced).
        A leading status frame (OK+size / E1 perm / E2 not-a-file) lets us pick the HTTP status
        before the body, so a denied read is a clean 403 rather than a truncated 200."""
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r)
                os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
                if os.getuid() != uid:
                    os.write(w, b"E3"); os._exit(0)
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    os.write(w, b"E2"); os._exit(0)
                os.write(w, b"OK" + int(st.st_size).to_bytes(8, "big"))
                while True:
                    chunk = os.read(fd, 262144)
                    if not chunk:
                        break
                    os.write(w, chunk)
            except PermissionError:
                try: os.write(w, b"E1")
                except Exception: pass
            except (FileNotFoundError, IsADirectoryError, NotADirectoryError, OSError):
                try: os.write(w, b"E2")
                except Exception: pass
            except Exception:                  # noqa: BLE001
                try: os.write(w, b"E3")
                except Exception: pass
            os._exit(0)
        # parent: read the 2-byte status frame, then relay exactly `size` bytes
        os.close(w)
        try:
            hdr = _readn(r, 2)
            if hdr == b"OK":
                size = int.from_bytes(_readn(r, 8), "big")
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.end_headers()
                remaining = size
                while remaining > 0:
                    chunk = os.read(r, min(262144, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
            elif hdr == b"E1":
                self._json(403, {"error": "permission denied"})
            else:
                self._json(404, {"error": "not found or not a regular file"})
        finally:
            os.close(r); os.waitpid(pid, 0)

    def _tar(self, uid, gid, gids, path):
        """Stream a .tar.gz of a DIRECTORY, built AS the user (kernel-enforced) by exec'ing `tar` in a
        dropped child — unreadable entries are skipped, not leaked. A 2-byte status frame precedes the
        archive so a denied / not-a-dir path is a clean 403/404 rather than a truncated 200."""
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r)
                os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
                if os.getuid() != uid:
                    os.write(w, b"E3"); os._exit(0)
                if not os.path.isdir(path):
                    os.write(w, b"E2"); os._exit(0)
                try:
                    with os.scandir(path):
                        pass
                except PermissionError:
                    os.write(w, b"E1"); os._exit(0)
                except OSError:
                    os.write(w, b"E2"); os._exit(0)
                os.write(w, b"OK")
                os.dup2(w, 1)                       # tar's stdout -> the pipe (after the OK frame)
                parent = os.path.dirname(path.rstrip("/")) or "/"
                name   = os.path.basename(path.rstrip("/"))
                os.execvp("tar", ["tar", "-czf", "-", "--ignore-failed-read", "-C", parent, name])
                os._exit(5)                        # only reached if exec failed
            except Exception:                      # noqa: BLE001
                try: os.write(w, b"E3")
                except Exception: pass
                os._exit(0)
        os.close(w)
        try:
            hdr = _readn(r, 2)
            if hdr == b"OK":
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Connection", "close")   # length unknown -> stream until EOF
                self.end_headers()
                while True:
                    chunk = os.read(r, 262144)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            elif hdr == b"E1":
                self._json(403, {"error": "permission denied"})
            else:
                self._json(404, {"error": "not a directory"})
        finally:
            os.close(r); os.waitpid(pid, 0)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.stderr.write("nfs-lister: must run as root (needs setuid/setgid to drop to the user)\n")
    if not SECRET:
        sys.stderr.write("nfs-lister: FEX_LISTER_SECRET is empty — refusing all requests until set\n")
    sys.stderr.write("nfs-lister: :%d  mounts=%s  min_uid=%d\n" % (PORT, MOUNTS, MIN_UID))
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
