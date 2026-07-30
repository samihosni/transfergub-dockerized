#!/usr/bin/env python3
"""Privileged NFS directory lister — the setuid heart of the NetApp/NFS "My Files" tier.

`/api/files` on the apihub cannot read the NFS mounts: user homes are 0700 (+ named POSIX ACLs)
and /shared subdirs are group-gated. So listing must happen AS the user, on the box that has the
mounts, where the kernel (and, over sec=sys NFSv4, the filer) enforces access exactly as it would
for that user — including named ACLs a metadata index can't see. This service does that:

  GET /list?path=<abs>   headers: X-User: <username>, X-Broker-Secret: <secret>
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
import contextlib
import errno
import fcntl
import grp  # noqa: F401  (kept: NSS group db must be importable for getgrouplist to resolve)
import hmac
import html
import json
import os
import pwd
import re
import secrets
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ForkingMixIn
from urllib.parse import urlparse, parse_qs, unquote, quote

PORT   = int(os.getenv("STORAGE_BROKER_PORT", "9002"))
SECRET = os.getenv("FEX_STORAGE_BROKER_SECRET", "")
# The filesystem roots this lister may serve, setuid-per-request. Covers BOTH tiers — the NetApp
# NFS mounts AND the Lustre mount roots — so Lustre browse/read is kernel-enforced exactly like NFS.
_MOUNTS_RAW = os.getenv("FEX_STORAGE_BROKER_MOUNTS", "") or os.getenv("FEX_NFS_MOUNTS", "")
MOUNTS = [os.path.realpath(p.strip().rstrip("/"))
          for p in _MOUNTS_RAW.replace("\n", ",").split(",") if p.strip()]
MIN_UID = int(os.getenv("STORAGE_BROKER_MIN_UID", "1000"))   # refuse to act as root/system accounts
NOBODY_UID = int(os.getenv("LISTER_NOBODY_UID", "65534"))  # synthetic uid for group-only read checks

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

# ── WebDAV helpers (ported from VM2-DATAMOVER/archive_streamer.py) ──────────────
# The XML/date/mime builders below are pure string work and run in the privileged
# PARENT; every filesystem touch that backs them (stat/scandir/read) happens in a
# forked child that has dropped to the recipient's uid, so the kernel enforces the
# ACL exactly as for that user. File Exchange enforces ACLs, never grants (Amt-02).

def http_date(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime('%a, %d %b %Y %H:%M:%S GMT')


def iso_date(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def escape_xml(s):
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')


_MIME = {
    '.txt': 'text/plain', '.html': 'text/html', '.pdf': 'application/pdf',
    '.png': 'image/png',  '.jpg': 'image/jpeg', '.gif': 'image/gif',
    '.json': 'application/json', '.xml': 'application/xml',
    '.zip': 'application/zip', '.tar': 'application/x-tar',
    '.gz': 'application/gzip', '.csv': 'text/csv',
}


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
                    # We're already dropped to the caller's identity, so os.access() is the KERNEL's
                    # own read verdict for this user (mode + POSIX ACL + parent traversal) — exactly
                    # what the "no read" flag needs. Cheap: one access(2) per entry, no extra fork.
                    try: can_read = os.access(e.path, os.R_OK)
                    except OSError: can_read = False
                    entries.append({
                        "name":  e.name,
                        "type":  kind,
                        "size":  st.st_size,
                        "mtime": int(st.st_mtime),
                        "mode":  stat.S_IMODE(m),
                        "uid":   st.st_uid,
                        "gid":   st.st_gid,
                        "readable": can_read,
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


def _write_stream_as_user(uid, gid, gids, path, src, length):
    """Like _write_as_user but STREAMS `length` bytes read from `src` (the request rfile) into `path`
    as the user, so the whole body is never held in memory (Finding 1). Two pipes: the parent feeds
    data → the setuid child, the child returns its JSON result → the parent."""
    dr, dw = os.pipe()          # data:   parent -> child
    rr, rw = os.pipe()          # result: child  -> parent
    pid = os.fork()
    if pid == 0:
        try:
            os.close(dw); os.close(rr)
            os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
            if os.getuid() != uid:
                os.write(rw, b'{"error":"privdrop failed"}'); os._exit(0)
            written = 0
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "wb") as f:
                while True:
                    chunk = os.read(dr, 65536)
                    if not chunk:
                        break
                    f.write(chunk); written += len(chunk)
            os.write(rw, json.dumps({"ok": written}).encode())
        except PermissionError:
            try: os.write(rw, b'{"error":"permission denied"}')
            except Exception: pass
        except (IsADirectoryError, FileNotFoundError, NotADirectoryError):
            try: os.write(rw, b'{"error":"bad target"}')
            except Exception: pass
        except Exception as ex:            # noqa: BLE001
            try: os.write(rw, json.dumps({"error": "write failed: %s" % ex}).encode())
            except Exception: pass
        os._exit(0)
    os.close(dr); os.close(rw)
    remaining = int(length or 0)
    try:
        while remaining > 0:
            chunk = src.read(min(65536, remaining))
            if not chunk:
                break
            os.write(dw, chunk); remaining -= len(chunk)
    except (BrokenPipeError, OSError):     # child rejected the write (e.g. permission) and exited
        pass
    finally:
        os.close(dw)                       # EOF → child finishes
    buf = _readn(rr, 65536)
    os.close(rr); os.waitpid(pid, 0)
    try:
        return json.loads(buf or b'{"error":"no response"}')
    except Exception:
        return {"error": "no response"}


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


def _stat_as_user(uid, gid, gids, path):
    """Fork; the child drops to the user and lstats `path`. Returns
    {"kind":"dir|file|other","size","mtime"} or {"error":...} — used to classify a
    WebDAV GET (file→stream, dir→listing) with the kernel enforcing access."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
            if os.getuid() != uid:
                os.write(w, b'{"error":"privdrop failed"}'); os._exit(0)
            st = os.lstat(path)
            m = st.st_mode
            kind = "dir" if stat.S_ISDIR(m) else "file" if stat.S_ISREG(m) else "other"
            payload = {"kind": kind, "size": st.st_size,
                       "mtime": int(st.st_mtime), "ctime": int(st.st_ctime)}
        except PermissionError:
            payload = {"error": "permission denied"}
        except (FileNotFoundError, NotADirectoryError):
            payload = {"error": "not found"}
        except Exception as ex:                # noqa: BLE001
            payload = {"error": "stat failed: %s" % ex}
        try: os.write(w, json.dumps(payload).encode())
        except Exception: pass
        os._exit(0)
    os.close(w)
    buf = _readn(r, 65536)
    os.close(r); os.waitpid(pid, 0)
    try:
        return json.loads(buf) if buf else {"error": "no output"}
    except Exception:
        return {"error": "bad child output"}


def _propfind_as_user(uid, gid, gids, path, depth):
    """Fork; the child drops to the user and gathers the PROPFIND facts: the target
    itself and (Depth != 0) its immediate children, each lstat'd AS the user so a
    child the kernel hides never reaches the XML. Returns {"self":{...},
    "children":[{...}]} or {"error":...}. The parent builds the 207 XML from this."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
            if os.getuid() != uid:
                os.write(w, b'{"error":"privdrop failed"}'); os._exit(0)

            def info(p, name):
                st = os.lstat(p)
                return {"name": name, "is_dir": stat.S_ISDIR(st.st_mode),
                        "size": 0 if stat.S_ISDIR(st.st_mode) else st.st_size,
                        "mtime": int(st.st_mtime), "ctime": int(st.st_ctime)}

            self_info = info(path, os.path.basename(path.rstrip("/")))
            children = []
            if depth != "0" and self_info["is_dir"]:
                with os.scandir(path) as it:
                    for e in sorted(it, key=lambda e: (not e.is_dir(follow_symlinks=False), e.name)):
                        try:
                            children.append(info(e.path, e.name))
                        except OSError:
                            continue          # unreadable child: skip, don't leak
            payload = {"self": self_info, "children": children}
        except PermissionError:
            payload = {"error": "permission denied"}
        except (FileNotFoundError, NotADirectoryError):
            payload = {"error": "not found"}
        except Exception as ex:                # noqa: BLE001
            payload = {"error": "propfind failed: %s" % ex}
        try: os.write(w, json.dumps(payload).encode())
        except Exception: pass
        os._exit(0)
    os.close(w)
    buf = b""
    while True:
        chunk = os.read(r, 65536)
        if not chunk:
            break
        buf += chunk
    os.close(r); os.waitpid(pid, 0)
    try:
        return json.loads(buf) if buf else {"error": "no output from child"}
    except Exception:
        return {"error": "bad child output"}


# ── txhub shares: privileged, ROOT, NON-forking management ─────────────────
# Shares are delivered as hardlinks in a per-share dir under <vol>/txhub_shares.
# These ops MUST run as root (fs.protected_hardlinks blocks a non-owner from linking
# a file it doesn't own) and NEVER touch user-data inode ACLs — they only mkdir /
# hardlink / setfacl txhub-owned directories. The hardlink shares the SOURCE inode,
# so the kernel still enforces the source file's own ACL on every read (Amt-02).
TXHUB_DIRNAME = "txhub_shares"
TXHUB_INCOMING = "incoming"                                     # the ONLY writable folder in a R/W share
_TXHUB_NS_RE  = re.compile(r"/txhub_shares/[A-Za-z0-9_-]+/?$")   # a share dir, one level under txhub_shares
_TXHUB_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")       # readable share-dir name (apihub-supplied)


def _txhub_volume_root(real_path):
    """The single MOUNTS entry that contains real_path, or None. The share for a
    source lives at <that mount>/txhub_shares, guaranteeing same-filesystem hardlinks."""
    for m in MOUNTS:
        if real_path == m or real_path.startswith(m + os.sep):
            return m
    return None


def _txhub_acl_spec(users, groups, owner=None):
    """setfacl entry list granting traverse+read (r-x) on a share dir. The recipients
    (users/groups) plus, optionally, the `owner` (the creating VCC — so they can BROWSE the
    share they curate; they are NOT a share recipient and NOT in the readability pre-check).
    Discovery/traversal gate only — content stays gated by each file's own inode ACL."""
    ent = []
    if owner:
        ent.append(f"u:{owner}:rx")
    ent += [f"u:{u}:rx" for u in users if u] + [f"g:{g}:rx" for g in groups if g]
    return ",".join(ent)


def _txhub_setfacl(spec, dirs):
    """Apply the access ACL to share DIRECTORIES only (never file inodes). One call,
    multiple dir args; let setfacl recalc the mask (do NOT pass -n) so named entries are
    effective. Raises CalledProcessError (e.g. unresolved user/group) — caller fails closed."""
    if not spec or not dirs:
        return
    subprocess.run(["setfacl", "-m", spec, *dirs], check=True,
                   capture_output=True, timeout=30)


# ── Gated-upload pipeline (quarantine → AV scan → promote) ──────────────────────
QUARANTINE_ROOT = os.path.realpath(os.getenv("FEX_QUARANTINE_ROOT", "/mnt/remote_tmp/txhub_quarantine"))
CLAMAV_HOST = os.getenv("FEX_CLAMAV_HOST", "clamav")
CLAMAV_PORT = int(os.getenv("FEX_CLAMAV_PORT", "3310"))
_UPID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _under_quarantine(path):
    ap = os.path.realpath(path)
    return ap == QUARANTINE_ROOT or ap.startswith(QUARANTINE_ROOT + os.sep)


def _clamav_scan(filepath):
    """Stream a file to clamd (INSTREAM) and return a verdict dict. clamd never touches the
    filesystem — we send the bytes, so no shared volume / read perms needed. (INSTREAM caps at
    clamd's StreamMaxLength, 25 MiB by default; prod would raise it or SCAN-by-path for big files.)"""
    try:
        s = socket.create_connection((CLAMAV_HOST, CLAMAV_PORT), timeout=60)
    except Exception as e:                                          # noqa: BLE001
        return {"verdict": "error", "engine": "clamav", "detail": "clamd unreachable: %s" % e}
    try:
        s.sendall(b"zINSTREAM\0")
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                s.sendall(len(chunk).to_bytes(4, "big") + chunk)
        s.sendall((0).to_bytes(4, "big"))                          # zero-length chunk = end
        resp = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            resp += d
    except Exception as e:                                         # noqa: BLE001
        return {"verdict": "error", "engine": "clamav", "detail": str(e)}
    finally:
        try:
            s.close()
        except Exception:
            pass
    text = resp.decode("utf-8", "replace").strip().strip("\x00")
    if text.endswith("OK"):
        return {"verdict": "clean", "engine": "clamav", "detail": "clean"}
    if "FOUND" in text:
        sig = text.split(":", 1)[-1].replace("FOUND", "").strip()
        return {"verdict": "infected", "engine": "clamav", "detail": sig or "malware"}
    return {"verdict": "error", "engine": "clamav", "detail": text or "no clamd response"}


def _txhub_scan(path):
    if not _under_quarantine(path) or not os.path.isfile(path):
        return 400, {"error": "not a quarantine file"}
    return 200, _clamav_scan(path)


def _txhub_quarantine_remove(path):
    if not _under_quarantine(path):
        return 400, {"error": "not a quarantine path"}
    try:
        if os.path.isfile(path):
            os.remove(path)
        qd = os.path.dirname(path)
        if _under_quarantine(qd) and os.path.isdir(qd) and not os.listdir(qd):
            os.rmdir(qd)
    except FileNotFoundError:
        pass
    return 200, {"removed": True}


@contextlib.contextmanager
def _share_promote_lock(base):
    """Serialize promotes into one share across the broker's forked worker processes (Finding 13). Two
    concurrent promotes must not both read incoming/ usage below the quota and then both rename in — an
    exclusive flock spanning the quota re-measure + rename makes the check-then-move atomic per share."""
    lockdir = os.path.join(QUARANTINE_ROOT, ".locks")
    os.makedirs(lockdir, mode=0o700, exist_ok=True)
    key = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(base)) or "share"
    f = open(os.open(os.path.join(lockdir, key + ".lock"), os.O_WRONLY | os.O_CREAT, 0o600), "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()


def _txhub_promote(quarantine_path, share_dir, dest_rel, users, groups, owner=None, quota_bytes=None):
    """Move an APPROVED, scanned upload from quarantine into the share at the uploader-chosen
    dest_rel (add-only: refuse if the destination already exists). Any new parent dirs get the
    recipient traverse ACL; the file gets the recipient read ACL — so it's readable exactly like
    curated content when served setuid.

    quota_bytes (>0) caps the total size of the share's incoming/ folder: this root-run promote is
    the authoritative folder-quota guard (the dev Lustre stand-in can't enforce a kernel quota), so a
    promote that would push incoming/ past the cap is refused (507) and the bytes stay in quarantine."""
    if not _under_quarantine(quarantine_path) or not os.path.isfile(quarantine_path):
        return 400, {"error": "not a quarantine file"}
    if not _TXHUB_NS_RE.search(share_dir):
        return 400, {"error": "not a share dir"}
    base = os.path.realpath(share_dir)
    if not _under_mounts(base):                       # backstop: never operate outside a configured mount (Finding 11)
        return 400, {"error": "not under a configured mount"}
    if not os.path.isdir(base):
        return 404, {"error": "share missing"}
    target = os.path.realpath(os.path.join(base, (dest_rel or "").lstrip("/")))
    if not (target == base or target.startswith(base + os.sep)) or target == base:
        return 403, {"error": "invalid destination"}
    # A R/W share only accepts writes inside its incoming/ drop folder — this is the authoritative
    # guard (promotion runs as root, so the FS write-bits don't constrain it). apihub already forces
    # the prefix at ingest; here it can't be bypassed. The target must be a file BELOW incoming/.
    inc = os.path.join(base, TXHUB_INCOMING)
    if not target.startswith(inc + os.sep):
        return 403, {"error": "uploads must target the incoming/ folder"}
    if os.path.exists(target):
        return 409, {"error": "destination already exists (add-only)"}

    # Hold a per-share lock across the quota re-measure + rename so two concurrent promotes can't both
    # observe usage below the cap and both move in (Finding 13). The lock is released after the rename.
    with _share_promote_lock(base):
        # Application folder-quota guard: refuse if promoting this file would push incoming/ over its cap.
        # The file is still in quarantine (not counted in incoming/ yet), so compare used + this file's size.
        if quota_bytes and quota_bytes > 0:
            _, usage = _txhub_incoming_usage(share_dir)
            used = int(usage.get("bytes", 0)) if isinstance(usage, dict) else 0
            try:
                fsize = os.path.getsize(quarantine_path)
            except OSError:
                fsize = 0
            if used + fsize > quota_bytes:
                return 507, {"error": "incoming/ quota exceeded", "quota_bytes": int(quota_bytes),
                             "used_bytes": used, "file_bytes": fsize}

        # Create any missing parent dirs (root:root 0700) and grant recipients traverse (r-x).
        made, d = [], os.path.dirname(target)
        while d != base and d.startswith(base + os.sep) and not os.path.isdir(d):
            made.append(d)
            d = os.path.dirname(d)
        for d in reversed(made):
            os.makedirs(d, mode=0o700, exist_ok=True)
        dir_spec = _txhub_acl_spec(users, groups, owner)               # r-x on dirs
        if made and dir_spec:
            _txhub_setfacl(dir_spec, made)

        os.rename(quarantine_path, target)                            # same filesystem => atomic move
    os.chmod(target, 0o640)
    file_ents = ([f"u:{owner}:r"] if owner else []) \
        + [f"u:{u}:r" for u in users if u] + [f"g:{g}:r" for g in groups if g]
    if file_ents:
        subprocess.run(["setfacl", "-m", ",".join(file_ents), target],
                       check=True, capture_output=True, timeout=30)
    try:                                                            # tidy the emptied quarantine dir
        qd = os.path.dirname(quarantine_path)
        if _under_quarantine(qd) and not os.listdir(qd):
            os.rmdir(qd)
    except Exception:                                              # noqa: BLE001
        pass
    return 200, {"promoted": os.path.relpath(target, base)}


def _txhub_ensure_incoming(share_dir, users, groups, owner=None):
    """Create a R/W share's incoming/ drop folder (idempotent) and give the recipients the same
    traverse+read (r-x) ACL as the rest of the share, so they can see approved uploads. incoming/ is
    the ONLY place a recipient may write into — enforced at ingest (apihub) and promote (above)."""
    if not _TXHUB_NS_RE.search(share_dir or ""):
        return 400, {"error": "not a share dir"}
    base = os.path.realpath(share_dir)
    if not _under_mounts(base):                       # backstop: never operate outside a configured mount (Finding 11)
        return 400, {"error": "not under a configured mount"}
    if not os.path.isdir(base):
        return 404, {"error": "share missing"}
    inc = os.path.join(base, TXHUB_INCOMING)
    if not os.path.isdir(inc):
        os.makedirs(inc, mode=0o700, exist_ok=True)
        os.chown(inc, 0, 0); os.chmod(inc, 0o700)                   # root-owned; access is ACL-gated
    spec = _txhub_acl_spec(users, groups, owner)                    # r-x for recipients (+ owner browse)
    if spec:
        _txhub_setfacl(spec, [inc])
    return 200, {"incoming": os.path.relpath(inc, base)}


def _txhub_incoming_usage(share_dir):
    """Sum the bytes of regular files currently under a R/W share's incoming/ folder — the
    authoritative figure for the application folder-quota check. Runs as root (incoming/ is
    root-owned 0700). Returns {bytes, files}; an absent incoming/ (e.g. R/O share) reports zero."""
    if not _TXHUB_NS_RE.search(share_dir or ""):
        return 400, {"error": "not a share dir"}
    base = os.path.realpath(share_dir)
    if not _under_mounts(base):                       # backstop: never operate outside a configured mount (Finding 11)
        return 400, {"error": "not under a configured mount"}
    if not os.path.isdir(base):
        return 404, {"error": "share missing"}
    inc = os.path.join(base, TXHUB_INCOMING)
    total = files = 0
    if os.path.isdir(inc):
        for root, _dirs, names in os.walk(inc):
            for n in names:
                try:
                    st = os.lstat(os.path.join(root, n))
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
                    files += 1
    return 200, {"bytes": total, "files": files}


def _txhub_principals(users, groups):
    """Identities to test source-readability against before hardlinking. A named user resolves
    to their real credentials; a group becomes a synthetic 'member of ONLY this group' identity
    (nobody uid + that gid) so the test answers 'could a bare member of this group reach the
    file?'. Raises RuntimeError on an unknown user/group (caller fails closed)."""
    creds = []
    for u in users:
        try:
            uid, gid, gids = _resolve(u)
        except KeyError:
            raise RuntimeError("unknown user: %s" % u)
        creds.append((uid, gid, gids))
    for g in groups:
        try:
            gid = grp.getgrnam(g).gr_gid
        except KeyError:
            raise RuntimeError("unknown group: %s" % g)
        creds.append((NOBODY_UID, gid, [gid]))
    return creds


def _readable_batch(uid, gid, gids, paths):
    """Fork once; the child drops to (uid,gid,gids) and returns the subset of `paths` it can
    actually open(O_RDONLY). A real open at the REAL path captures the WHOLE access decision —
    ancestor traversal AND the inode's own mode/ACL — so a file readable by its own mode but
    shut behind a 0700 parent is correctly seen as unreadable and won't be hardlinked."""
    if not paths:
        return set()
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
            ok = []
            if os.getuid() == uid:
                for p in paths:
                    try:
                        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW); os.close(fd); ok.append(p)
                    except OSError:
                        pass
            os.write(w, json.dumps(ok).encode())
        except Exception:                                # noqa: BLE001
            try: os.write(w, b"[]")
            except Exception: pass
        os._exit(0)
    os.close(w)
    buf = _readn(r, 1 << 20)
    os.close(r); os.waitpid(pid, 0)
    try:
        return set(json.loads(buf) if buf else [])
    except Exception:
        return set()


def _txhub_candidates(reals, flatten=False):
    """(source_file, share_rel) pairs for the given real sources. A file -> its basename at the share
    top. A folder -> its files, either under a same-named subdir preserving structure (`top/sub/fn`,
    default) or FLATTENED to `fn` at the top (`flatten=True`; name clashes handled at link time).
    Symlinks are excluded at every level (source, walked subdirs, files). Raises on a bad source."""
    cands = []
    for rp in reals:
        if os.path.isdir(rp) and not os.path.islink(rp):
            top = os.path.basename(rp.rstrip("/")) or "folder"
            for root, dnames, fnames in os.walk(rp):
                dnames[:] = [d for d in dnames if not os.path.islink(os.path.join(root, d))]
                relroot = os.path.relpath(root, rp)
                for fn in fnames:
                    sp = os.path.join(root, fn)
                    if os.path.isfile(sp) and not os.path.islink(sp):
                        rel = fn if flatten else (
                            os.path.join(top, fn) if relroot == "." else os.path.join(top, relroot, fn))
                        cands.append((sp, rel))
        elif os.path.isfile(rp) and not os.path.islink(rp):
            cands.append((rp, os.path.basename(rp)))
        else:
            raise RuntimeError("unsupported source (not a regular file or dir): %s" % rp)
    return cands


def _txhub_link_into(ns_dir, vol, reals, users, groups, owner=None, flatten=False, force=False):
    """Hardlink `reals` (already realpath'd, all under `vol`) into the EXISTING share dir, after the
    ACL pre-check, then (re-)apply the recipient ACL on the touched dirs. Normally only files EVERY
    recipient can already read at their real path are linked (Amt-02: a hardlink can never grant
    access). `force=True` is the AUDITED OVERRIDE — it links EVERY candidate regardless, deliberately
    GRANTING recipients access they lack; those items come back with `granted:true`. Idempotent per
    file. Returns {added:[{rel,src,granted}], skipped:[{rel,src,reason}]} (reason 'acl'|'collision')."""
    candidates = _txhub_candidates(reals, flatten)

    # ACL PRE-CHECK: which files EVERY recipient can already read at the real path. Always computed —
    # in force mode it CLASSIFIES (added-anyway files that fail become `granted`), not gates.
    if candidates:
        creds   = _txhub_principals(users, groups)
        allowed = {s for s, _ in candidates}
        for uid, gid, gids in creds:
            allowed &= _readable_batch(uid, gid, gids, list(allowed))
            if not allowed:
                break
    else:
        allowed = set()
    if force:
        linkable = candidates                                                   # link everything
        skipped  = []
    else:
        linkable = [(s, rel) for s, rel in candidates if s in allowed]
        skipped  = [{"rel": rel, "src": s, "reason": "acl"} for s, rel in candidates if s not in allowed]

    # Hardlink + (re-)apply the recipient ACL on ns_dir and any (new or existing) subdirs.
    acl_dirs = [ns_dir]
    made     = {""}          # "" == ns_dir (already exists on add/create)

    def _ensure_dir(rel):
        if rel in made:
            return
        _ensure_dir(os.path.dirname(rel))
        d = os.path.join(ns_dir, rel)
        if not os.path.isdir(d):
            os.mkdir(d); os.chown(d, 0, 0); os.chmod(d, 0o700)
        acl_dirs.append(d); made.add(rel)

    added = []
    for s, rel in linkable:
        rd = os.path.dirname(rel)
        if rd:
            _ensure_dir(rd)
        dst = os.path.join(ns_dir, rel)
        granted = s not in allowed                       # true only in force mode, for a blocked file
        try:
            os.link(s, dst)
            added.append({"rel": rel, "src": s, "granted": granted})
        except OSError as ex:
            if ex.errno == errno.EXDEV:                  # impossible by construction — loud failure
                raise RuntimeError("EXDEV: %s and %s are on different filesystems" % (s, dst))
            if ex.errno == errno.EEXIST:
                try:                                     # same inode already present -> idempotent
                    if os.stat(dst).st_ino == os.stat(s).st_ino:
                        added.append({"rel": rel, "src": s, "granted": granted}); continue
                except OSError:
                    pass
                skipped.append({"rel": rel, "src": s, "reason": "collision"})   # a different file holds the name
                continue
            raise

    # Fail closed on an unresolved user/group — a half-ACL'd share must never be published.
    _txhub_setfacl(_txhub_acl_spec(users, groups, owner), acl_dirs)
    return {"added": added, "skipped": skipped}


def _txhub_precheck(sources, users, groups, flatten=False):
    """DRY-RUN of the add ACL pre-check (no FS changes). For the given sources + recipients, report
    which candidate source FILES every recipient can read and which are blocked (and for whom).
    Returns {total, readable:[src], unreadable:[{src, rel, blocked_for:[recipient]}]}."""
    reals = [os.path.realpath(s) for s in sources if s]
    cands = []
    for rp in reals:
        try:
            cands += _txhub_candidates([rp], flatten)
        except RuntimeError:
            continue                                     # a vanished/odd source: not a candidate
    rel_of = {s: rel for s, rel in cands}
    srcs   = list(rel_of.keys())

    principals = []                                      # (label, uid, gid, gids)
    for u in users:
        try:
            uid, gid, gids = _resolve(u)
        except KeyError:
            raise RuntimeError("unknown user: %s" % u)
        principals.append((u, uid, gid, gids))
    for g in groups:
        try:
            gid = grp.getgrnam(g).gr_gid
        except KeyError:
            raise RuntimeError("unknown group: %s" % g)
        principals.append((g, NOBODY_UID, gid, [gid]))

    blocked = {}                                         # src -> [labels who can't read it]
    for label, uid, gid, gids in principals:
        ok = _readable_batch(uid, gid, gids, srcs)
        for s in srcs:
            if s not in ok:
                blocked.setdefault(s, []).append(label)
    readable   = [s for s in srcs if s not in blocked]
    unreadable = [{"src": s, "rel": rel_of[s], "blocked_for": labels} for s, labels in blocked.items()]
    return {"total": len(srcs), "readable": readable, "unreadable": unreadable}


def _txhub_share(volume, sources, users, groups, owner=None, slug=None, flatten=False, force=False):
    """Create <volume>/txhub_shares/<slug>/ and hardlink the (readable) sources in. `volume` must be
    a lister mount root; `sources` may be EMPTY (an empty share = mkdir + ACL only). `slug` is a
    readable dir name derived from the share name (apihub guarantees global uniqueness); a random
    token is used if it's absent/invalid. Access is ACL-gated, so a guessable name grants nothing,
    and the container stays 0711 (unlistable) so shares can't be enumerated. Returns
    {share_id, share_dir, entries:[linked], skipped:[rel]}."""
    vol = os.path.realpath(volume or "")
    if vol not in MOUNTS:
        return 400, {"error": "volume is not a lister mount root: %s" % vol}
    reals = [os.path.realpath(s) for s in sources]
    for rp in reals:
        if not os.path.exists(rp):
            return 404, {"error": "source not found: %s" % rp}
        if _txhub_volume_root(rp) != vol:
            return 409, {"error": "source not on the share volume: %s" % rp}

    base = os.path.join(vol, TXHUB_DIRNAME)
    os.makedirs(base, exist_ok=True)
    os.chown(base, 0, 0); os.chmod(base, 0o711)          # traversable but UNLISTABLE (no enumeration)
    sid    = slug if (slug and _TXHUB_SLUG_RE.match(slug)) else secrets.token_urlsafe(16)
    ns_dir = os.path.join(base, sid)
    try:
        os.mkdir(ns_dir)
    except FileExistsError:
        raise RuntimeError("share dir already exists: %s" % sid)
    os.chown(ns_dir, 0, 0); os.chmod(ns_dir, 0o700)
    res = _txhub_link_into(ns_dir, vol, reals, users, groups, owner, flatten, force)
    return 200, {"share_id": sid, "share_dir": ns_dir,
                 "entries": res["added"], "skipped": res["skipped"]}


def _txhub_add(share_dir, sources, users, groups, owner=None, flatten=False, force=False):
    """Hardlink more sources into an EXISTING share dir (same volume). `force` = audited override that
    links files the recipients can't read (granted access). Returns {added, skipped}."""
    nd = os.path.realpath(share_dir)
    if not _under_mounts(nd) or not _TXHUB_NS_RE.search(nd) or not os.path.isdir(nd):
        return 400, {"error": "not a share dir"}
    vol = _txhub_volume_root(nd)
    if not vol:
        return 400, {"error": "cannot resolve share volume"}
    reals = [os.path.realpath(s) for s in sources]
    for rp in reals:
        if not os.path.exists(rp):
            return 404, {"error": "source not found: %s" % rp}
        if _txhub_volume_root(rp) != vol:
            return 409, {"error": "source not on the share volume: %s" % rp}
    res = _txhub_link_into(nd, vol, reals, users, groups, owner, flatten, force)
    return 200, res


def _txhub_reap(share_dir):
    """Remove a share: unlink the hardlinks (source inode survives via its other name)
    + rmdir the scaffolding. Strictly confined to a real <mount>/txhub_shares/<id> path. Idempotent."""
    rp = os.path.realpath(share_dir)
    if not _under_mounts(rp) or not _TXHUB_NS_RE.search(rp) or os.path.sep + TXHUB_DIRNAME + os.path.sep not in rp + os.path.sep:
        return 400, {"error": "not a share dir"}
    if not os.path.exists(rp):
        return 200, {"reaped": False, "already_gone": True}
    # bottom-up: unlink files/links, then rmdir dirs. Never follow symlinks.
    for root, dnames, fnames in os.walk(rp, topdown=False, followlinks=False):
        for fn in fnames:
            try: os.unlink(os.path.join(root, fn))
            except FileNotFoundError: pass
        for dn in dnames:
            p = os.path.join(root, dn)
            try:
                (os.unlink if os.path.islink(p) else os.rmdir)(p)
            except FileNotFoundError: pass
    os.rmdir(rp)
    return 200, {"reaped": True}


def _txhub_remove(share_dir, rels):
    """Unlink specific entries (a file, or a subtree) from a share dir — the curator removing items.
    Each `rel` is realpath-confined UNDER share_dir (never the share root itself; `..`/symlink escapes
    are refused). Only the share's hardlinks/scaffold are removed; the SOURCE inode survives via its
    own name. Empty scaffold dirs above a removed item are pruned. Returns {removed:[rel]}."""
    nd = os.path.realpath(share_dir)
    if not _under_mounts(nd) or not _TXHUB_NS_RE.search(nd) or not os.path.isdir(nd):
        return 400, {"error": "not a share dir"}
    removed = []
    for rel in rels or []:
        target = os.path.realpath(os.path.join(nd, (rel or "").lstrip("/")))
        if target == nd or not target.startswith(nd + os.sep):    # confine; never the share root
            continue
        if not (os.path.exists(target) or os.path.islink(target)):
            continue
        if os.path.isdir(target) and not os.path.islink(target):
            for root, dnames, fnames in os.walk(target, topdown=False, followlinks=False):
                for fn in fnames:
                    try: os.unlink(os.path.join(root, fn))
                    except FileNotFoundError: pass
                for dn in dnames:
                    p = os.path.join(root, dn)
                    try: (os.unlink if os.path.islink(p) else os.rmdir)(p)
                    except FileNotFoundError: pass
            try: os.rmdir(target)
            except OSError: pass
        else:
            try: os.unlink(target)
            except FileNotFoundError: pass
        removed.append(rel)
        parent = os.path.dirname(target)                          # prune now-empty scaffold dirs
        while parent.startswith(nd + os.sep):
            try: os.rmdir(parent)
            except OSError: break
            parent = os.path.dirname(parent)
    return 200, {"removed": removed}


def _txhub_reacl(share_dir, users, groups, owner=None, remove_users=None, remove_groups=None):
    """Recompute the recipient ACL on a share's DIRECTORIES only — NEVER the hardlinked files, whose
    ACLs are the source inodes' and must not be touched (Amt-02). Enumerates share_dir + all subdirs,
    `setfacl -x` the departed principals, then `setfacl -m` the current recipient set (+ owner browse).
    Confined to a real txhub_shares path. Raises CalledProcessError on setfacl failure (fail closed)."""
    nd = os.path.realpath(share_dir)
    if not _under_mounts(nd) or not _TXHUB_NS_RE.search(nd) or not os.path.isdir(nd):
        return 400, {"error": "not a share dir"}
    dirs = [nd]
    for root, dnames, _fn in os.walk(nd):
        for dn in dnames:
            p = os.path.join(root, dn)
            if not os.path.islink(p):
                dirs.append(p)
    rm = [f"u:{u}" for u in (remove_users or []) if u] + [f"g:{g}" for g in (remove_groups or []) if g]
    if rm:
        subprocess.run(["setfacl", "-x", ",".join(rm), *dirs], check=True, capture_output=True, timeout=60)
    _txhub_setfacl(_txhub_acl_spec(users, groups, owner), dirs)
    return 200, {"dirs": len(dirs)}


# ── format-aware, size-adaptive archive (multi-select download) ────────────────
# One streamed archive over a set of selected files+folders, built AS the user in a
# dropped child (unreadable entries skipped, never leaked — like /tar). The format is
# caller-chosen; the compression LEVEL is adaptive: huge or already-compressed Lustre
# data is expensive to compress for little gain, so big selections drop to "store".
_ARCH_SMALL_MAX  = int(os.getenv("FEX_ARCHIVE_SMALL_MAX",  str(2  * 1024 ** 3)))   # <= : full level
_ARCH_MEDIUM_MAX = int(os.getenv("FEX_ARCHIVE_MEDIUM_MAX", str(50 * 1024 ** 3)))   # <= : fast; over : store

_ARCH_FORMATS = {
    "zip":     {"kind": "zip", "flag": None,    "ctype": "application/zip"},
    "tar":     {"kind": "tar", "flag": None,    "ctype": "application/x-tar"},
    "tar.gz":  {"kind": "tar", "flag": "gzip",  "ctype": "application/gzip"},
    "tar.bz2": {"kind": "tar", "flag": "bzip2", "ctype": "application/x-bzip2"},
    "tar.xz":  {"kind": "tar", "flag": "xz",    "ctype": "application/x-xz"},
    "tar.zst": {"kind": "tar", "flag": "zstd",  "ctype": "application/zstd"},
}
_ARCH_LEVEL = {   # compressor -> (fast level, full level)
    "gzip":  ("-1", "-6"), "bzip2": ("-1", "-9"),
    "xz":    ("-0", "-6"), "zstd":  ("-3", "-15"),
}


def _archive_tier(total_bytes, capped):
    """Pick a compression effort from the selection's total size. `capped` (du hit its cap
    without finishing) means 'at least this big, probably far more' -> treat as large."""
    if capped or total_bytes > _ARCH_MEDIUM_MAX:
        return "store"
    if total_bytes > _ARCH_SMALL_MAX:
        return "fast"
    return "full"


def _archive_plan(fmt, tier):
    """(kind, compress_prog, content_type, ext, zip_level) for a format + tier. 'store' drops a
    tar family to a plain uncompressed .tar (keeping a .tar.gz name but no gzip would be a lie),
    and a zip to the STORE method. compress_prog is a `tar --use-compress-program` string."""
    f = _ARCH_FORMATS.get(fmt) or _ARCH_FORMATS["zip"]
    if f["kind"] == "zip":
        level = 0 if tier == "store" else (1 if tier == "fast" else 6)
        return "zip", None, "application/zip", "zip", level
    if tier == "store" or not f["flag"]:
        return "tar", None, "application/x-tar", "tar", None
    fast, full = _ARCH_LEVEL[f["flag"]]
    prog = "%s %s" % (f["flag"], fast if tier == "fast" else full)
    return "tar", prog, f["ctype"], fmt, None


def _archive_zip_stream(w, base, rels, level):
    """In the DROPPED child: stream a zip of `rels` (relative to `base`) to fd `w`. Files the user
    can't open are skipped (open-test) to match tar's --ignore-failed-read. level None -> STORE."""
    from zipstream import ZipStream, ZIP_DEFLATED, ZIP_STORED

    zs = (ZipStream(compress_type=ZIP_STORED) if level is None
          else ZipStream(compress_type=ZIP_DEFLATED, compress_level=level))

    def _readable(p):
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW); os.close(fd); return True
        except OSError:
            return False

    for rel in rels:
        ap = base if rel == "." else os.path.join(base, rel)
        if os.path.isdir(ap) and not os.path.islink(ap):
            for root, dnames, fnames in os.walk(ap):
                dnames[:] = [d for d in dnames if not os.path.islink(os.path.join(root, d))]
                for fn in sorted(fnames):
                    sp = os.path.join(root, fn)
                    if os.path.isfile(sp) and not os.path.islink(sp) and _readable(sp):
                        zs.add_path(sp, arcname=os.path.relpath(sp, base))
        elif os.path.isfile(ap) and not os.path.islink(ap) and _readable(ap):
            zs.add_path(ap, arcname=os.path.basename(ap))
    for chunk in zs:
        os.write(w, chunk)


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
        if not SECRET or not hmac.compare_digest(self.headers.get("X-Broker-Secret", ""), SECRET):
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
        if u.path.startswith("/dav"):
            return self._dav_get(head_only=False)
        p = u.path.rstrip("/")
        if p == "/healthz":
            self.send_response(200); self.send_header("Content-Length", "2")
            self.end_headers(); self.wfile.write(b"ok"); return
        if p == "/principals":
            if not SECRET or not hmac.compare_digest(self.headers.get("X-Broker-Secret", ""), SECRET):
                return self._json(403, {"error": "forbidden"})
            return self._principals()
        if p == "/archive":
            authz = self._authz(u)
            if not authz:
                return
            _u, rp, uid, gid, gids = authz
            qs = parse_qs(u.query)
            return self._archive(uid, gid, gids, rp, qs.get("item", []),
                                 (qs.get("fmt") or ["zip"])[0])
        if p == "/share-read":
            # Raw single-file read confined UNDER the share base (path=base, item=rel),
            # for the HTTPS direct-download endpoint. `_read` streams it setuid; the
            # realpath-confine here keeps `item` from escaping the share (mirrors _archive).
            authz = self._authz(u)
            if not authz:
                return
            _u, rp, uid, gid, gids = authz
            item = ((parse_qs(u.query).get("item") or [""])[0] or "").lstrip("/")
            ap = os.path.realpath(os.path.join(rp, item))
            if not ((ap == rp or ap.startswith(rp + os.sep)) and _under_mounts(ap)):
                return self._json(403, {"error": "outside share"})
            return self._read(uid, gid, gids, ap)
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

    def do_HEAD(self):
        if urlparse(self.path).path.startswith("/dav"):
            return self._dav_get(head_only=True)
        return self._json(404, {"error": "not found"})

    def do_PUT(self):
        u = urlparse(self.path)
        if u.path.startswith("/dav"):
            return self._dav_put()
        if u.path.rstrip("/") != "/write":
            return self._json(404, {"error": "not found"})
        authz = self._authz(u)
        if not authz:
            return
        _username, rp, uid, gid, gids = authz
        n = int(self.headers.get("Content-Length", 0) or 0)
        res = _write_stream_as_user(uid, gid, gids, rp, self.rfile, n)   # stream, never buffer (Finding 1)
        if "ok" in res:
            return self._json(200, res)
        return self._json(403 if res.get("error") == "permission denied" else 400, res)

    def do_POST(self):
        """txhub share management — ROOT, non-forking, secret-gated. Never reachable
        from the datamover (only apihub→lister on the internal net)."""
        u = urlparse(self.path)
        p = u.path.rstrip("/")
        if not SECRET or not hmac.compare_digest(self.headers.get("X-Broker-Secret", ""), SECRET):
            return self._json(403, {"error": "forbidden"})
        if p == "/txhub/quarantine":                 # raw file bytes -> quarantine (not JSON)
            return self._txhub_quarantine_write(u)
        if p not in ("/txhub/share", "/txhub/add", "/txhub/reap",
                     "/txhub/precheck", "/txhub/remove", "/txhub/setacl",
                     "/txhub/scan", "/txhub/promote", "/txhub/quarantine-remove",
                     "/txhub/ensure-incoming", "/txhub/incoming-usage"):
            return self._json(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", 0) or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        except Exception:
            return self._json(400, {"error": "bad json"})
        try:
            users   = body.get("users") or []
            groups  = body.get("groups") or []
            owner   = body.get("owner") or None
            flatten = bool(body.get("flatten"))
            force   = bool(body.get("force"))
            sources = [s for s in (body.get("sources") or []) if s]
            if p == "/txhub/share":                  # create (sources may be empty)
                code, res = _txhub_share(body.get("volume") or "", sources, users, groups, owner,
                                         body.get("slug"), flatten, force)
            elif p == "/txhub/add":
                code, res = _txhub_add(body.get("share_dir") or "", sources, users, groups, owner, flatten, force)
            elif p == "/txhub/precheck":             # dry-run ACL check (no FS changes)
                code, res = 200, _txhub_precheck(sources, users, groups, flatten)
            elif p == "/txhub/remove":               # unlink specific entries
                code, res = _txhub_remove(body.get("share_dir") or "", body.get("rels") or [])
            elif p == "/txhub/setacl":               # recompute recipient ACL (dirs only)
                code, res = _txhub_reacl(body.get("share_dir") or "", users, groups, owner,
                                         body.get("remove_users") or [], body.get("remove_groups") or [])
            elif p == "/txhub/scan":                 # AV/EDR scan a quarantined upload
                code, res = _txhub_scan(body.get("path") or "")
            elif p == "/txhub/promote":              # move an approved upload into the share
                code, res = _txhub_promote(body.get("quarantine_path") or "", body.get("share_dir") or "",
                                           body.get("dest_rel") or "", users, groups, owner,
                                           quota_bytes=body.get("quota_bytes"))
            elif p == "/txhub/quarantine-remove":    # discard a rejected/consumed upload
                code, res = _txhub_quarantine_remove(body.get("path") or "")
            elif p == "/txhub/ensure-incoming":      # create+ACL a R/W share's incoming/ drop folder
                code, res = _txhub_ensure_incoming(body.get("share_dir") or "", users, groups, owner)
            elif p == "/txhub/incoming-usage":       # bytes currently under the share's incoming/ folder
                code, res = _txhub_incoming_usage(body.get("share_dir") or "")
            else:
                code, res = _txhub_reap(body.get("share_dir") or "")
        except subprocess.CalledProcessError as ex:                 # setfacl (e.g. unknown principal)
            return self._json(422, {"error": "acl failed", "detail": (ex.stderr or b"").decode()[:400]})
        except RuntimeError as ex:                                  # EXDEV / name collision
            return self._json(409, {"error": str(ex)})
        except Exception as ex:                                     # noqa: BLE001
            return self._json(500, {"error": "txhub failed: %s" % ex})
        return self._json(code, res)

    def _txhub_quarantine_write(self, u):
        """Stream a raw upload body into the quarantine area (root-only, off any share). The file
        is NOT in any share and is served nowhere — it only exists to be scanned + reviewed."""
        qs = parse_qs(u.query)
        upid  = (qs.get("uploadid") or [""])[0]
        fname = os.path.basename((qs.get("filename") or ["upload.bin"])[0]) or "upload.bin"
        if not _UPID_RE.match(upid):
            return self._json(400, {"error": "bad uploadid"})
        fname = re.sub(r"[^A-Za-z0-9._ -]", "_", fname)[:200] or "upload.bin"
        os.makedirs(QUARANTINE_ROOT, mode=0o700, exist_ok=True)
        os.chmod(QUARANTINE_ROOT, 0o700)
        d = os.path.join(QUARANTINE_ROOT, upid)
        os.makedirs(d, mode=0o700, exist_ok=True)
        dest = os.path.join(d, fname)
        n, written = int(self.headers.get("Content-Length", 0) or 0), 0
        with open(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            remaining = n
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                f.write(chunk); written += len(chunk); remaining -= len(chunk)
        return self._json(200, {"path": dest, "size": written})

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
                os.execvp("tar", ["tar", "-czf", "-", "--ignore-failed-read", "-C", parent, "--", name])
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

    def _principals(self):
        """Enumerate the directory (SSSD/NSS) for the recipient pickers: the real users + groups,
        as {name, uid/gid}. This is directory METADATA, not user data, so no setuid — just
        getpwall/getgrall as root. System/service accounts (id < MIN_UID) and `nobody` are filtered.
        NOTE: in prod, SSSD must be configured `enumerate = true` for getpwall/getgrall to return the
        whole directory (otherwise only already-cached entries come back); the dev image bakes NSS."""
        gname_by_gid = {gr.gr_gid: gr.gr_name for gr in grp.getgrall()}
        members = {}   # gname -> set(usernames), resolved the SAME way the setuid serve resolves groups
        seen_u, users = set(), []
        for pw in pwd.getpwall():
            if not (MIN_UID <= pw.pw_uid < NOBODY_UID) or pw.pw_name in seen_u:
                continue
            seen_u.add(pw.pw_name); users.append({"name": pw.pw_name, "uid": pw.pw_uid})
            try:                                              # primary + supplementary groups
                for gid in os.getgrouplist(pw.pw_name, pw.pw_gid):
                    gn = gname_by_gid.get(gid)
                    if gn:
                        members.setdefault(gn, set()).add(pw.pw_name)
            except Exception:
                pass
        seen_g, groups = set(), []
        for gr in grp.getgrall():
            if MIN_UID <= gr.gr_gid < NOBODY_UID and gr.gr_name not in seen_g:
                seen_g.add(gr.gr_name)
                groups.append({"name": gr.gr_name, "gid": gr.gr_gid,
                               "members": sorted(members.get(gr.gr_name, []))})
        users.sort(key=lambda x: x["name"]); groups.sort(key=lambda x: x["name"])
        return self._json(200, {"users": users[:5000], "groups": groups[:5000]})

    def _archive(self, uid, gid, gids, base, items, fmt):
        """Stream ONE archive over a set of selected items (files+folders) under `base`, built AS
        the user. `items` are paths relative to `base`; empty = the whole `base`. Each item is
        realpath-confined under `base` (and under a mount). The compression level adapts to the
        selection's total size (small=full, medium=fast, large/uncapped=store). A 2-byte status
        frame precedes the archive so a denied/not-a-dir base is a clean 403/404, not a truncated
        200. tar family = exec `tar`; zip = zipstream-ng in-process (the zip CLI can't stream)."""
        if items:
            rels = []
            for it in items:
                ap = os.path.realpath(os.path.join(base, (it or "").lstrip("/")))
                if (ap == base or ap.startswith(base + os.sep)) and _under_mounts(ap):
                    rels.append(os.path.relpath(ap, base))
            if not rels:
                return self._json(400, {"error": "no valid items"})
        else:
            rels = ["."]

        total = 0; capped = False
        for rel in rels:
            d = _du_as_user(uid, gid, gids, base if rel == "." else os.path.join(base, rel))
            if "error" not in d:
                total  += int(d.get("bytes") or 0)
                capped  = capped or bool(d.get("capped"))
        tier = _archive_tier(total, capped)
        kind, prog, ctype, ext, zlevel = _archive_plan(fmt, tier)

        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            ok_sent = False
            try:
                os.close(r)
                os.setgroups(gids[:]); os.setgid(gid); os.setuid(uid)
                if os.getuid() != uid:
                    os.write(w, b"E3"); os._exit(0)
                try:
                    with os.scandir(base):
                        pass
                except PermissionError:
                    os.write(w, b"E1"); os._exit(0)
                except OSError:
                    os.write(w, b"E2"); os._exit(0)
                os.write(w, b"OK"); ok_sent = True
                if kind == "zip":
                    _archive_zip_stream(w, base, rels, zlevel)
                    os._exit(0)
                os.dup2(w, 1)                       # tar's stdout -> the pipe (after the OK frame)
                args = ["tar", "-c", "--ignore-failed-read"]
                if prog:
                    args += ["--use-compress-program", prog]
                args += ["-f", "-", "-C", base, "--"] + rels   # -- : never treat a filename as a tar option (Finding 12)
                os.execvp("tar", args)
                os._exit(5)                        # only reached if exec failed
            except Exception:                      # noqa: BLE001
                if not ok_sent:
                    try: os.write(w, b"E3")
                    except Exception: pass
                os._exit(0)
        os.close(w)
        try:
            hdr = _readn(r, 2)
            if hdr == b"OK":
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Disposition", 'attachment; filename="archive.%s"' % ext)
                self.send_header("X-Archive-Compression", tier)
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
                self._json(404, {"error": "not found or not a directory"})
        finally:
            os.close(r); os.waitpid(pid, 0)

    # ── WebDAV (setuid; read/mount + PUT) ─────────────────────────────────────
    # Ported from archive_streamer.py, but every FS touch is done in a child that
    # has dropped to the recipient. The datamover proxies /dav/<token>[/sub] here
    # with X-User (recipient), X-Broker-Secret, X-Base-Path (verify-link's mapped
    # share root) and X-Original-URI. Read/list/mount + PUT are setuid; mutating
    # collection ops (MKCOL/DELETE/COPY/MOVE) are out of scope and rejected 405.

    def _dav_headers(self):
        self.send_header('DAV', '1, 2')
        self.send_header('MS-Author-Via', 'DAV')
        self.send_header('Allow', 'OPTIONS, GET, HEAD, PUT, PROPFIND, PROPPATCH, LOCK, UNLOCK')
        self.send_header('Access-Control-Allow-Origin', '*')

    def _dav_error(self, code):
        self.send_response(code)
        self._dav_headers()
        self.send_header('Content-Length', '0')
        self.end_headers()

    def _dav_base_sub(self):
        """(base, fs_path, share_root_url, sub) confined under the share, or Nones on
        escape. base = X-Base-Path (already lister-mapped); sub parsed from
        X-Original-URI = /dav/<token>[/sub...]. Mirrors archive_streamer confinement."""
        base = (self.headers.get('X-Base-Path', '') or '').strip()
        original_uri = (self.headers.get('X-Original-URI', self.path) or '').strip().split('?', 1)[0]
        parts = original_uri.split('/')
        share_root = '/' + parts[1] + '/' + parts[2] if len(parts) >= 3 else original_uri
        sub = unquote('/'.join(parts[3:])).strip('/')
        if not base:
            return None, None, None, None
        nb = os.path.normpath(base)
        if sub:
            fs = os.path.normpath(os.path.join(base, sub))
            if fs != nb and not fs.startswith(nb + os.sep):
                return None, None, None, None          # escaped the share
        else:
            fs = nb
        return base, fs, share_root, sub

    def _dav_authz(self):
        """Secret + user + share-confinement + under-mounts + NSS resolve. Returns
        (uid, gid, gids, real, share_root, sub) or None (error already sent)."""
        if not SECRET or not hmac.compare_digest(self.headers.get('X-Broker-Secret', ''), SECRET):
            self._dav_error(403); return None
        username = (self.headers.get('X-User', '') or '').strip()
        if not username or not USERNAME_RE.match(username):
            self._dav_error(400); return None
        base, fs, share_root, sub = self._dav_base_sub()
        if base is None:
            self._dav_error(403); return None
        real = os.path.realpath(fs)
        if not _under_mounts(real):
            self._dav_error(403); return None
        try:
            uid, gid, gids = _resolve(username)
        except KeyError:
            self._dav_error(404); return None
        if uid < MIN_UID:
            self._dav_error(403); return None
        return uid, gid, gids, real, share_root, sub

    def do_OPTIONS(self):
        self.send_response(200)
        self._dav_headers()
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_PROPFIND(self):
        authz = self._dav_authz()
        if not authz:
            return
        uid, gid, gids, real, share_root, sub = authz
        depth = self.headers.get('Depth', '1')
        res = _propfind_as_user(uid, gid, gids, real, depth)
        if "error" in res:
            return self._dav_error(403 if res["error"] == "permission denied" else 404)
        link_prefix = share_root + ('/' + quote(sub) if sub else '')

        def resp(info, href):
            restype = ('<D:resourcetype><D:collection/></D:resourcetype>'
                       if info["is_dir"] else '<D:resourcetype/>')
            ctype = 'httpd/unix-directory' if info["is_dir"] else 'application/octet-stream'
            etag = '"%d-%d"' % (info["mtime"], info["size"])
            return (
                '<D:response>'
                '<D:href>%s</D:href>'
                '<D:propstat><D:prop>'
                '<D:displayname>%s</D:displayname>'
                '%s'
                '<D:getcontentlength>%d</D:getcontentlength>'
                '<D:getcontenttype>%s</D:getcontenttype>'
                '<D:getlastmodified>%s</D:getlastmodified>'
                '<D:creationdate>%s</D:creationdate>'
                '<D:getetag>%s</D:getetag>'
                '<D:supportedlock><D:lockentry>'
                '<D:lockscope><D:exclusive/></D:lockscope>'
                '<D:locktype><D:write/></D:locktype>'
                '</D:lockentry></D:supportedlock>'
                '</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>'
                '</D:response>'
            ) % (escape_xml(href), escape_xml(info["name"]), restype, info["size"],
                 ctype, iso_date(info["mtime"]), iso_date(info["ctime"]), etag)

        self_info = res["self"]
        responses = [resp(self_info, link_prefix + ('/' if self_info["is_dir"] else ''))]
        for c in res["children"]:
            responses.append(resp(c, "%s/%s%s" % (link_prefix, quote(c["name"]),
                                                  '/' if c["is_dir"] else '')))
        body = ('<?xml version="1.0" encoding="utf-8"?>\n<D:multistatus xmlns:D="DAV:">\n'
                + '\n'.join(responses) + '\n</D:multistatus>').encode('utf-8')
        self.send_response(207)
        self._dav_headers()
        self.send_header('Content-Type', 'application/xml; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _dav_get(self, head_only):
        authz = self._dav_authz()
        if not authz:
            return
        uid, gid, gids, real, share_root, sub = authz
        st = _stat_as_user(uid, gid, gids, real)
        if "error" in st:
            return self._dav_error(403 if st["error"] == "permission denied" else 404)
        if st["kind"] == "file":
            if head_only:
                ext = os.path.splitext(real)[1].lower()
                self.send_response(200)
                self._dav_headers()
                self.send_header('Content-Type', _MIME.get(ext, 'application/octet-stream'))
                self.send_header('Content-Length', str(st["size"]))
                self.send_header('Last-Modified', http_date(st["mtime"]))
                self.send_header('ETag', '"%d-%d"' % (st["mtime"], st["size"]))
                self.end_headers()
                return
            return self._read(uid, gid, gids, real)          # streams setuid (own fork)
        if st["kind"] == "dir":
            return self._dav_dir_html(uid, gid, gids, real, share_root, sub, head_only)
        return self._dav_error(404)

    def _dav_dir_html(self, uid, gid, gids, real, share_root, sub, head_only):
        res = _propfind_as_user(uid, gid, gids, real, "1")
        if "error" in res:
            return self._dav_error(403 if res["error"] == "permission denied" else 404)
        link_prefix = share_root + ('/' + quote(sub) if sub else '')
        rows = []
        if sub:
            parent_sub = sub.rsplit('/', 1)[0] if '/' in sub else ''
            parent_url = share_root + ('/' + quote(parent_sub) if parent_sub else '') + '/'
            rows.append('<tr><td>📁 <a href="%s">.. (parent)</a></td><td>Folder</td><td></td></tr>'
                        % parent_url)
        for c in res["children"]:
            icon = '📁' if c["is_dir"] else '📄'
            size = '' if c["is_dir"] else '{:,} bytes'.format(c["size"])
            link = "%s/%s%s" % (link_prefix, quote(c["name"]), '/' if c["is_dir"] else '')
            rows.append('<tr><td>%s <a href="%s">%s</a></td><td>%s</td><td>%s</td></tr>'
                        % (icon, link, html.escape(c["name"]),
                           "Folder" if c["is_dir"] else "File", size))
        folder_name = os.path.basename(real.rstrip('/')) or real
        body = (
            '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Index of %s</title>'
            '<style>body{font-family:monospace;background:#0f1117;color:#e8eaf0;padding:2rem}'
            'h2{color:#4f8ef7}table{border-collapse:collapse;width:100%%}'
            'td,th{padding:8px 16px;border-bottom:1px solid #1a1d27;text-align:left}'
            'a{color:#4f8ef7;text-decoration:none}</style></head><body>'
            '<h2>📁 %s</h2><table><tr><th>Name</th><th>Type</th><th>Size</th></tr>%s</table>'
            '</body></html>'
        ) % (html.escape(folder_name), html.escape(folder_name), "".join(rows))
        body = body.encode('utf-8')
        self.send_response(200)
        self._dav_headers()
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _dav_put(self):
        authz = self._dav_authz()
        if not authz:
            return
        uid, gid, gids, real, share_root, sub = authz
        n = int(self.headers.get('Content-Length', 0) or 0)
        res = _write_stream_as_user(uid, gid, gids, real, self.rfile, n)   # stream, never buffer (Finding 1)
        if "ok" in res:
            self.send_response(201)
            self._dav_headers()
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        return self._dav_error(403 if res.get("error") == "permission denied" else 400)

    def do_LOCK(self):
        """Fake exclusive lock so Windows/macOS mount clients proceed — no FS state."""
        token = 'urn:uuid:fex-lock-00000000-0000-0000-0000-000000000001'
        body = (
            '<?xml version="1.0" encoding="utf-8"?>\n<D:prop xmlns:D="DAV:"><D:lockdiscovery>'
            '<D:activelock><D:locktype><D:write/></D:locktype>'
            '<D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth>'
            '<D:timeout>Second-3600</D:timeout>'
            '<D:locktoken><D:href>%s</D:href></D:locktoken>'
            '<D:lockroot><D:href>%s</D:href></D:lockroot>'
            '</D:activelock></D:lockdiscovery></D:prop>'
        ) % (token, escape_xml(self.path))
        body = body.encode('utf-8')
        self.send_response(200)
        self._dav_headers()
        self.send_header('Lock-Token', '<%s>' % token)
        self.send_header('Content-Type', 'application/xml; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_UNLOCK(self):
        self.send_response(204)
        self._dav_headers()
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_PROPPATCH(self):
        body = b'<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"></D:multistatus>'
        self.send_response(207)
        self._dav_headers()
        self.send_header('Content-Type', 'application/xml; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_MKCOL(self):  self._dav_reject()
    def do_DELETE(self): self._dav_reject()
    def do_COPY(self):   self._dav_reject()
    def do_MOVE(self):   self._dav_reject()

    def _dav_reject(self):
        """Mutating collection ops are out of scope for share-link WebDAV (read/mount
        + PUT only). Reject rather than silently serve around the ACL model."""
        self.send_response(405)
        self._dav_headers()
        self.send_header('Content-Length', '0')
        self.end_headers()


class _ForkingHTTPServer(ForkingMixIn, HTTPServer):
    """One child PROCESS per request. A single-threaded HTTPServer would let ONE long stream (a big
    archive or file download) head-of-line block every other browse/list/read for all users — the
    whole "My Files" tier stalls behind it. Forking (not threading) gives concurrency AND keeps the
    per-request privilege-drop fork() hazard-free: each request-child is single-threaded before it
    forks to setuid, so there's no fork-inside-a-multithreaded-process lock inheritance risk."""
    max_children = int(os.getenv("LISTER_MAX_CHILDREN", "128"))


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.stderr.write("storage-broker: must run as root (needs setuid/setgid to drop to the user)\n")
    if not SECRET:
        sys.stderr.write("storage-broker: FEX_STORAGE_BROKER_SECRET is empty — refusing all requests until set\n")
    sys.stderr.write("storage-broker: :%d  mounts=%s  min_uid=%d\n" % (PORT, MOUNTS, MIN_UID))
    _ForkingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
