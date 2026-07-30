#!/usr/bin/env python3
"""FEX SFTP landing reconciler.

Polls apihub `/internal/sftp-map` and keeps each recipient's per-user chroot
(`/srv/sftp/<user>/`) in sync with recipiency: the shares they receive appear as
folders (read-only bind-mounts of the real share dirs), plus a small read-only
runtime (the transfer binaries + libs) that a chrooted rsync/scp session needs.

Everything is read-only (download-only phase). sshd chroots the session here and
runs it as the user, so the kernel ACL still enforces every read (Amt-02). The
reconciler is the ONLY writer of this tree and runs as root (needs CAP_SYS_ADMIN
to bind-mount)."""
import json
import os
import re
import ssl
import subprocess
import time
import urllib.request

SFTP_ROOT   = os.environ.get("FEX_SFTP_ROOT", "/srv/sftp")
APIHUB_URL  = os.environ.get("FEX_APIHUB_URL", "https://apihub-nginx:8443")
APIHUB_CA   = os.environ.get("FEX_APIHUB_CA", "/etc/sssd/fex-ca.crt")
SECRET      = os.environ.get("FEX_STORAGE_BROKER_SECRET", "")
INTERVAL    = int(os.environ.get("FEX_SFTP_RECONCILE_INTERVAL", "20"))

# Chroot entries the reconciler owns as RUNTIME (never treated as a share folder).
RUNTIME = {"usr", "lib", "lib64", "bin", "sbin", "dev"}
_SLUG   = re.compile(r"[^A-Za-z0-9._-]+")

_ctx = ssl.create_default_context(cafile=APIHUB_CA)


def _log(msg):
    print(f"[reconciler] {msg}", flush=True)


def fetch_map():
    """{username: [{name, slug, share_dir}]} for active, published, sftp-enabled shares."""
    req = urllib.request.Request(APIHUB_URL + "/internal/sftp-map",
                                 headers={"X-Broker-Secret": SECRET})
    with urllib.request.urlopen(req, timeout=15, context=_ctx) as r:
        return json.loads(r.read() or b"{}").get("users", {})


def _run(*args):
    subprocess.run(args, check=True, capture_output=True, timeout=30)


def _is_mount(path):
    try:
        return os.path.ismount(path)
    except OSError:
        return False


def bind_ro(src, dst):
    """Idempotent read-only bind-mount of src at dst."""
    if _is_mount(dst):
        return
    os.makedirs(dst, exist_ok=True)
    _run("mount", "--bind", src, dst)
    _run("mount", "-o", "remount,ro,bind", dst)      # a plain --bind ignores ro; remount to enforce it


def unbind(dst):
    if _is_mount(dst):
        try:
            _run("umount", dst)
        except subprocess.CalledProcessError:
            subprocess.run(["umount", "-l", dst], capture_output=True, timeout=30)   # lazy if busy


def ensure_runtime(chroot):
    """Provide the minimal userland a chrooted rsync/scp/sftp-server needs. `/usr` (and `/dev`)
    are read-only bind-mounts; lib/lib64/bin/sbin are usrmerge symlinks that resolve inside the
    chroot. SFTP alone needs none of this, but rsync/scp exec real binaries after the chroot."""
    for name in ("lib", "lib64", "bin", "sbin"):
        link = os.path.join(chroot, name)
        target = "usr/" + name
        if not os.path.islink(link):
            if os.path.exists(link) and not _is_mount(link):
                try:
                    os.rmdir(link)
                except OSError:
                    pass
            try:
                os.symlink(target, link)
            except FileExistsError:
                pass
    bind_ro("/usr", os.path.join(chroot, "usr"))
    bind_ro("/dev", os.path.join(chroot, "dev"))


def folder_name(entry, taken):
    # Use the share SLUG as the landing folder name: it is unique, readable, and — crucially —
    # shell-safe (no spaces), so scp/rsync/sftp paths never need quoting gymnastics.
    name = _SLUG.sub("-", entry.get("slug") or "").strip("-") or "share"
    if name in taken:
        i = 2
        while f"{name}-{i}" in taken:
            i += 1
        name = f"{name}-{i}"
    return name


def reconcile_user(user, entries):
    chroot = os.path.join(SFTP_ROOT, user)
    os.makedirs(chroot, exist_ok=True)
    os.chown(chroot, 0, 0)                      # sshd ChrootDirectory requires root ownership...
    os.chmod(chroot, 0o755)                     # ...and not group/other writable
    ensure_runtime(chroot)

    desired = {}                               # folder name -> share_dir
    taken = set()
    for e in entries:
        src = e.get("share_dir")
        if not src or not os.path.isdir(src):  # share reaped / not visible on this node -> skip
            continue
        fn = folder_name(e, taken)
        taken.add(fn)
        desired[fn] = src

    # Add / refresh the desired share mounts.
    for fn, src in desired.items():
        bind_ro(src, os.path.join(chroot, fn))

    # Prune share folders that are no longer desired (leave the RUNTIME entries alone).
    for name in os.listdir(chroot):
        if name in RUNTIME or name in desired:
            continue
        p = os.path.join(chroot, name)
        if os.path.islink(p):
            continue
        unbind(p)
        try:
            os.rmdir(p)
        except OSError:
            pass


def teardown_user(user):
    chroot = os.path.join(SFTP_ROOT, user)
    if not os.path.isdir(chroot):
        return
    for name in sorted(os.listdir(chroot), key=lambda n: n in RUNTIME):   # shares first, runtime last
        p = os.path.join(chroot, name)
        if os.path.islink(p):
            try:
                os.unlink(p)
            except OSError:
                pass
            continue
        unbind(p)
        try:
            os.rmdir(p)
        except OSError:
            pass
    try:
        os.rmdir(chroot)
    except OSError:
        pass


def reconcile():
    users = fetch_map()
    for user, entries in users.items():
        if not re.fullmatch(r"[a-z0-9._-]+", user or ""):    # defensive: never build a path from junk
            continue
        try:
            reconcile_user(user, entries)
        except Exception as e:                               # one bad user never stalls the rest
            _log(f"reconcile_user {user} failed: {e}")
    # Any existing landing whose user dropped out of the map (no more sftp shares) is torn down.
    if os.path.isdir(SFTP_ROOT):
        for user in os.listdir(SFTP_ROOT):
            if user not in users:
                try:
                    teardown_user(user)
                except Exception as e:
                    _log(f"teardown {user} failed: {e}")
    _log(f"reconciled {len(users)} recipient landing(s)")


def main():
    while True:
        try:
            reconcile()
        except Exception as e:
            _log(f"reconcile error: {e}")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
