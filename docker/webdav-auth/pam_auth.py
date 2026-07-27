"""PAM authenticate by delegating to `pamtester` (a small, battle-tested PAM CLI).

Running the PAM conversation in-process via ctypes segfaults on teardown after a
failed auth (a known ctypes-callback fragility, worse under threads). Shelling
out to pamtester sidesteps all of that: the credential check runs in a throwaway
process, the password is passed on stdin (never argv, so it can't leak via ps),
and any crash becomes a non-zero exit we read as "denied" rather than taking the
broker down.
"""
import subprocess

# pamtester exits 0 on success; anything else (wrong password, unknown user,
# disabled account, or a crash) is a denial.
_TIMEOUT_S = 15


def authenticate(user, password, service="fex-webdav"):
    if not user or not password:
        return False
    try:
        proc = subprocess.run(
            ["pamtester", service, user, "authenticate"],
            input=(password + "\n").encode("utf-8"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_TIMEOUT_S,
        )
        return proc.returncode == 0
    except Exception:
        return False
