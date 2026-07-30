#!/bin/sh
# SFTP/SCP/rsync client checks for the smoke test. Runs inside a throwaway alpine container attached
# to the compose network, so it can reach the sftp-gateway by service name. Drives the interactive
# password prompt with expect (reliable, unlike sshpass/askpass with the sftp subsystem). Emits
# RESULT lines the smoke test greps. Env: H (host), SLUG (share folder), U/PW (recipient), NPW (a
# non-recipient's password), NU (non-recipient user), WANT (expected file contents).
set -u
apk add --no-cache openssh-client rsync expect >/dev/null 2>&1
: "${H:=sftp-gateway}" "${U:=3puser}" "${PW:=fexdemo}" "${SLUG:=share}"
: "${NU:=saabuser}" "${NPW:=fexdemo}" "${WANT:=public sample on Lustre}"
O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no -o LogLevel=ERROR"

# expect wrapper: spawn a client command, answer the password prompt, run optional sftp sub-commands.
sftp_get() { # <local-out>
  expect >/dev/null 2>&1 <<E
set timeout 30
spawn sftp $O $U@$H
expect -re {[Pp]assword:}
send "$PW\r"
expect -re {sftp>}
send "get $SLUG/readme.txt $1\r"
expect -re {sftp>}
send "bye\r"
expect eof
E
}
sftp_ls() {
  expect <<E 2>&1
set timeout 30
spawn sftp $O $U@$H
expect -re {[Pp]assword:}
send "$PW\r"
expect -re {sftp>}
send "ls\r"
expect -re {sftp>}
send "bye\r"
expect eof
E
}
sftp_put() {  # attempt an upload (must be refused)
  expect <<E 2>&1
set timeout 30
spawn sftp $O $U@$H
expect -re {[Pp]assword:}
send "$PW\r"
expect -re {sftp>}
send "put /etc/hostname $SLUG/hack.txt\r"
expect -re {sftp>}
send "bye\r"
expect eof
E
}
# 1) SFTP: landing lists the share, and a download returns the source bytes.
sftp_ls | grep -q "$SLUG" && echo "RESULT sftp_list PASS" || echo "RESULT sftp_list FAIL"
sftp_get /tmp/s.txt
[ "$(cat /tmp/s.txt 2>/dev/null)" = "$WANT" ] && echo "RESULT sftp_get PASS" || echo "RESULT sftp_get FAIL"

# 2) SCP download.
expect >/dev/null 2>&1 <<E
set timeout 30
spawn scp $O $U@$H:$SLUG/readme.txt /tmp/c.txt
expect -re {[Pp]assword:} { send "$PW\r" }
expect eof
E
[ "$(cat /tmp/c.txt 2>/dev/null)" = "$WANT" ] && echo "RESULT scp_get PASS" || echo "RESULT scp_get FAIL"

# 3) rsync download.
expect >/dev/null 2>&1 <<E
set timeout 30
spawn rsync -e {ssh $O} $U@$H:$SLUG/readme.txt /tmp/r.txt
expect -re {[Pp]assword:} { send "$PW\r" }
expect eof
E
[ "$(cat /tmp/r.txt 2>/dev/null)" = "$WANT" ] && echo "RESULT rsync_get PASS" || echo "RESULT rsync_get FAIL"

# 4) Upload is refused (read-only).
sftp_put | grep -qi "denied\|read-only\|failure\|permission" && echo "RESULT upload_refused PASS" || echo "RESULT upload_refused FAIL"

# 5) Interactive shell / arbitrary exec is refused.
expect <<E 2>&1
set timeout 20
spawn ssh $O $U@$H id
expect -re {[Pp]assword:} { send "$PW\r" }
expect eof
E
echo "---shell-check-above---"

# 6) A non-recipient sees no landing (session closes with nothing).
expect <<E 2>&1
set timeout 20
spawn sftp $O $NU@$H
expect -re {[Pp]assword:} { send "$NPW\r" }
expect { -re {sftp>} { send "ls\rbye\r"; exp_continue } eof }
E
echo "---nonrecip-check-above---"
