# What vigipat needed from pat

Each entry says what vigipat needed from pat and where it stands. vigipat
is built and checked with pat main at 46f796e (pat.toml); a fixed gap
names the pat commit that fixed it. A workaround still in the code is
marked `# pat gap N`.

| Gap | Status |
|---|---|
| 1. Reading a symbolic link | fixed, efde2d4 |
| 2. The reason of a failed file operation | fixed, efde2d4 |
| 3. A time limit on a child process | fixed, efde2d4 |
| 4. Glob patterns | fixed, efde2d4 |
| 5. A zip reader | fixed, 830371e |
| 6. An HTTPS client | fixed, 816d16a |
| 7. JSON parsing speed | open (twice as fast at 5a905e9) |
| 8. Removing a directory tree | fixed, 3aa3b4e |
| 9. A TLS listener's accept has no time limit | fixed, bf5d9c1 |
| 10. The client's address | fixed, ebd7c37 |
| 11. STARTTLS | fixed, 81da189 |
| 12. A response body streamed to a file | fixed, c6c4dc3 |
| 13. Cross-building a program that uses TLS | fixed, db9aedc |
| 14. Generating keys and certificates | open |
| 15. Heap corruption in a connection's task | fixed, ca53c0b (pat bug #69) |
| 16. Embedding a file in the binary | fixed, 2a77b5c |
| 17. A time limit on a plain TCP connection | fixed, 4d2284b |
| 18. The running program's path and pid | fixed, 022a96e |
| 19. Is stdin a terminal; reading a password | open |
| 20. A file's identity (inode, device) | open |
| 21. Resolving a host name | open |
| 22. Reading an SQLite database | open |
| 23. A file's owner (uid, gid) | open |

## 1. Reading a symbolic link — fixed, efde2d4

The /proc fallback for listening sockets reads each `/proc/<pid>/fd/<n>`
link with std.fs's `readlink` (src/probe/network.pat, `fd_links`).

## 2. The reason of a failed file operation — fixed, efde2d4

std.fs's errors carry the system's reason (`read /etc/shadow:
Permission denied (os error 13)`). The collector records it as the
step's reason, with `(not root)` added to a permission denied when the
agent runs without root (src/ctx.pat, `unreadable`).

## 3. A time limit on a child process — fixed, efde2d4

The collector runs every command with `run_process(..., timeout = 60.0)`
(src/ctx.pat, `run`): a wedged Docker daemon's `docker ps` is killed,
with its process group.

## 4. Glob patterns — fixed, efde2d4

sshd's `Include` patterns are expanded with std.fs's `glob`
(src/probe/ssh.pat, `expand_includes`).

## 5. A zip reader — fixed, 830371e

The OSV dumps are read with std.zip, one record in memory at a time
(src/feeds.pat, `load_osv_zip`): no `unzip`, no work directory.

## 6. An HTTPS client — fixed, 816d16a

std.http's `http_request` downloads the feeds (src/feeds.pat,
`download`) and speaks to Zulip.

## 7. JSON parsing speed — open (twice as fast at 5a905e9)

`json_loads` is about twice as fast as at 816d16a, yet Ubuntu's records
are 9.7 GB, five sixths of it version and binary lists of no use here,
and emptying those arrays in the text before parsing (src/feeds.pat,
`strip_array`, `# pat gap 7`) still halves the load. `feeds load` of
the Ubuntu dump alone, `--release`, Apple M2 Pro (shared with other
jobs, so the wall times are high):

| | wall | user CPU | peak memory |
|---|---|---|---|
| with `strip_array` | 415 s | 235 s | 119 MB |
| without | 855 s | 505 s | 133 MB |

The index is the same byte for byte either way. Wanted: a way to skip a
member's value without building it (a list of keys to pass over, or a
streaming reader).

## 8. Removing a directory tree — fixed, 3aa3b4e

std.fs's `remove_tree`; the loader no longer has a work directory, and
the tests remove theirs with it.

## 9. A TLS listener's accept has no time limit — fixed, bf5d9c1

`TlsListener.accept()` returns the connection before its handshake,
which runs at the first read or write within `set_timeout`. The server
runs one accepting task per listener, each connection in a task of its
own with a 60 s limit on each wait, the handshake included
(src/server.pat, `accept_tls`); a client that connects and stays silent
holds only its own task (tests/test_net.pat, `test_tls_agent_to_server`).

## 10. The client's address — fixed, ebd7c37

`Conn.peer_addr()` and `TlsConn.peer_addr()`. The dashboard checks the
client's address against `[dashboard] allow` (src/conn.pat,
`peer_host`; src/web.pat, `dashboard`), so a single listener serves the
API and the dashboard (docs/deploy.md).

## 11. STARTTLS — fixed, 81da189

`tls_upgrade(conn, host, ca_file)`. vigipat speaks SMTP on port 587
itself: EHLO, STARTTLS, the upgrade, EHLO, AUTH LOGIN (or PLAIN), MAIL
FROM, RCPT TO, DATA (src/mail.pat, `starttls_send`); curl is no longer
used. The test runs it against tests/fake_smtp_starttls.py.

## 12. A response body streamed to a file — fixed, c6c4dc3

`http_request(..., to_file = path)`: every feed, OSV's 971 MB Ubuntu
dump included, is written to its file as it arrives (src/feeds.pat,
`download`).

## 13. Cross-building a program that uses TLS — fixed, db9aedc

`pat build --release --target x86_64-linux` on macOS links vigipat (an
x86-64 ELF).

## 14. Generating keys and certificates — open

std.crypto makes Ed25519 keys and verifies P-256 signatures, but makes
no RSA or ECDSA key and no X.509 certificate, and mbedTLS's TLS uses
P-256 (or RSA) certificates. `vigipat ca init` / `ca issue` are not
written; docs/deploy.md gives the two openssl commands. Wanted, if
pat is to cover it: P-256 key generation and signing, and an X.509
writer (mbedTLS has both: `mbedtls_pk_*`, `mbedtls_x509write_crt_*`).

## 15. Heap corruption in a connection's task — fixed, ca53c0b

pat bug #69: an `own` parameter of an async def was released twice. The
server answers each request in its connection's task again
(src/web.pat, `serve_conn`). tests/gaps/gap15.pat, the reproduction,
exits 0 under Guard Malloc (`served 41`), with a real machine's package
list in tmp/gap15/packages.json (kept out of the repository).

## 16. Embedding a file in the binary — fixed, 2a77b5c

`embed_str("../assets/logo/vigipat-white.svg")` (src/dashboard.pat):
the dashboard's logo is read when vigipat is compiled.

## 17. A time limit on a plain TCP connection — fixed, 4d2284b

`TlsConn` had `set_timeout`; `Conn` had none, so a read on a plain
connection waited for ever. SMTP on port 587 speaks in clear until
STARTTLS: a server that accepts and then stays silent holds the
greeting's read. Fixed in 0.7.11: `Conn.set_timeout(seconds)`, kept
across `tls_upgrade` (pat ISSUES #84). Since 0.5.0 vigipat sets the
limit on the clear-text connection too (src/mail.pat, `starttls_send`)
and awaits each escalation e-mail directly (src/server.pat, `deliver`):
a stalled server holds only that await, at most 60 s.

## 18. The running program's path and pid — fixed, 022a96e

The agent replaces its own binary only when it runs the installed one.
Linux gives the path as /proc/self/exe; FreeBSD (OPNsense) mounts no
/proc, and vigipat asked `procstat -b` about the parent of a `sh -c` it
started. Fixed in 0.7.11: `process.exe_path()` (the running
executable's absolute path, links resolved) and `process.getpid()`.
Since 0.5.0 `self_exe` (src/agent.pat) is `exe_path()` alone, on both
systems.

## 19. Is stdin a terminal; reading a password — open

`vigipat user add` and `vigipat password` ask the password with echo off
on a terminal. vigipat runs `stty -g`, `stty -echo` and `stty SAVED` on
/dev/tty through `sh -c` and writes the prompt to /dev/tty
(src/main.pat, `read_password`); a password piped in on a terminal
still shows the prompt. Wanted: `isatty(fd)` and `getpass(prompt)`
(Python's `os.isatty`, `getpass.getpass`).

## 20. A file's identity (inode, device) — open

The agent's log reader follows a file through rotation: a renamed file
is finished, its replacement read from the start. std.fs's `stat` gives
size and times, no inode or device, so the reader identifies a file by
the SHA-256 of its first 256 bytes (src/logread.pat, `fingerprint`,
`# pat gap 20`). Two files that start alike (a file empty when its
position was taken, or a log whose first lines repeat) look the same;
the size then decides: a file shorter than its position is read again
from its start. Wanted: `stat(path).inode` and `.device`
(Python's `st_ino`, `st_dev`), and `lstat` for a link itself.

## 21. Resolving a host name — open

The agent spares the server's addresses from its bans. std.net connects
to a name but gives no way to resolve one, so vigipat runs `getent
ahosts NAME` (src/logagent.pat, `resolve`, `# pat gap 21`); FreeBSD's
getent has `hosts` only, and bans are off there. Wanted:
`resolve(host) -> list[str]` (Python's `socket.getaddrinfo`).

## 22. Reading an SQLite database — open

fail2ban keeps its bans in `/var/lib/fail2ban/fail2ban.sqlite3` (the
`bans` table: jail, address, time, bantime). pat's standard library
reads no SQLite file, so the agent asks `fail2ban-client` instead:
`status` for the jails, `get JAIL banip --with-time` for each jail's
bans and their ends, `status JAIL` and `get JAIL bantime` where that
fails (src/logagent.pat, `f2b_import`, `# pat gap 22`). It needs
fail2ban running; its database alone, fail2ban stopped, is not read.
Wanted: a read-only SQLite reader (Python's `sqlite3`: `connect`,
`execute`, rows as tuples).

## 23. A file's owner (uid, gid) — open

std.fs's `stat` gives a file's kind, size and times, no owner. The root
agent searches the fixed directories only, never `PATH` (src/ctx.pat,
`new_ctx`): without the owner a `PATH` directory cannot be vetted as
root's own, and one another user can write to would let that user plant
a program the agent would run as root. Wanted: `stat(path).uid` and
`.gid` (Python's `st_uid`, `st_gid`).
