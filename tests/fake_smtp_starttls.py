"""A fake SMTP server with STARTTLS and AUTH LOGIN, as Microsoft 365's
port 587 behaves, for tests/test_net.pat: one session, its transcript
written to a file. Usage: fake_smtp_starttls.py CERT KEY PORTFILE LOG"""

import base64
import socket
import ssl
import sys

cert, key, portfile, log = sys.argv[1:5]
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(1)
with open(portfile + ".tmp", "w") as f:
    f.write(str(srv.getsockname()[1]))
import os
os.rename(portfile + ".tmp", portfile)
srv.settimeout(30)
conn, _ = srv.accept()
conn.settimeout(30)
out = []
f = conn.makefile("rwb")


def send(line):
    f.write(line.encode() + b"\r\n")
    f.flush()


def recv():
    line = f.readline().decode().rstrip("\r\n")
    out.append(line)
    return line


send("220 fake.example.org ESMTP")
tls = False
while True:
    line = recv()
    cmd = line.upper()
    if cmd.startswith("EHLO"):
        if tls:
            send("250-fake.example.org")
            send("250 AUTH LOGIN XOAUTH2")
        else:
            send("250-fake.example.org")
            send("250 STARTTLS")
    elif cmd == "STARTTLS":
        send("220 2.0.0 SMTP server ready")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        f.close()
        conn = ctx.wrap_socket(conn, server_side=True)
        f = conn.makefile("rwb")
        tls = True
        out.append("<tls>")
    elif cmd.startswith("AUTH LOGIN"):
        if not tls:
            send("530 must issue STARTTLS first")
            continue
        parts = line.split(" ")
        if len(parts) > 2:
            user = base64.b64decode(parts[2]).decode()
        else:
            send("334 VXNlcm5hbWU6")
            user = base64.b64decode(recv()).decode()
        send("334 UGFzc3dvcmQ6")
        pw = base64.b64decode(recv()).decode()
        out.append(f"<login {user} {pw}>")
        send("235 2.7.0 Authentication successful")
    elif cmd.startswith("MAIL FROM") or cmd.startswith("RCPT TO"):
        send("250 OK")
    elif cmd == "DATA":
        send("354 go ahead")
        while recv() != ".":
            pass
        send("250 2.0.0 queued")
    elif cmd == "QUIT" or line == "":
        send("221 bye")
        break
    else:
        send("502 unknown")
with open(log, "w") as g:
    g.write("\n".join(out) + "\n")
