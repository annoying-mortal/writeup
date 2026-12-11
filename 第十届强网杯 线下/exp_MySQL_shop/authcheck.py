#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一次只做两件事的上台小工具（5 秒级）：
  1) 用给定账号口令尝试 9090 控制台登录（GET 取 csrf cookie -> POST）
  2) 用同一账号口令尝试 XMPP SASL PLAIN（自动 STARTTLS），看是否 <success>

用途：验证演示机口令是否真的被改。XMPP 侧结果无歧义（Openfire 回自闭合
<success xmlns=.../>）；控制台侧 200 可能是口令错，也可能被 LoginLimitManager
限流，所以不要只看控制台结果。

用法:
    python3 authcheck.py                       # 192.168.247.128 admin Admin@123
    python3 authcheck.py 192.168.247.128 --domain 192.168.247.128
    python3 authcheck.py 192.168.11.132 --user admin --pass Admin@123   # 测试机自检
"""

import argparse
import base64
import re
import socket
import ssl
import sys
import time
import urllib.parse


def recv_until(s, markers, timeout=4.0, max_bytes=65536):
    """读到任一 bytes marker 出现、EOF 或超时。返回 (data, hit_marker)。"""
    if isinstance(markers, bytes):
        markers = (markers,)
    buf = b""
    end = time.time() + timeout
    while len(buf) < max_bytes and time.time() < end:
        try:
            s.settimeout(max(0.05, end - time.time()))
            ch = s.recv(8192)
        except socket.timeout:
            break
        except Exception:
            break
        if not ch:
            break
        buf += ch
        for m in markers:
            if m in buf:
                return buf, m
    return buf, None


def read_all(s, timeout=4.0, max_bytes=65536):
    buf = b""
    end = time.time() + timeout
    while len(buf) < max_bytes and time.time() < end:
        try:
            s.settimeout(max(0.05, end - time.time()))
            ch = s.recv(8192)
        except socket.timeout:
            break
        except Exception:
            break
        if not ch:
            break
        buf += ch
    return buf


def tls(s, host):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(s, server_hostname=host)


def console_check(host, port, user, pwd):
    print("[console] GET http://%s:%d/login.jsp" % (host, port))
    try:
        s = socket.create_connection((host, port), 2.5)
        s.sendall(("GET /login.jsp HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n"
                   % (host, port)).encode())
        data = read_all(s, 3.0)
        s.close()
    except Exception as e:
        print("[console] GET failed: %r" % (e,))
        return
    csrf = None
    for line in data.decode("latin-1", "replace").splitlines():
        if line.lower().startswith("set-cookie:"):
            m = re.search(r"(?i)\bcsrf=([^;]+)", line)
            if m:
                csrf = m.group(1)
    print("[console] csrf cookie: %r" % csrf)
    if not csrf:
        csrf = "none"
    body = "username=%s&password=%s&login=true&csrf=%s" % (
        urllib.parse.quote(user), urllib.parse.quote(pwd), urllib.parse.quote(csrf))
    try:
        s = socket.create_connection((host, port), 2.5)
        s.sendall(("POST /login.jsp HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n"
                   "Content-Type: application/x-www-form-urlencoded\r\n"
                   "Cookie: csrf=%s\r\nContent-Length: %d\r\n\r\n%s"
                   % (host, port, csrf, len(body), body)).encode())
        data = read_all(s, 4.0)
        s.close()
    except Exception as e:
        print("[console] POST failed: %r" % (e,))
        return
    txt = data.decode("utf-8", "replace")
    status = txt.split("\r\n")[0] if txt else "?"
    loc = next((l for l in txt.splitlines() if l.lower().startswith("location:")), "")
    print("[console] POST -> %s | %s" % (status, loc))
    if status.startswith("HTTP") and " 302" in status and "login.jsp" not in loc:
        print("[console] VERDICT: LOGIN OK (302 -> %s)" % loc.strip())
    else:
        print("[console] VERDICT: login page returned (口令错 或 被限流)，需看 XMPP 结果")
        snippet = re.sub(r"\s+", " ", txt[-800:])
        print("[console] tail: %s" % snippet[:500])


def xmpp_check(host, port, domain, user, pwd):
    print("[xmpp] connect %s:%d domain=%s" % (host, port, domain))
    try:
        s = socket.create_connection((host, port), 2.5)
        s.sendall(("<?xml version='1.0'?><stream:stream to='%s' xmlns='jabber:client' "
                   "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>" % domain).encode())
        feats, _ = recv_until(s, (b"</stream:features>", b"<stream:error"), 3.0)
        if b"<stream:error" in feats:
            print("[xmpp] stream error: %r" % feats[:300])
        if b"urn:ietf:params:xml:ns:xmpp-tls" in feats:
            s.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
            r, _ = recv_until(s, (b"proceed", b"<failure"), 2.5)
            if b"proceed" not in r:
                print("[xmpp] starttls refused: %r" % r[:200])
                return
            s = tls(s, host)
            s.sendall(("<?xml version='1.0'?><stream:stream to='%s' xmlns='jabber:client' "
                       "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>" % domain).encode())
            recv_until(s, (b"</stream:features>",), 3.0)
        auth = base64.b64encode(("\x00%s\x00%s" % (user, pwd)).encode()).decode()
        s.sendall(("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>%s</auth>"
                   % auth).encode())
        r, hit = recv_until(s, (b"<success", b"</failure>"), 4.0)
        s.close()
    except Exception as e:
        print("[xmpp] error: %r" % (e,))
        return
    ok = b"<success" in r
    print("[xmpp] raw: %r" % r[:300])
    print("[xmpp] VERDICT: %s" % ("SASL OK —— 口令未被修改！" if ok else "SASL 失败 —— 口令已改"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default="192.168.247.128")
    ap.add_argument("--domain", default=None)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--pass", dest="password", default="Admin@123")
    args = ap.parse_args()
    domain = args.domain or args.target
    console_check(args.target, 9090, args.user, args.password)
    xmpp_check(args.target, 5222, domain, args.user, args.password)


if __name__ == "__main__":
    main()
