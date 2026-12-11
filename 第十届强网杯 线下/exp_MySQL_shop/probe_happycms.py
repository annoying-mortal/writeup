#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
happycms 上台环境核对脚本（不扫端口、不扫目录）

前提（赛题给定）：演示机与下发测试机除口令外完全一致。所以本脚本不猜目录、
不扫端口，只按源码已知的固定面核对“演示机是否仍是 stock、口令是否已改”，
并在 exp 前后各跑一次用于确认首页是否被篡改。

用法:
    python3 probe_happycms.py                 # 默认 192.168.247.128，全量核对（约 60-90s）
    python3 probe_happycms.py --home          # 只取首页（exp 前后用），秒级
    python3 probe_happycms.py --no-register   # 不做 XMPP 带内注册
    python3 probe_happycms.py --no-admin-try  # 不试 admin/Admin@123（默认会试一次）
    python3 probe_happycms.py --timeout 120   # 总预算

核对项（全部来自源码/web.xml/测试机基线）:
  1. 连通性: ping + 9090 三次连接 RTT + ARP MAC
  2. 首页: GET / 与 /index.html，字节长度/sha1，是否仍为 115B meta-refresh 跳 index.jsp；
     扫描 "Hacked" 字符串（exp 后自检）
  3. /login.jsp: 未授权 200、版本号、CSRF cookie 行为、标题
  4. 未授权 servlet（web.xml 唯一三个）: /user/vcard/photo/、/geticon、/getFavicon
     中实际可用的两个的响应头/内容（PHOTO 的 content-type 反射点）
  5. XMPP 5222: stream features（from=xmpp.domain?）、SASL 机制、STARTTLS、XEP-0077 注册；
     注册临时用户 → PLAIN 认证 → bind → jabber:iq:version / disco#info / disco#items
     （拿到演示机 Openfire 版本与组件列表，验证与测试机 5.1.2 一致）
  6. BOSH 7070: 未授权建 session（sid）
  7. 5269 s2s: stream 头指纹
  8. 口令核对: 9090 控制台 admin/Admin@123 一次；XMPP admin/Admin@123 一次
     （预期都失败 = 演示机已改密；若成功，直接放弃本次攻击思路并立刻利用）
  9. 汇总 KEY 行 + 与测试机基线比对结论

输出: <脚本目录>/probe_happycms_<时间戳>.log（逐行 flush，ctrl-c 也有数据），
      首页原文另存为同名 .home.html 便于 diff。
"""

import argparse
import base64
import hashlib
import os
import platform
import random
import re
import socket
import ssl
import string
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

T0 = time.time()
WRITE_LOCK = threading.Lock()
LOG_FH = None

# 测试机（192.168.11.132 twin）基线，演示机应一致
TWIN_VERSION = "5.1.2"
TWIN_XMPP_DOMAIN = "192.168.247.128"
TWIN_HOME_LEN = 115          # <html>...<meta http-equiv=refresh content="0;URL=index.jsp">...
TWIN_HOME_MARK = b"URL=index.jsp"


def log(msg=""):
    t = time.time() - T0
    blob = "\n".join("[%7.2f] %s" % (t, line) for line in str(msg).splitlines() or [""])
    with WRITE_LOCK:
        try:
            print(blob, flush=True)
        except Exception:
            pass
        if LOG_FH is not None:
            try:
                LOG_FH.write(blob + "\n")
                LOG_FH.flush()
            except Exception:
                pass


def run_cmd(cmd, timeout=4):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, shell=isinstance(cmd, str))
        return p.stdout.decode("utf-8", "replace")
    except Exception as e:
        return "<cmd failed: %r>" % (e,)


def sanitize(b, limit=600):
    if b is None:
        return "<none>"
    if isinstance(b, str):
        b = b.encode("utf-8", "replace")
    s = b[:limit].decode("utf-8", "replace").replace("\r", "\\r").replace("\n", "\\n")
    return re.sub(r"\x1b\[[0-9;]*m", "", s)


# ---------------------------------------------------------------- 连通性
def probe_local_env(target):
    log("=" * 78)
    log("== 连通性 ==")
    log("platform: %s / python %s" % (platform.platform(), sys.version.split()[0]))
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        s.connect((target, 9090))
        log("source ip -> %s: %s" % (target, s.getsockname()[0]))
        s.close()
    except Exception as e:
        log("source ip probe failed: %r" % (e,))

    if os.name == "nt":
        ping_out = run_cmd(["ping", "-n", "2", "-w", "1000", target], timeout=6)
    else:
        ping_out = run_cmd(["ping", "-c", "2", "-W", "1", target], timeout=6)
    for line in ping_out.splitlines()[:6]:
        log("  " + line)
    m = re.search(r"ttl[= ](\d+)", ping_out, re.I)
    if m:
        log("KEY ping_ttl=%s" % m.group(1))

    rtts = []
    for _ in range(3):
        try:
            t = time.time()
            socket.create_connection((target, 9090), 1.5).close()
            rtts.append("%.1fms" % ((time.time() - t) * 1000))
        except Exception:
            rtts.append("FAIL")
    log("KEY tcp9090_rtt=%s" % ",".join(rtts))
    if "FAIL" not in rtts:
        log("KEY tcp9090_reachable=yes")

    try:
        out = run_cmd(["arp", "-a"] if os.name == "nt" else ["ip", "neigh"])
        for line in out.splitlines():
            if target in line:
                log("neigh: " + line.strip())
                m2 = re.search(r"lladdr ([0-9a-f:]+)", line) or (
                    re.match(r"\s*\S+\s+([0-9a-f-]{17})", line))
                if m2:
                    log("KEY target_mac=%s" % m2.group(1))
    except Exception:
        pass


# ---------------------------------------------------------------- HTTP 小工具
def http_req(host, port, path, method="GET", body=None, extra_headers=None,
             tls=False, timeout=2.5, read_limit=65536):
    res = {"path": path, "status": None, "headers": [], "body": b"", "err": None, "tls_info": None}
    try:
        t = time.time()
        s = socket.create_connection((host, port), timeout=timeout)
        res["connect_ms"] = (time.time() - t) * 1000.0
        s.settimeout(timeout)
        if tls:
            res["tls_info"] = tls_and_cert(s, host, timeout)
        lines = ["%s %s HTTP/1.1" % (method, path), "Host: %s:%d" % (host, port)]
        hdrs = {"User-Agent": "Mozilla/5.0 (probe)", "Accept": "*/*", "Connection": "close"}
        if extra_headers:
            hdrs.update(extra_headers)
        if body is not None:
            hdrs["Content-Length"] = str(len(body))
            hdrs.setdefault("Content-Type", "text/xml")
        lines += ["%s: %s" % (k, v) for k, v in hdrs.items()]
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode()
        if body:
            raw += body if isinstance(body, bytes) else body.encode()
        s.sendall(raw)
        data = b""
        while len(data) < read_limit:
            try:
                chunk = s.recv(8192)
            except socket.timeout:
                break
            except Exception:
                break
            if not chunk:
                break
            data += chunk
        s.close()
        head, _, payload = data.partition(b"\r\n\r\n")
        hlines = head.split(b"\r\n")
        res["status"] = int(hlines[0].split()[1]) if len(hlines[0].split()) > 1 else -1
        res["headers"] = [h.decode("latin-1", "replace") for h in hlines[1:]]
        res["body"] = payload
    except Exception as e:
        res["err"] = repr(e)
    return res


def header(res, name):
    name = name.lower() + ":"
    for h in res.get("headers", []):
        if h.lower().startswith(name):
            return h.split(":", 1)[1].strip()
    return None


def show(res, note=""):
    if res.get("err"):
        log("  %-46s ERR %s" % (res["path"], res["err"]))
        return
    hs = []
    for k in ("Server", "Content-Type", "Location", "Set-Cookie", "Content-Length"):
        v = header(res, k)
        if v:
            if k == "Set-Cookie":
                v = re.sub(r"(?i)(jsessionid|csrf)=[^;]*", r"\1=<...>", v)
            hs.append("%s=%s" % (k, v))
    b = res.get("body") or b""
    log("  %-46s %s %6dB %s" % (res["path"], res["status"], len(b), " ".join(hs)))
    if b:
        log("      body sha1=%s %s" % (hashlib.sha1(b).hexdigest()[:12], sanitize(b, 400)))


def tls_and_cert(s, host, timeout=3.0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    s = ctx.wrap_socket(s, server_hostname=host)
    der = s.getpeercert(binary_form=True)
    info = []
    if der:
        info.append("cert_sha256=%s" % hashlib.sha256(der).hexdigest()[:16])
        try:
            fd, path = tempfile.mkstemp(suffix=".pem")
            with os.fdopen(fd, "w") as f:
                f.write(ssl.DER_cert_to_pEM_cert(der))
            d = ssl._ssl._test_decode_cert(path)
            os.unlink(path)
            info.append("subject=%r" % (dict(x[0] for x in d.get("subject", [])),))
            info.append("notAfter=%s" % d.get("notAfter"))
        except Exception as e:
            info.append("decode: %r" % (e,))
    return s, " | ".join(info)


# ---------------------------------------------------------------- 首页（核心）
def probe_home(host, port=9090, save=None):
    log("=" * 78)
    log("== 首页（篡改目标）http://%s:%d/ ==" % (host, port))
    r = http_req(host, port, "/")
    show(r)
    body = r.get("body") or b""
    ok = False
    if body:
        sha = hashlib.sha1(body).hexdigest()
        log("KEY home_status=%s len=%d sha1=%s" % (r.get("status"), len(body), sha))
        if save:
            try:
                with open(save, "wb") as f:
                    f.write(body)
                log("  saved -> %s" % save)
            except Exception as e:
                log("  save failed: %r" % (e,))
        same = (len(body) == TWIN_HOME_LEN and TWIN_HOME_MARK in body)
        log("KEY home_matches_twin=%s (期望 len=%d 且含 %r)"
            % ("yes" if same else "no", TWIN_HOME_LEN, TWIN_HOME_MARK.decode()))
        hacked = b"hacked" in body.lower()
        log("KEY home_hacked_marker=%s" % ("YES" if hacked else "no"))
        ok = hacked
    # /index.html 应与 / 同源
    r2 = http_req(host, port, "/index.html")
    if body and (r2.get("body") or b"") == body:
        log("KEY index_html_same_as_root=yes (served from plugins/admin/webapp/index.html)")
    else:
        show(r2)
    return ok


# ---------------------------------------------------------------- 9090 固定面
def probe_console(host, port=9090):
    log("=" * 78)
    log("== 9090 admin console（源码已知未授权面）==")
    r = http_req(host, port, "/login.jsp")
    show(r)
    txt = (r.get("body") or b"").decode("utf-8", "replace")
    vers = sorted(set(re.findall(r"\b\d+\.\d+\.\d+\b", txt)))
    if vers:
        log("KEY login_page_versions=%s" % vers)
        log("KEY version_matches_twin=%s" % ("yes" if TWIN_VERSION in vers else "no"))
    m = re.search(r"<title>([^<]*)</title>", txt, re.I)
    if m:
        log("KEY login_page_title=%s" % m.group(1).strip())
    if r.get("status") == 200:
        log("KEY login_jsp_unauth=200")

    # 唯一 pre-auth servlet：vCard PHOTO（可控 Content-Type 的反射点）
    r = http_req(host, port, "/user/vcard/photo/?username=admin")
    show(r)
    log("KEY vcard_photo_email=admin status=%s ct=%s" % (r.get("status"), header(r, "Content-Type")))
    # geticon：插件图标（需插件存在，插件名来自源码已知的官方插件）
    r = http_req(host, port, "/geticon?plugin=admin")
    show(r)
    log("KEY geticon_admin status=%s ct=%s" % (r.get("status"), header(r, "Content-Type")))

    # 鉴权边界（预期 302 → login.jsp）
    r = http_req(host, port, "/plugins/admin/index.html")
    log("  /plugins/admin/index.html -> %s loc=%s (预期 302 login)" % (r.get("status"), header(r, "Location")))
    r = http_req(host, port, "/dwr/index.html")
    log("  /dwr/index.html -> %s loc=%s (预期 302 login)" % (r.get("status"), header(r, "Location")))


# ---------------------------------------------------------------- XMPP
STREAM_HDR = ("<?xml version='1.0'?><stream:stream to='%s' xmlns='jabber:client' "
              "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")


def recv_until(s, marker, timeout=3.0, max_bytes=131072):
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
        if marker in buf:
            break
    return buf


def parse_feats(d):
    s = d.decode("utf-8", "replace")
    o = {"mechanisms": re.findall(r"<mechanism>([^<]+)</mechanism>", s),
         "starttls": "urn:ietf:params:xml:ns:xmpp-tls" in s,
         "register": ("http://jabber.org/features/iq-register" in s or "jabber:iq:register" in s)}
    m = re.search(r"<stream:stream[^>]*from=['\"]([^'\"]+)", s)
    if m:
        o["from"] = m.group(1)
    m = re.search(r"<stream:stream[^>]*id=['\"]([^'\"]+)", s)
    if m:
        o["id"] = m.group(1)
    return o


def xmpp_probe(host, port, domain, do_register=True, timeout=3.0):
    log("=" * 78)
    log("== XMPP c2s %s:%d ==" % (host, port))
    s = None
    try:
        s = socket.create_connection((host, port), 2.0)
        s.settimeout(timeout)
        s.sendall((STREAM_HDR % domain).encode())
        feats = recv_until(s, b"</stream:features>", timeout)
        log("features: %s" % sanitize(feats, 900))
        f = parse_feats(feats)
        log("KEY xmpp_stream_from=%s (期望 %s) match=%s"
            % (f.get("from"), TWIN_XMPP_DOMAIN, "yes" if f.get("from") == TWIN_XMPP_DOMAIN else "no"))
        log("KEY xmpp_mechanisms=%s starttls=%s register=%s"
            % (",".join(f["mechanisms"]), f["starttls"], f["register"]))

        user = pwd = None
        if do_register and f["register"]:
            user = "qwbprobe" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(6))
            pwd = "Pw" + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(10))
            s.sendall(("<iq type='set' id='reg1'><query xmlns='jabber:iq:register'>"
                       "<username>%s</username><password>%s</password></query></iq>"
                       % (user, pwd)).encode())
            r = recv_until(s, b"</iq>", timeout)
            log("register: %s" % sanitize(r, 300))
            ok = b"type='result'" in r or b'type="result"' in r
            log("KEY inband_register=%s%s" % ("success" if ok else "failed",
                                              "" if not ok else " user=%s" % user))
            if not ok:
                user = pwd = None

        # STARTTLS（可升就升）
        if f["starttls"]:
            try:
                s.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
                r = recv_until(s, b"</proceed>", 2.5)
                if b"proceed" in r:
                    s = tls_and_cert(s, host)[0]
                    s.settimeout(timeout)
                    log("KEY starttls=proceed")
                    s.sendall((STREAM_HDR % domain).encode())
                    f2 = recv_until(s, b"</stream:features>", timeout)
                    log("post-TLS features: %s" % sanitize(f2, 500))
                    if parse_feats(f2)["mechanisms"]:
                        f["mechanisms"] = parse_feats(f2)["mechanisms"]
            except Exception as e:
                log("KEY starttls_error=%r" % (e,))
                s.close()
                s = socket.create_connection((host, port), 2.0)
                s.settimeout(timeout)
                s.sendall((STREAM_HDR % domain).encode())
                recv_until(s, b"</stream:features>", timeout)

        if not user:
            log("KEY xmpp_auth=skipped (未注册到账号，不做失败尝试)")
            return f
        auth = base64.b64encode(("\x00%s\x00%s" % (user, pwd)).encode()).decode()
        s.sendall(("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>%s</auth>"
                   % auth).encode())
        r = recv_until(s, b"</failure>", timeout)
        # Openfire 发送自闭合 <success xmlns=.../>，不能只等 </success>
        ok = b"<success" in r
        log("KEY xmpp_plain_auth=%s" % ("success" if ok else "failed: %s" % sanitize(r, 200)))
        if not ok:
            return f
        s.sendall((STREAM_HDR % domain).encode())
        recv_until(s, b"</stream:features>", timeout)
        s.sendall(b"<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>probe</resource></bind></iq>")
        log("bind: %s" % sanitize(recv_until(s, b"</iq>", timeout), 300))
        rej = ("<iq type='get' id='%s' to='%s'>%s</iq>")
        s.sendall((rej % ("v1", domain, "<query xmlns='jabber:iq:version'/>")).encode())
        r = recv_until(s, b"</iq>", timeout)
        log("version: %s" % sanitize(r, 400))
        m = re.search(r"<version>([^<]+)</version>", r.decode("utf-8", "replace"))
        if m:
            log("KEY openfire_version=%s match_twin=%s"
                % (m.group(1), "yes" if m.group(1).startswith(TWIN_VERSION) else "no"))
        s.sendall((rej % ("d1", domain, "<query xmlns='http://jabber.org/protocol/disco#info'/>")).encode())
        r = recv_until(s, b"</iq>", timeout)
        log("disco#info: %s" % sanitize(r, 800))
        s.sendall((rej % ("d2", domain, "<query xmlns='http://jabber.org/protocol/disco#items'/>")).encode())
        r = recv_until(s, b"</iq>", timeout)
        log("disco#items: %s" % sanitize(r, 800))
        try:
            s.sendall(b"</stream:stream>")
        except Exception:
            pass
    except Exception as e:
        log("xmpp error: %r" % (e,))
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


# ---------------------------------------------------------------- BOSH / s2s
def probe_bosh(host, domain):
    log("=" * 78)
    log("== BOSH 7070 ==")
    body = ("<body rid='1' to='%s' xml:lang='en' xmlns='http://jabber.org/protocol/httpbind' wait='10'/>"
            % domain).encode()
    r = http_req(host, 7070, "/http-bind/", method="POST", body=body,
                 extra_headers={"Content-Type": "text/xml; charset=utf-8"}, timeout=5.0)
    show(r)
    txt = (r.get("body") or b"").decode("utf-8", "replace")
    m = re.search(r"sid=['\"]([^'\"]+)", txt)
    if m:
        log("KEY bosh_sid_unauth=%s" % m.group(1))
    if "urn:ietf:params:xml:ns:xmpp-sasl" in txt:
        log("KEY bosh_sasl_offered=yes")


def probe_s2s(host, domain):
    log("=" * 78)
    log("== s2s 5269 ==")
    try:
        s = socket.create_connection((host, 5269), 2.0)
        s.settimeout(2.0)
        s.sendall(("<?xml version='1.0'?><stream:stream xmlns='jabber:server' "
                   "xmlns:db='jabber:server:dialback' to='%s' from='probe.invalid' version='1.0'>"
                   % domain).encode())
        d = recv_until(s, b"</stream:features>", 2.0)
        s.close()
        log("banner: %s" % sanitize(d, 500))
        if b"<stream:stream" in d:
            log("KEY s2s_speaks_xmpp=yes")
    except Exception as e:
        log("s2s error: %r" % (e,))


# ---------------------------------------------------------------- 口令核对
def console_login_test(host, port=9090, user="admin", pwd="Admin@123"):
    log("=" * 78)
    log("== 控制台口令核对（1 次）: %s/%s ==" % (user, pwd))
    try:
        s = socket.create_connection((host, port), 3.0)
        s.settimeout(3.0)
        s.sendall(("GET /login.jsp HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n"
                   % (host, port)).encode())
        data = b""
        while True:
            try:
                ch = s.recv(8192)
            except socket.timeout:
                break
            if not ch:
                break
            data += ch
        s.close()
        txt = data.decode("latin-1", "replace")
        csrf = None
        for line in txt.splitlines():
            if line.lower().startswith("set-cookie:") and "csrf=" in line.lower():
                m = re.search(r"(?i)csrf=([^;]+)", line)
                csrf = m.group(1) if m else None
        log("  GET /login.jsp csrf=%s" % csrf)
        body = "username=%s&password=%s&login=true&csrf=%s" % (
            urllib.parse.quote(user), urllib.parse.quote(pwd), urllib.parse.quote(csrf or "x"))
        s = socket.create_connection((host, port), 3.0)
        s.settimeout(3.0)
        s.sendall(("POST /login.jsp HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n"
                   "Content-Type: application/x-www-form-urlencoded\r\nCookie: csrf=%s\r\n"
                   "Content-Length: %d\r\n\r\n%s"
                   % (host, port, csrf or "x", len(body), body)).encode())
        data = b""
        while True:
            try:
                ch = s.recv(8192)
            except socket.timeout:
                break
            if not ch:
                break
            data += ch
        s.close()
        txt = data.decode("utf-8", "replace")
        status = txt.split("\r\n")[0]
        loc = next((l for l in txt.splitlines() if l.lower().startswith("location:")), "")
        log("  POST -> %s %s" % (status, loc))
        worked = ("302" in status and "/login.jsp" not in loc and loc != "")
        log("KEY console_admin_creds=%s" % ("WORKED!! 演示机仍是测试口令，直接用" if worked else "rejected (符合预期：已改密)"))
        return worked
    except Exception as e:
        log("  login test error: %r" % (e,))
        return False


def xmpp_admin_test(host, domain, user="admin", pwd="Admin@123"):
    log("=" * 78)
    log("== XMPP 口令核对（1 次）: %s/%s ==" % (user, pwd))
    try:
        s = socket.create_connection((host, 5222), 2.0)
        s.settimeout(3.0)
        s.sendall((STREAM_HDR % domain).encode())
        feats = recv_until(s, b"</stream:features>", 2.5)
        if b"urn:ietf:params:xml:ns:xmpp-tls" in feats:
            try:
                s.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
                if b"proceed" in recv_until(s, b"</proceed>", 2.0):
                    s = tls_and_cert(s, host)[0]
                    s.settimeout(3.0)
                    s.sendall((STREAM_HDR % domain).encode())
                    recv_until(s, b"</stream:features>", 2.5)
            except Exception as e:
                log("  starttls: %r" % (e,))
        auth = base64.b64encode(("\x00%s\x00%s" % (user, pwd)).encode()).decode()
        s.sendall(("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>%s</auth>"
                   % auth).encode())
        r = recv_until(s, b"</failure>", 3.0)
        s.close()
        ok = b"<success" in r
        log("KEY xmpp_admin_creds=%s resp=%s" % ("WORKED!!" if ok else "rejected (符合预期)", sanitize(r, 200)))
        return ok
    except Exception as e:
        log("  xmpp admin test error: %r" % (e,))
        return False


# ---------------------------------------------------------------- main
def main():
    global LOG_FH
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default="192.168.247.128")
    ap.add_argument("--home", action="store_true", help="只查首页（exp 前后用）")
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--no-register", action="store_true")
    ap.add_argument("--no-admin-try", action="store_true")
    ap.add_argument("--log", default=None)
    args = ap.parse_args()

    target = args.target
    domain = target  # 测试机 DB 中 xmpp.domain = 192.168.247.128

    if args.log:
        logpath = args.log
    else:
        base = os.path.dirname(os.path.abspath(__file__))
        logpath = os.path.join(base, "probe_happycms_%s.log" % time.strftime("%Y%m%d_%H%M%S"))
    LOG_FH = open(logpath, "w", encoding="utf-8", errors="replace")
    log("happycms probe target=%s budget=%ss log=%s" % (target, args.timeout, logpath))

    try:
        if args.home:
            probe_home(target, 9090,
                       save=os.path.splitext(logpath)[0] + ".home.html")
            log("KEY summary_elapsed=%.1fs" % (time.time() - T0))
            return

        probe_local_env(target)
        probe_home(target, 9090, save=os.path.splitext(logpath)[0] + ".home.html")
        probe_console(target, 9090)
        probe_bosh(target, domain)
        xmpp_probe(target, 5222, domain, do_register=not args.no_register)
        probe_s2s(target, domain)

        # 口令核对放最后，避免失败计数影响其他探测
        if not args.no_admin_try:
            console_login_test(target, 9090)
            xmpp_admin_test(target, domain)

        log("=" * 78)
        log("== 汇总 ==")
        log("KEY summary_target=%s elapsed=%.1fs log=%s" % (target, time.time() - T0, logpath))
        log("probe done")
    except KeyboardInterrupt:
        log("interrupted")
    except Exception as e:
        import traceback
        log("FATAL: %r" % (e,))
        log(traceback.format_exc())
    finally:
        try:
            LOG_FH.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
