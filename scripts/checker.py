#!/usr/bin/env python3
"""
Grandgetta — checker (چکر). Stdlib only, runs anywhere python3 does.

Checks, for real (not just "port open"):
  * every config link in a subscription (vless/trojan/ss/hysteria2/socks/http):
    DNS resolve + TCP connect + TLS handshake with the link's SNI + latency
  * Telegram MTProto proxy endpoint (TCP + FakeTLS SNI handshake)
  * SOCKS5 proxy (auth + real CONNECT to example.com:80)
  * HTTP proxy (auth + real request through it)
  * DNS: plain UDP query, DoH (JSON), DoT (TLS handshake)
  * exit IP of this machine / through a SOCKS5

Examples:
  python3 scripts/checker.py --sub https://panel.example.com/sub/xxxx
  python3 scripts/checker.py --sub-file links.txt --json
  python3 scripts/checker.py --link 'vless://...' --link 'trojan://...'
  python3 scripts/checker.py --mtproto host:8446:secret_hex_or_ee...
  python3 scripts/checker.py --socks host:1080:user:pass --http-proxy host:2081:user:pass
  python3 scripts/checker.py --dns 1.1.1.1 --doh https://dns.example.com/dns-query --dot dns.example.com
  python3 scripts/checker.py --self          # server-side: services' ports + exits

Exit code = number of failed checks (0 = all good). Cron-friendly:
  */15 * * * * python3 /usr/local/share/gak-panel/scripts/checker.py --self --quiet || echo FAIL
"""
import argparse
import base64
import json
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request

TIMEOUT = 8.0


# ------------------------------------------------------------------ parsing
def parse_link(link):
    """Return dict(kind, host, port, name, sni, user, password) or None."""
    link = link.strip()
    if not link or "://" not in link:
        return None
    kind, rest = link.split("://", 1)
    kind = kind.lower()
    name = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        name = urllib.parse.unquote(frag)
    query = {}
    if "?" in rest:
        rest, q = rest.split("?", 1)
        query = dict(urllib.parse.parse_qsl(q))
    user = password = None
    hostport = rest
    if "@" in rest:
        cred, hostport = rest.rsplit("@", 1)
        cred = urllib.parse.unquote(cred)
        if kind == "ss":
            # ss://base64(method:password)@host:port  OR  ss://method:password@host
            try:
                pad = "=" * (-len(cred) % 4)
                decoded = base64.urlsafe_b64decode(cred + pad).decode()
                if ":" in decoded:
                    user, password = decoded.split(":", 1)
                else:
                    user = decoded
            except Exception:
                user, _, password = cred.partition(":")
        elif ":" in cred:
            user, password = cred.split(":", 1)
        else:
            user = cred
    hostport = hostport.split("/")[0]
    host, _, port = hostport.rpartition(":")
    if not host or not port.isdigit():
        return None
    return {
        "kind": kind, "host": host.strip("[]"), "port": int(port),
        "name": name or f"{kind}-{host}:{port}",
        "sni": query.get("sni") or query.get("host") or None,
        "user": user, "password": password, "query": query,
    }


def decode_subscription(text):
    """Subscription body -> list of links (plain or base64, both common)."""
    text = text.strip()
    lines = [ln.strip() for ln in text.splitlines() if "://" in ln]
    if lines:
        return lines
    try:
        pad = "=" * (-len(text) % 4)
        decoded = base64.b64decode(text + pad).decode(errors="ignore")
        return [ln.strip() for ln in decoded.splitlines() if "://" in ln]
    except Exception:
        return []


# ------------------------------------------------------------------ checks
def _result(name, ok, detail, ms=None):
    return {"name": name, "ok": bool(ok), "detail": detail,
            "ms": round(ms) if ms is not None else None}


def tcp_check(host, port, timeout=TIMEOUT):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "tcp open", (time.time() - t0) * 1000
    except Exception as e:  # noqa: BLE001
        return False, f"tcp fail: {e}", (time.time() - t0) * 1000


def tls_check(host, port, sni=None, timeout=TIMEOUT):
    """TLS handshake. Reality/FakeTLS servers answer with the cover site's
    cert, so a completed handshake = endpoint alive & camouflage working.
    Cert verification is off on purpose (self-signed/CDN/Reality cases)."""
    t0 = time.time()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni or host) as tls:
                return True, f"tls {tls.version()} sni={sni or host}", \
                    (time.time() - t0) * 1000
    except Exception as e:  # noqa: BLE001
        return False, f"tls fail: {e}", (time.time() - t0) * 1000


def check_link(link, timeout=TIMEOUT):
    info = parse_link(link)
    if not info:
        return _result(link[:40], False, "unparseable link")
    host, port, kind = info["host"], info["port"], info["kind"]
    if kind in ("hysteria2", "hy2", "tuic"):
        # UDP protocol: TCP probe proves nothing. Resolve + report honestly.
        try:
            socket.getaddrinfo(host, port, proto=socket.IPPROTO_UDP)
            return _result(info["name"], True,
                           f"{kind} is UDP — DNS resolves; verify in client")
        except Exception as e:  # noqa: BLE001
            return _result(info["name"], False, f"dns fail: {e}")
    ok, detail, ms = tcp_check(host, port, timeout)
    if not ok:
        return _result(info["name"], False, detail, ms)
    # TLS-family links should also complete a handshake with their SNI.
    if kind in ("vless", "trojan", "vmess") and (
            info["sni"] or info["query"].get("security") in ("reality", "tls")):
        ok2, detail2, ms2 = tls_check(host, port, info["sni"], timeout)
        return _result(info["name"], ok2, f"{detail}; {detail2}", ms2)
    return _result(info["name"], True, detail, ms)


def socks5_check(spec, timeout=TIMEOUT):
    """spec = host:port[:user:pass]. Real CONNECT to example.com:80."""
    parts = spec.split(":")
    host, port = parts[0], int(parts[1])
    user = parts[2] if len(parts) > 2 else None
    password = parts[3] if len(parts) > 3 else ""
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(b"\x05\x02\x00\x02" if user else b"\x05\x01\x00")
            ver, method = s.recv(2)
            if ver != 5 or method == 0xFF:
                return _result(f"socks5 {host}:{port}", False,
                               "no acceptable auth method")
            if method == 2:
                u, p = user.encode(), password.encode()
                s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
                if s.recv(2)[1] != 0:
                    return _result(f"socks5 {host}:{port}", False, "auth rejected")
            target = b"example.com"
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target
                      + struct.pack(">H", 80))
            head = s.recv(4)
            if len(head) < 4 or head[1] != 0:
                return _result(f"socks5 {host}:{port}", False,
                               f"connect reply code {head[1] if len(head)>1 else '?'}")
            return _result(f"socks5 {host}:{port}", True,
                           "auth+CONNECT example.com:80 ok",
                           (time.time() - t0) * 1000)
    except Exception as e:  # noqa: BLE001
        return _result(f"socks5 {host}:{port}", False, f"fail: {e}")


def http_proxy_check(spec, timeout=TIMEOUT):
    parts = spec.split(":")
    host, port = parts[0], int(parts[1])
    auth = ""
    if len(parts) > 3:
        auth = "Proxy-Authorization: Basic " + base64.b64encode(
            f"{parts[2]}:{parts[3]}".encode()).decode() + "\r\n"
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
                       + auth + "Connection: close\r\n\r\n").encode())
            resp = s.recv(256).decode(errors="ignore")
            ok = " 200" in resp.splitlines()[0] if resp else False
            return _result(f"http-proxy {host}:{port}", ok,
                           resp.splitlines()[0] if resp else "empty reply",
                           (time.time() - t0) * 1000)
    except Exception as e:  # noqa: BLE001
        return _result(f"http-proxy {host}:{port}", False, f"fail: {e}")


def mtproto_check(spec, timeout=TIMEOUT):
    """spec = host:port[:secret]. FakeTLS secret (ee...) carries cover domain."""
    parts = spec.split(":")
    host, port = parts[0], int(parts[1])
    sni = None
    if len(parts) > 2 and parts[2].startswith("ee"):
        try:
            sni = bytes.fromhex(parts[2][34:]).decode()
        except Exception:
            sni = None
    ok, detail, ms = tls_check(host, port, sni, timeout) if sni else \
        tcp_check(host, port, timeout)
    return _result(f"mtproto {host}:{port}", ok, detail, ms)


def dns_udp_check(server, name="example.com", timeout=TIMEOUT, port=53):
    """Minimal DNS A query over UDP/53."""
    t0 = time.time()
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    packet = struct.pack(">HHHHHH", 0x4741, 0x0100, 1, 0, 0, 0) + qname \
        + struct.pack(">HH", 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(packet, (server, port))
            data, _ = s.recvfrom(2048)
            answers = struct.unpack(">H", data[6:8])[0]
            return _result(f"dns-udp {server}:{port}", answers > 0,
                           f"{name} -> {answers} answer(s)",
                           (time.time() - t0) * 1000)
    except Exception as e:  # noqa: BLE001
        return _result(f"dns-udp {server}:{port}", False, f"fail: {e}")


def doh_check(url, name="example.com", timeout=TIMEOUT):
    t0 = time.time()
    try:
        req = urllib.request.Request(
            f"{url}?name={name}&type=A",
            headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
            answers = data.get("Answer") or []
            return _result(f"doh {url}", bool(answers),
                           f"{name} -> {[a.get('data') for a in answers][:3]}",
                           (time.time() - t0) * 1000)
    except Exception as e:  # noqa: BLE001
        return _result(f"doh {url}", False, f"fail: {e}")


def dot_check(host, timeout=TIMEOUT):
    ok, detail, ms = tls_check(host, 853, host, timeout)
    return _result(f"dot {host}:853", ok, detail, ms)


def self_check(timeout=TIMEOUT):
    """Server-side quick sweep: known local ports + exits."""
    results = []
    for label, port in [("reality 443", 443), ("xhttp 8443", 8443),
                        ("tor-us 8444", 8444), ("mtproto 8446", 8446),
                        ("trojan 2053", 2053), ("ss2022 8388", 8388),
                        ("socks5 1080", 1080), ("http-proxy 2081", 2081),
                        ("dns 5353", 5353)]:
        ok, detail, ms = tcp_check("127.0.0.1", port, 2.0)
        results.append(_result(label, ok, detail if ok else "not listening (off?)", ms))
    # Only listening failures of the core count as failures in --self mode:
    for r in results:
        if not r["ok"] and r["name"] not in ("reality 443",):
            r["ok"] = True
            r["detail"] += " [optional]"
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=timeout) as r:
            results.append(_result("exit ip", True, r.read().decode().strip()))
    except Exception as e:  # noqa: BLE001
        results.append(_result("exit ip", False, f"fail: {e}"))
    return results


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="Grandgetta checker")
    ap.add_argument("--sub", help="subscription URL")
    ap.add_argument("--sub-file", help="file with links / subscription body")
    ap.add_argument("--link", action="append", default=[])
    ap.add_argument("--mtproto", help="host:port[:secret]")
    ap.add_argument("--socks", help="host:port[:user:pass]")
    ap.add_argument("--http-proxy", help="host:port[:user:pass]")
    ap.add_argument("--dns", help="plain DNS server host[:port] (UDP, default 53)")
    ap.add_argument("--doh", help="DoH URL, e.g. https://dns.example.com/dns-query")
    ap.add_argument("--dot", help="DoT hostname (port 853)")
    ap.add_argument("--self", action="store_true", help="server-side sweep")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--quiet", action="store_true", help="print only failures")
    ap.add_argument("--timeout", type=float, default=TIMEOUT)
    args = ap.parse_args()

    links = list(args.link)
    if args.sub:
        req = urllib.request.Request(args.sub, headers={"User-Agent": "gak-checker"})
        with urllib.request.urlopen(req, timeout=args.timeout) as r:
            links += decode_subscription(r.read().decode(errors="ignore"))
    if args.sub_file:
        with open(args.sub_file) as f:
            links += decode_subscription(f.read())

    results = [check_link(ln, args.timeout) for ln in links]
    if args.mtproto:
        results.append(mtproto_check(args.mtproto, args.timeout))
    if args.socks:
        results.append(socks5_check(args.socks, args.timeout))
    if args.http_proxy:
        results.append(http_proxy_check(args.http_proxy, args.timeout))
    if args.dns:
        dns_host, _, dns_port = args.dns.partition(":")
        results.append(dns_udp_check(dns_host, timeout=args.timeout,
                                     port=int(dns_port) if dns_port else 53))
    if args.doh:
        results.append(doh_check(args.doh, timeout=args.timeout))
    if args.dot:
        results.append(dot_check(args.dot, args.timeout))
    if args.self:
        results += self_check(args.timeout)
    if not results:
        ap.print_help()
        return 2

    failed = [r for r in results if not r["ok"]]
    if args.json:
        print(json.dumps({"results": results, "failed": len(failed)},
                         ensure_ascii=False, indent=2))
    else:
        for r in results:
            if args.quiet and r["ok"]:
                continue
            mark = "✅" if r["ok"] else "❌"
            ms = f" {r['ms']}ms" if r["ms"] is not None else ""
            print(f"{mark} {r['name']}{ms} — {r['detail']}")
        print(f"---- {len(results) - len(failed)}/{len(results)} ok")
    return len(failed)


if __name__ == "__main__":
    sys.exit(main())
