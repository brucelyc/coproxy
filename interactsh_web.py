#!/usr/bin/env python3
"""
Local web UI for the Interactsh OOB poller (Collaborator-like).

Runs a small localhost-only HTTP server serving a single-page UI and a
JSON API that wraps interactsh_poller's register/poll/decrypt logic.
"""
import argparse
import contextlib
import json
import os
import smtplib
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import dns.exception
import dns.resolver
import requests
import urllib3

import interactsh_poller as core

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

STATIC_DIR = Path(__file__).parent / "web_static"
SESSION_FILE = str(Path(__file__).parent / "interactsh_web_session.json")
POLL_INTERVAL = 4  # seconds; matches interactsh-web's own polling cadence

state_lock = threading.Lock()
current_generation = 0  # bumped on every register(); lets stale background pollers notice and exit


def load_state():
    if os.path.exists(SESSION_FILE):
        return core.load_session(SESSION_FILE)
    return None


def save_state(session):
    core.save_session(SESSION_FILE, session)


def _append_records(session, new_records):
    records = session.setdefault("records", [])
    for rec in new_records:
        records.append({
            "seq": len(records) + 1,
            "type": rec.get("protocol", "?"),
            "request": rec.get("raw-request", ""),
            "response": rec.get("raw-response", ""),
            "remote": rec.get("remote-address", ""),
            "time": rec.get("timestamp", ""),
        })
    return records


def _poll_and_record(session):
    """One poll_once() call plus recording the results. Caller must hold state_lock."""
    new_records = core.poll_once(session)
    _append_records(session, new_records)
    save_state(session)
    return new_records


def _background_poll_loop(generation):
    """Keeps polling every POLL_INTERVAL seconds from the moment a domain is
    registered, independent of whether any browser tab is open or the UI is
    doing anything else. /poll drains the server-side queue, so any gap is a
    chance to lose an interaction to it — this loop never stops on its own,
    it only stops when a newer registration bumps the generation counter."""
    while True:
        time.sleep(POLL_INTERVAL)
        with state_lock:
            if generation != current_generation:
                return
            session = load_state()
            if session is None:
                return
            try:
                _poll_and_record(session)
            except requests.RequestException:
                pass  # transient network hiccup; next tick will retry
            except Exception:
                pass


def start_background_poller():
    global current_generation
    current_generation += 1
    threading.Thread(target=_background_poll_loop, args=(current_generation,), daemon=True).start()


def _resolve_ns_ip(server):
    """Resolve the interactsh server's own nameserver address, so the DNS
    test can query it directly and bypass any local DNS cache (the wildcard
    A record has a 1h TTL, so re-querying through a caching resolver would
    silently skip hitting the authoritative server on repeat tests)."""
    try:
        answer = dns.resolver.resolve(f"ns1.{server}", "A", lifetime=5)
        return str(answer[0])
    except Exception:
        return None


def _bypass_resolver(server):
    ns_ip = _resolve_ns_ip(server)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [ns_ip] if ns_ip else ["1.1.1.1"]
    resolver.timeout = 5
    resolver.lifetime = 5
    return resolver


def run_dns_test(domain, server):
    t0 = time.time()
    resolver = _bypass_resolver(server)
    ns = resolver.nameservers[0] if resolver.nameservers else "?"
    try:
        resolver.resolve(domain, "A", raise_on_no_answer=False)
        return {"ok": True, "detail": f"已對權威伺服器 {ns} 送出查詢 ({time.time()-t0:.1f}s)"}
    except dns.exception.Timeout:
        return {"ok": False, "error": f"對 {ns} 的 DNS 查詢逾時 ({time.time()-t0:.1f}s)"}
    except dns.resolver.NoNameservers:
        return {"ok": False, "error": f"無法連線到名稱伺服器 {ns}"}
    except Exception as e:
        # Any answer-shaped exception (NXDOMAIN, etc.) still means the query
        # reached the authoritative server and was logged there.
        return {"ok": True, "detail": f"已對 {ns} 送出查詢,回應: {type(e).__name__} ({time.time()-t0:.1f}s)"}


def _resolve_domain_ip(domain, server):
    """Resolve the test domain's IP the same way run_dns_test does (a
    direct query to the interactsh nameserver), instead of relying on the
    OS/local resolver. Some corporate DNS security products (Cisco Umbrella,
    Zscaler, etc.) block freshly-generated, DGA-looking subdomains at
    resolution time, which would otherwise silently break the HTTP/HTTPS/SMTP
    tests even though the interactsh server itself is reachable."""
    resolver = _bypass_resolver(server)
    try:
        answer = resolver.resolve(domain, "A", lifetime=5)
        return str(answer[0])
    except Exception:
        return None


_dns_patch_lock = threading.Lock()


@contextlib.contextmanager
def _pin_dns(hostname, ip):
    """Temporarily force socket resolution of `hostname` to `ip`, so
    requests/smtplib connect directly without going through the local
    resolver (see _resolve_domain_ip), while the Host header / TLS SNI
    still carry the real hostname since callers keep using it in the URL."""
    if ip is None:
        yield
        return
    with _dns_patch_lock:
        real_getaddrinfo = socket.getaddrinfo

        def patched(host, *args, **kwargs):
            if host == hostname:
                host = ip
            return real_getaddrinfo(host, *args, **kwargs)

        socket.getaddrinfo = patched
        try:
            yield
        finally:
            socket.getaddrinfo = real_getaddrinfo


def run_http_test(domain, server):
    t0 = time.time()
    ip = _resolve_domain_ip(domain, server)
    if ip is None:
        return {"ok": False, "error": "無法解析網域 IP(連繞過系統解析器都查不到,可能是對外 DNS 完全不通)"}
    try:
        with _pin_dns(domain, ip):
            resp = requests.get(f"http://{domain}/", timeout=10)
        return {"ok": True, "detail": f"已連線 {ip}:80,回應狀態 {resp.status_code} ({time.time()-t0:.1f}s)"}
    except requests.RequestException as e:
        return {"ok": False, "error": f"連線 {ip}:80 失敗: {type(e).__name__}: {e} ({time.time()-t0:.1f}s)"}


def run_https_test(domain, server):
    t0 = time.time()
    ip = _resolve_domain_ip(domain, server)
    if ip is None:
        return {"ok": False, "error": "無法解析網域 IP(連繞過系統解析器都查不到,可能是對外 DNS 完全不通)"}
    try:
        with _pin_dns(domain, ip):
            resp = requests.get(f"https://{domain}/", timeout=10, verify=False)
        return {"ok": True, "detail": f"已連線 {ip}:443,回應狀態 {resp.status_code} ({time.time()-t0:.1f}s)"}
    except requests.RequestException as e:
        return {"ok": False, "error": f"連線 {ip}:443 失敗: {type(e).__name__}: {e} ({time.time()-t0:.1f}s)"}


def run_smtp_test(domain, server):
    t0 = time.time()
    ip = _resolve_domain_ip(domain, server)
    if ip is None:
        return {"ok": False, "error": "無法解析網域 IP(連繞過系統解析器都查不到,可能是對外 DNS 完全不通)"}
    try:
        with _pin_dns(domain, ip):
            smtp = smtplib.SMTP(domain, 25, timeout=10)
            try:
                smtp.ehlo("pentest-client")
                smtp.mail("tester@example.com")
                smtp.rcpt(f"victim@{domain}")
                # interactsh only logs a "smtp" interaction once a full message
                # (DATA) is received — envelope-only (MAIL FROM/RCPT TO, no
                # DATA) never gets recorded even though the server accepts it.
                smtp.data(f"Subject: interactsh connectivity test\r\n\r\n"
                          f"This is a test message sent to {domain}.\r\n")
            finally:
                try:
                    smtp.quit()
                except Exception:
                    pass
        return {"ok": True, "detail": f"已連線 {ip}:25 並送出測試郵件 ({time.time()-t0:.1f}s)"}
    except Exception as e:
        return {"ok": False, "error": f"連線 {ip}:25 失敗: {type(e).__name__}: {e} ({time.time()-t0:.1f}s)"}


TEST_RUNNERS = {
    "dns": run_dns_test,
    "http": run_http_test,
    "https": run_https_test,
    "smtp": run_smtp_test,
}


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path, content_type):
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send_file(STATIC_DIR / "index.html", "text/html; charset=utf-8")
        elif self.path == "/api/status":
            with state_lock:
                session = load_state()
            if session is None:
                self._send_json({"registered": False})
            else:
                self._send_json({
                    "registered": True,
                    "domain": session["domain"],
                    "server": session["server"],
                    "records": session.get("records", []),
                })
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path == "/api/register":
            try:
                with state_lock:
                    session = core.register(self.server.interactsh_server, SESSION_FILE,
                                             token=self.server.interactsh_token)
                    session["records"] = []
                    save_state(session)
                start_background_poller()
                self._send_json({"domain": session["domain"], "server": session["server"]})
            except Exception as e:
                self._send_json({"error": str(e)}, 500)
        elif self.path == "/api/poll":
            try:
                with state_lock:
                    session = load_state()
                    if session is None:
                        self._send_json({"error": "尚未註冊"}, 400)
                        return
                    new_records = _poll_and_record(session)
                self._send_json({"domain": session["domain"], "new": len(new_records),
                                 "records": session["records"]})
            except requests.RequestException as e:
                self._send_json({"error": f"network error: {e}"}, 502)
            except Exception as e:
                self._send_json({"error": str(e)}, 500)
        elif self.path.startswith("/api/test/"):
            kind = self.path.rsplit("/", 1)[-1]
            runner = TEST_RUNNERS.get(kind)
            if runner is None:
                self._send_json({"error": "unknown test type"}, 404)
                return
            with state_lock:
                session = load_state()
            if session is None:
                self._send_json({"error": "尚未註冊"}, 400)
                return
            result = runner(session["domain"], session["server"])
            self._send_json(result, 200 if result.get("ok") else 502)
        elif self.path == "/api/clear":
            try:
                with state_lock:
                    session = load_state()
                    if session is None:
                        self._send_json({"error": "尚未註冊"}, 400)
                        return
                    session["records"] = []
                    save_state(session)
                self._send_json({"ok": True})
            except Exception as e:
                self._send_json({"error": str(e)}, 500)
        else:
            self._send_json({"error": "not found"}, 404)


def main():
    parser = argparse.ArgumentParser(description="Interactsh web UI (Collaborator-like)")
    parser.add_argument("--server", default=core.DEFAULT_SERVER,
                         help=f"interactsh server domain (default: {core.DEFAULT_SERVER})")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--token", default=os.environ.get("INTERACTSH_TOKEN"),
                         help="API token for a ProjectDiscovery Cloud account (sent as Authorization "
                              "header). Optional — public servers also work anonymously. Can also be "
                              "set via INTERACTSH_TOKEN env var.")
    args = parser.parse_args()

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.interactsh_server = args.server
    httpd.interactsh_token = args.token
    url = f"http://{args.host}:{args.port}"
    print(f"Interactsh web UI running at {url}  (interactsh server: {args.server})")
    print("Ctrl+C to stop.")

    if load_state() is not None:
        start_background_poller()
        print(f"Resumed background polling (every {POLL_INTERVAL}s) for the existing session.")
    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
