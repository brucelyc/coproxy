#!/usr/bin/env python3
"""
Interactsh OOB poller — a Burp Collaborator-like client.

Registers a fixed, reusable subdomain on a public Interactsh server and
periodically polls for DNS/HTTP/SMTP/... out-of-band interactions hitting it.

Protocol reverse-derived from projectdiscovery/interactsh's client
(pkg/client/client.go): RSA-2048 keypair registered with the server; poll
responses carry an RSA-OAEP(SHA-256)-wrapped AES key plus AES-256-CTR
encrypted interaction records (IV = first 16 bytes of each item).

Note: https://app.interactsh.com is only the browser front-end. The actual
register/poll/DNS backend it talks to is one of the public server pool
(oast.pro, oast.live, oast.site, oast.online, oast.fun, oast.me) or a
self-hosted server — pass one of those (or your own) via --server.
"""
import argparse
import base64
import json
import os
import secrets
import stat
import sys
import time
import uuid
from datetime import datetime

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DEFAULT_SERVER = "oast.fun"
DEFAULT_SESSION_FILE = "interactsh_session.json"
CORRELATION_ALPHABET = "0123456789abcdefghijklmnopqrstuv"
NONCE_LENGTH = 13  # matches interactsh-client's default CorrelationIdNonceLength


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def gen_label(length):
    return "".join(secrets.choice(CORRELATION_ALPHABET) for _ in range(length))


def encode_public_key(public_key) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    b64 = base64.b64encode(der)
    lines = [b64[i:i + 64].decode() for i in range(0, len(b64), 64)]
    pem = "-----BEGIN RSA PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END RSA PUBLIC KEY-----\n"
    return base64.b64encode(pem.encode()).decode()


def save_session(path, session):
    with open(path, "w") as f:
        json.dump(session, f, indent=2)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def load_session(path):
    with open(path) as f:
        return json.load(f)


def _auth_headers(token):
    return {"Authorization": token} if token else None


def register(server, session_file, token=None):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key_b64 = encode_public_key(private_key.public_key())
    correlation_id = gen_label(20)
    nonce = gen_label(NONCE_LENGTH)
    secret_key = str(uuid.uuid4())

    resp = requests.post(
        f"https://{server}/register",
        json={
            "public-key": public_key_b64,
            "secret-key": secret_key,
            "correlation-id": correlation_id,
        },
        headers=_auth_headers(token),
        timeout=15,
    )
    resp.raise_for_status()
    result = resp.json()
    if result.get("message") != "registration successful":
        raise RuntimeError(f"unexpected register response: {result}")

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()

    domain = f"{correlation_id}{nonce}.{server}"
    session = {
        "server": server,
        "correlation_id": correlation_id,
        "nonce": nonce,
        "secret_key": secret_key,
        "private_key_pem": private_pem,
        "domain": domain,
        "token": token,
    }
    save_session(session_file, session)
    log(f"Registered. Fixed interaction domain: {domain}")
    log(f"Session saved to {session_file} (keep this private — it holds your RSA private key)")
    return session


def deregister(session):
    resp = requests.post(
        f"https://{session['server']}/deregister",
        json={
            "correlation-id": session["correlation_id"],
            "secret-key": session["secret_key"],
        },
        headers=_auth_headers(session.get("token")),
        timeout=15,
    )
    resp.raise_for_status()
    log(f"Deregistered {session['domain']}")


def decrypt_items(session, poll_data):
    aes_key_b64 = poll_data.get("aes_key")
    data_items = poll_data.get("data") or []
    if not aes_key_b64 or not data_items:
        return []

    private_key = serialization.load_pem_private_key(
        session["private_key_pem"].encode(), password=None
    )
    aes_key = private_key.decrypt(
        base64.b64decode(aes_key_b64),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    records = []
    for item in data_items:
        raw = base64.b64decode(item)
        iv, ct = raw[:16], raw[16:]
        decryptor = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).decryptor()
        plaintext = decryptor.update(ct) + decryptor.finalize()
        records.append(json.loads(plaintext))
    return records


def format_record(rec):
    proto = rec.get("protocol", "?").upper()
    lines = [
        f"=== [{rec.get('timestamp', '')}] {proto} from {rec.get('remote-address', '')} "
        f"(id={rec.get('unique-id', '')}, full-id={rec.get('full-id', '')})"
    ]
    if rec.get("q-type"):
        lines.append(f"  q-type: {rec['q-type']}")
    if rec.get("smtp-from"):
        lines.append(f"  smtp-from: {rec['smtp-from']}")
    if rec.get("raw-request"):
        lines.append("  --- raw-request ---")
        lines.append(rec["raw-request"])
    if rec.get("raw-response"):
        lines.append("  --- raw-response ---")
        lines.append(rec["raw-response"])
    return "\n".join(lines)


def poll_once(session):
    # No client-side dedup here: /poll drains the server-side queue, so every
    # item it returns is by definition new. A "unique-id" based dedup filter
    # used to sit here, but with a fixed, reused domain the server's
    # "unique-id" is just the domain label itself — identical on every single
    # hit — so that filter silently discarded every interaction after the
    # first one. Trust the server's drain semantics instead.
    resp = requests.get(
        f"https://{session['server']}/poll",
        params={"id": session["correlation_id"], "secret": session["secret_key"]},
        headers=_auth_headers(session.get("token")),
        timeout=15,
    )
    resp.raise_for_status()
    return decrypt_items(session, resp.json())


def cmd_register(args):
    register(args.server, args.session_file, token=args.token)


def cmd_poll(args):
    if not os.path.exists(args.session_file):
        log("No session found, registering a new one...")
        session = register(args.server, args.session_file, token=args.token)
    else:
        session = load_session(args.session_file)
        log(f"Loaded session. Fixed interaction domain: {session['domain']}")

    log(f"Polling every {args.interval}s. Ctrl+C to stop (session is preserved for next run).")
    try:
        while True:
            try:
                for rec in poll_once(session):
                    print(format_record(rec))
                    print()
                save_session(args.session_file, session)
            except requests.RequestException as e:
                log(f"poll error: {e}")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        log("Stopped polling (session preserved; rerun 'poll' to continue).")


def cmd_deregister(args):
    session = load_session(args.session_file)
    deregister(session)


def main():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--server", default=DEFAULT_SERVER,
                         help=f"interactsh server domain (default: {DEFAULT_SERVER})")
    common.add_argument("--session-file", default=DEFAULT_SESSION_FILE,
                         help=f"session file path (default: {DEFAULT_SESSION_FILE})")
    common.add_argument("--token", default=os.environ.get("INTERACTSH_TOKEN"),
                         help="API token for a ProjectDiscovery Cloud account (sent as Authorization "
                              "header). Optional — public servers also work anonymously. Can also be "
                              "set via INTERACTSH_TOKEN env var.")

    parser = argparse.ArgumentParser(description="Interactsh OOB poller (Collaborator-like)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("register", parents=[common], help="register a new fixed interaction domain")

    p_poll = sub.add_parser("poll", parents=[common], help="poll for interactions (auto-registers if no session)")
    p_poll.add_argument("--interval", type=int, default=4,
                         help="poll interval in seconds (default: 4, matching interactsh-web's own "
                              "interval — polling drains the queue, so a slower interval risks losing "
                              "interactions to any other poller hitting the same domain)")

    sub.add_parser("deregister", parents=[common], help="deregister the current session's domain")

    args = parser.parse_args()
    {"register": cmd_register, "poll": cmd_poll, "deregister": cmd_deregister}[args.command](args)


if __name__ == "__main__":
    try:
        main()
    except requests.RequestException as e:
        sys.exit(f"HTTP error: {e}")
