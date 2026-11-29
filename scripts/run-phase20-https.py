#!/usr/bin/env python3
"""Run a disposable Caddy -> isolated ProofLayer HTTPS fixture in Docker.

Never creates DBs, modifies original services or executes migrations.
By default runs smoke assertions and stops its own containers. With --serve
keeps localhost HTTPS available for a *manual* browser check until Ctrl+C.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "milestones/phase20" / "compose.phase20.yml"
ORIGIN = "https://localhost:18443"


def make_certificate(folder: Path) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=2))
            .not_valid_after(now + timedelta(hours=8))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if os.name != "nt":
        (folder / "key.pem").chmod(0o600)


def request(path: str, context: ssl.SSLContext, *, method="GET", data=None, headers=None):
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),
                                         urllib.request.ProxyHandler({}))
    req = urllib.request.Request(ORIGIN + path, method=method, data=data,
                                 headers=headers or {})
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, exc.read(), exc.headers


def check_equal(actual, expected, description):
    if actual != expected:
        raise AssertionError(f"{description}: expected {expected}, got {actual}")
    print("PASS", description, flush=True)


def smoke(cert: Path, *, test_throttle: bool = True):
    context = ssl.create_default_context(cafile=str(cert))
    status, _, headers = request("/login", context)
    check_equal(status, 200, "GET login page through real HTTPS proxy")
    status, _, _ = request("/login", ssl._create_unverified_context())
    check_equal(status, 200, "TLS listener accepts a connection")
    try:
        request("/login", ssl.create_default_context())
    except urllib.error.URLError as exc:
        if not isinstance(exc.reason, ssl.SSLCertVerificationError):
            raise
        print("PASS untrusted certificate rejected by default TLS verification", flush=True)
    else:
        raise AssertionError("untrusted disposable certificate unexpectedly trusted")

    payload = json.dumps({"tenant_slug": "phase20-demo", "email": "phase20@example.test",
                          "password": "phase20-disposable-only-password"}).encode()
    good = {"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json"}
    status, body, headers = request("/v1/auth/login", context, method="POST", data=payload, headers=good)
    check_equal(status, 200, "demo login through proxy")
    cookie = headers.get("Set-Cookie", "")
    for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
        if flag not in cookie:
            raise AssertionError("missing cookie property: " + flag)
    print("PASS Secure HttpOnly SameSite=Strict session cookie", flush=True)
    check_equal(headers.get("Strict-Transport-Security"), "max-age=31536000", "HSTS header")
    cookie_pair = cookie.split(";", 1)[0]
    status, _, _ = request("/v1/auth/me", context, headers={"Cookie": cookie_pair})
    check_equal(status, 200, "cookie session authenticated")
    status, _, _ = request("/v1/auth/logout", context, method="POST", headers={
        "Origin": ORIGIN, "Sec-Fetch-Site": "same-origin", "Cookie": cookie_pair})
    check_equal(status, 204, "logout revokes session")
    status, _, _ = request("/v1/auth/me", context, headers={"Cookie": cookie_pair})
    check_equal(status, 401, "revoked cookie denied")
    status, _, _ = request("/v1/auth/login", context, method="POST", data=payload,
                           headers={**good, "Origin": "https://attacker.example"})
    check_equal(status, 403, "cross-origin POST rejected")
    status, _, _ = request("/v1/auth/login", context, method="POST", data=payload,
                           headers={"Content-Type": "application/json"})
    check_equal(status, 403, "POST missing Origin rejected")
    if test_throttle:
        # The successful demo login above already reserved 1 of 5 slots.
        # Origin-rejected requests are blocked *before* reaching the throttle.
        # Four further same-origin logins are allowed; the SIXTH is denied.
        for index in range(4):
            status, _, _ = request("/v1/auth/login", context, method="POST", data=payload, headers=good)
            check_equal(status, 200, f"throttle allows attempt {index + 2} of 5")
        status, _, throttle_headers = request(
            "/v1/auth/login", context, method="POST", data=payload, headers=good)
        check_equal(status, 429, "in-process login throttle returns 429 on attempt 6")
        if int(throttle_headers.get("Retry-After", "0")) < 1:
            raise AssertionError("throttled response missing valid Retry-After")
        print("PASS throttled login includes Retry-After", flush=True)
    print("PASS PHASE20_PROXY_SMOKE", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true", help="leave browser URL up until Ctrl+C")
    args = parser.parse_args()
    if not shutil.which("docker"):
        parser.error("docker executable not found")
    try:
        from cryptography import x509  # noqa: F401
    except ImportError:
        parser.error('install with: python -m pip install "cryptography>=42"')
    # Isolate our own named Compose project. Never use down -v.
    with tempfile.TemporaryDirectory(prefix="prooflayer-phase20-") as tmp:
        cert_dir = Path(tmp).resolve()
        make_certificate(cert_dir)
        env = os.environ.copy()
        env["PROOFLAYER_PHASE20_CERT_DIR"] = str(cert_dir)
        compose = ["docker", "compose", "-f", str(COMPOSE), "-p", "prooflayer-phase20-disposable"]
        started = False
        try:
            print("Starting isolated disposable Caddy + in-memory ProofLayer backend", flush=True)
            subprocess.run(compose + ["up", "-d", "--remove-orphans"], env=env,
                           check=True, cwd=ROOT)
            started = True
            published = subprocess.run(compose + ["port", "proxy", "8443"], env=env,
                                       cwd=ROOT, text=True, capture_output=True, check=False)
            published_port = published.stdout.strip()
            if published.returncode != 0 or not published_port or "18443" not in published_port:
                raise RuntimeError("proxy HTTPS port was not published to Windows loopback "
                                   f"(compose port proxy 8443: {published_port or published.stderr.strip()})")
            print("Proxy published HTTPS port:", published_port, flush=True)
            context = ssl.create_default_context(cafile=str(cert_dir / "cert.pem"))
            for retry in range(30):
                try:
                    status, _, _ = request("/login", context)
                    if status == 200:
                        break
                except (urllib.error.URLError, TimeoutError, ConnectionError):
                    pass
                time.sleep(1)
            else:
                raise RuntimeError("proxy did not become reachable; check docker compose logs")
            smoke(cert_dir / "cert.pem", test_throttle=not args.serve)
            if args.serve:
                print("MANUAL BROWSER URL:", ORIGIN + "/login", flush=True)
                print("Browser will warn about the test-only self-signed certificate.", flush=True)
                print("DO NOT install this certificate as a trusted system root.", flush=True)
                print("Press Ctrl+C to stop and clean the disposable containers.", flush=True)
                while True:
                    time.sleep(1)
        except KeyboardInterrupt:
            print("Stopping disposable proxy", flush=True)
        except (subprocess.CalledProcessError, Exception) as exc:
            print(f"PHASE20 FAILED: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            subprocess.run(compose + ["ps", "-a"], cwd=ROOT, env=env, check=False)
            subprocess.run(compose + ["logs", "--tail", "30"], cwd=ROOT, env=env, check=False)
            sys.exit(1)
        finally:
            # Only delete containers/networks from our own named project. No -v.
            subprocess.run(compose + ["down", "--remove-orphans"], cwd=ROOT,
                           env=env, check=False)


if __name__ == "__main__":
    main()
