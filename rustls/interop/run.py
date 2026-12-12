#!/usr/bin/env python3
"""Interoperability run: this provider against other TLS implementations.

    python3 rustls/interop/run.py [--quick]

Certificates and keys are made with the OpenSSL command-line tool, so every
key this provider loads was encoded by OpenSSL. Then, over real sockets on
the loopback interface:

  * the `serve` example (this provider as the server) is fetched from by
    `openssl s_client`, a Go crypto/tls client, `gnutls-cli` and `curl`;
  * the `https_get` example (this provider as the client) fetches from
    `openssl s_server`, a Go crypto/tls server and `gnutls-serv`.

A tool that is not installed, or lacks an algorithm, is reported as SKIP.
OpenSSL 3.5 or later is required (ML-KEM and ML-DSA); set OPENSSL to choose
the binary. The exit status is 1 if any case fails.
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(HERE)
QUICK = "--quick" in sys.argv

SUITES = {
    "AES256": "TLS_AES_256_GCM_SHA384",
    "AES128": "TLS_AES_128_GCM_SHA256",
    "CHACHA20": "TLS_CHACHA20_POLY1305_SHA256",
}
GROUPS = ["X25519MLKEM768", "X25519"]

results = []
servers = []


def find_openssl():
    candidates = [
        os.environ.get("OPENSSL"),
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        shutil.which("openssl"),
    ]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            version = subprocess.run(
                [candidate, "version"], capture_output=True, text=True
            ).stdout
            match = re.match(r"OpenSSL (\d+)\.(\d+)", version)
            if match and (int(match[1]), int(match[2])) >= (3, 5):
                return candidate, version.strip()
    sys.exit("OpenSSL 3.5 or later is required; set OPENSSL to its path")


OPENSSL, OPENSSL_VERSION = find_openssl()
WORK = tempfile.mkdtemp(prefix="rustls-interop.")


def record(status, name, detail=""):
    results.append((status, name, detail))
    print(f"{status:4} {name}" + (f": {detail}" if detail else ""), flush=True)


def run(command, stdin=b"", timeout=120, cwd=None):
    try:
        done = subprocess.run(
            command, input=stdin, capture_output=True, timeout=timeout, cwd=cwd
        )
        return done.returncode, done.stdout, done.stderr
    except subprocess.TimeoutExpired as expired:
        return -1, expired.stdout or b"", (expired.stderr or b"") + b"\n(timed out)"


def openssl(*arguments, **keywords):
    code, out, err = run([OPENSSL, *arguments], cwd=WORK, **keywords)
    if code != 0:
        sys.exit(f"openssl {' '.join(arguments)} failed:\n{err.decode()}")
    return out


def pattern(length):
    block = bytes((7 * i + 3) % 251 for i in range(251))
    return (block * (length // 251 + 1))[:length]


def body_of(raw):
    """The body of the first HTTP response in `raw`, by its Content-Length
    when it has one, else everything after the header."""
    start = raw.find(b"HTTP/1.")
    if start < 0:
        return None
    end = raw.find(b"\r\n\r\n", start)
    if end < 0:
        return None
    head = raw[start:end].decode("latin-1")
    body = raw[end + 4 :]
    match = re.search(r"(?i)content-length: *(\d+)", head)
    return body[: int(match[1])] if match else body


def tail(*chunks):
    text = b" | ".join(chunk[-400:] for chunk in chunks if chunk)
    return text.decode("latin-1").replace("\n", " ")[-500:]


# ---------------------------------------------------------------------------
# Certificates, by the OpenSSL command line.

CONFIG = """
[req]
distinguished_name = dn
prompt = no
[dn]
CN = placeholder
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
"""

KEYS = {
    "ed25519": ["-algorithm", "ed25519"],
    "mldsa44": ["-algorithm", "ML-DSA-44"],
    "mldsa65": ["-algorithm", "ML-DSA-65"],
    "mldsa87": ["-algorithm", "ML-DSA-87"],
    # The two other private-key forms of RFC 9881: the seed alone and the
    # expanded key alone. OpenSSL's default holds both.
    "mldsa65-seed": [
        "-algorithm", "ML-DSA-65", "-provparam", "ml-dsa.output_formats=seed-only",
    ],
    "mldsa65-expanded": [
        "-algorithm", "ML-DSA-65", "-provparam", "ml-dsa.output_formats=priv-only",
    ],
    "rsa2048": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    "rsa3072": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"],
    "rsa4096": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"],
    "p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
    "p521": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"],
}

# name -> (key kind, extra arguments when the authority signs the leaf)
IDENTITIES = {
    "ed25519": ("ed25519", []),
    "mldsa44": ("mldsa44", []),
    "mldsa65": ("mldsa65", []),
    "mldsa87": ("mldsa87", []),
    "mldsa65-seed": ("mldsa65-seed", []),
    "mldsa65-expanded": ("mldsa65-expanded", []),
    "rsa2048-sha256": ("rsa2048", ["-sha256"]),
    "rsa3072-sha384": ("rsa3072", ["-sha384"]),
    "rsa4096-sha512": ("rsa4096", ["-sha512"]),
    "rsa2048-pss-sha256": (
        "rsa2048",
        ["-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"],
    ),
    "rsa3072-pss-sha384": (
        "rsa3072",
        ["-sha384", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"],
    ),
    "rsa4096-pss-sha512": (
        "rsa4096",
        ["-sha512", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"],
    ),
    "p256": ("p256", ["-sha256"]),
    "p384": ("p384", ["-sha384"]),
    "p521": ("p521", ["-sha512"]),
}

OURS = ["ed25519", "mldsa44", "mldsa65", "mldsa87", "mldsa65-seed", "mldsa65-expanded"]


def make_identities():
    with open(os.path.join(WORK, "openssl.cnf"), "w") as config:
        config.write(CONFIG)
    for name, (kind, sign_options) in IDENTITIES.items():
        openssl("genpkey", *KEYS[kind], "-out", f"{name}.ca.key")
        openssl(
            "req", "-x509", "-new", "-config", "openssl.cnf", "-extensions", "ca",
            "-key", f"{name}.ca.key", "-subj", f"/CN=interop root {name}",
            "-days", "30", "-out", f"{name}.ca.pem", *sign_options,
        )
        openssl("genpkey", *KEYS[kind], "-out", f"{name}.key")
        openssl(
            "req", "-new", "-config", "openssl.cnf", "-key", f"{name}.key",
            "-subj", "/CN=localhost", "-out", f"{name}.csr",
        )
        openssl(
            "x509", "-req", "-in", f"{name}.csr", "-CA", f"{name}.ca.pem",
            "-CAkey", f"{name}.ca.key", "-CAcreateserial", "-days", "30",
            "-extfile", "openssl.cnf", "-extensions", "leaf",
            "-out", f"{name}.pem", *sign_options,
        )


def path(name, suffix):
    return os.path.join(WORK, f"{name}.{suffix}")


# ---------------------------------------------------------------------------
# Servers.


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def start(command, announces=True, port=None, cwd=None):
    """Start a server. One that announces prints `listening on HOST:PORT`;
    for the others, wait until `port` accepts a connection."""
    log = tempfile.NamedTemporaryFile(dir=WORK, suffix=".log", delete=False)
    process = subprocess.Popen(
        command, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.PIPE,
        cwd=cwd or WORK,
    )
    servers.append(process)
    deadline = time.time() + 30
    while time.time() < deadline:
        if process.poll() is not None:
            break
        if announces:
            with open(log.name, "rb") as text:
                match = re.search(rb"listening on [^\n]*:(\d+)", text.read())
            if match:
                return process, int(match[1]), log.name
        else:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return process, port, log.name
            except OSError:
                pass
        time.sleep(0.05)
    with open(log.name, "rb") as text:
        raise RuntimeError(f"{command[0]} did not start: {text.read()[-400:]!r}")


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
    servers.remove(process)


def log_text(log):
    with open(log, "rb") as text:
        return text.read().decode("latin-1")


def served_lines(log):
    return [line for line in log_text(log).splitlines()
            if line.startswith(("ok:", "failed:"))]


def served_line(log, before):
    """The server's line for the connection made after `before` lines."""
    for _ in range(50):
        lines = served_lines(log)
        if len(lines) > before:
            return lines[before]
        time.sleep(0.1)
    return ""


# ---------------------------------------------------------------------------
# This provider as the server.

SERVE = os.path.join(CRATE, "target/release/examples/serve")
GET = os.path.join(CRATE, "target/release/examples/https_get")


def s_client(port, identity, *options, size=100_000, request=None, brief=True, **kw):
    if request is None:
        request = f"GET /{size} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
    command = [
        OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
        "-CAfile", path(identity, "ca.pem"), "-verify_return_error",
        # Keep reading after the request ends, until the server closes.
        "-ign_eof", *(["-brief"] if brief else []), *options,
    ]
    return run(command, stdin=request, **kw)


def expect_body(name, code, out, err, size, *needles):
    body = body_of(out)
    text = (out + err).decode("latin-1")
    if code != 0:
        return record("FAIL", name, f"exit {code}: {tail(err)}")
    if body != pattern(size):
        got = "no response" if body is None else f"{len(body)} bytes"
        return record("FAIL", name, f"body: {got}, expected {size}: {tail(err)}")
    for needle in needles:
        if needle not in text:
            return record("FAIL", name, f"missing '{needle}': {tail(err)}")
    record("PASS", name, f"{size} bytes verified")


def expect_refusal(name, code, out, err):
    if code == 0 and body_of(out) is not None:
        return record("FAIL", name, "the connection succeeded")
    record("PASS", name, "refused")


def our_server_cases(identity, go_client, have_gnutls, curl):
    process, port, log = start(
        [SERVE, "0", path(identity, "pem"), path(identity, "key"), "--early-data"]
    )
    who = f"server[{identity}]"
    try:
        # Every group under every suite.
        for group in GROUPS:
            for short, suite in SUITES.items():
                code, out, err = s_client(
                    port, identity, "-tls1_3", "-groups", group, "-ciphersuites", suite
                )
                expect_body(
                    f"{who} <- openssl {group} {short}", code, out, err, 100_000,
                    "Verification: OK", suite, group,
                )
        if not QUICK:
            for size in [0, 1, 16_384, 16_385, 20_000_000]:
                code, out, err = s_client(port, identity, "-tls1_3", size=size, timeout=300)
                expect_body(f"{who} <- openssl {size} bytes", code, out, err, size)

        # A client whose only key share is X25519 is moved to the hybrid.
        code, out, err = s_client(port, identity, "-groups", "X25519:X25519MLKEM768")
        expect_body(f"{who} <- openssl HelloRetryRequest", code, out, err, 100_000,
                    "X25519MLKEM768")
        if "HelloRetryRequest" not in log_text(log):
            record("FAIL", f"{who} HelloRetryRequest seen", "the server reports none")

        # Resumption: save a session, then offer it.
        session = path(identity, "session")
        s_client(port, identity, "-sess_out", session, brief=False, size=10)
        code, out, err = s_client(port, identity, "-sess_in", session, brief=False, size=1000)
        ok = (b"Reused, TLSv1.3" in out and body_of(out) == pattern(1000)
              and "Resumed" in log_text(log))
        record("PASS" if ok else "FAIL", f"{who} <- openssl resumption",
               "resumed, 1000 bytes verified" if ok else tail(out[-300:], err))

        # Early data: save a session, then send the request as 0-RTT.
        request = path(identity, "request")
        with open(request, "wb") as early:
            early.write(b"GET /4321 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s_client(port, identity, "-sess_out", session, brief=False, size=10)
        code, out, err = s_client(
            port, identity, "-sess_in", session, "-early_data", request,
            brief=False, request=b"",
        )
        accepted = b"Early data was accepted" in out
        ok = accepted and body_of(out) == pattern(4321)
        record("PASS" if ok else "FAIL", f"{who} <- openssl early data",
               "accepted, 4321 bytes verified" if ok else tail(out[-300:], err))

        # A KeyUpdate from the client in the middle of the connection.
        command = [
            OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername",
            "localhost", "-CAfile", path(identity, "ca.pem"), "-verify_return_error",
        ]
        update = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        time.sleep(0.5)
        update.stdin.write(b"K\n")
        update.stdin.flush()
        time.sleep(0.3)
        update.stdin.write(b"GET /7777 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        update.stdin.flush()
        # s_client leaves at the end of its input, so hold it open until
        # the response has had time to arrive.
        time.sleep(1.5)
        try:
            out, err = update.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            update.kill()
            out, err = update.communicate()
        ok = body_of(out) == pattern(7777) and b"KEYUPDATE" in out + err
        record("PASS" if ok else "FAIL", f"{who} <- openssl KeyUpdate",
               "7777 bytes verified after the update" if ok else tail(out[-300:], err))

        # Refusals.
        code, out, err = s_client(port, identity, "-tls1_2")
        expect_refusal(f"{who} <- openssl TLS 1.2 only", code, out, err)
        code, out, err = s_client(port, identity, "-groups", "P-256")
        expect_refusal(f"{who} <- openssl P-256 only", code, out, err)
        other = "ed25519" if identity != "ed25519" else "mldsa65"
        code, out, err = s_client(port, other)
        expect_refusal(f"{who} <- openssl wrong root", code, out, err)

        if identity == "ed25519":
            if go_client:
                for group in GROUPS:
                    for size in [0, 100_000] + ([] if QUICK else [20_000_000]):
                        before = len(served_lines(log))
                        code, out, err = run([
                            go_client, "-addr", f"localhost:{port}", "-ca",
                            path(identity, "ca.pem"), "-group", group, "-bytes", str(size),
                        ], timeout=300)
                        # Go before 1.25 does not say which group it got; the
                        # server's line for this connection does.
                        line = served_line(log, before)
                        ok = (code == 0 and b"bytes verified" in out
                              and f", {group}, " in line)
                        record("PASS" if ok else "FAIL", f"{who} <- go {group} {size} bytes",
                               out.decode().strip() or tail(err))
            else:
                record("SKIP", f"{who} <- go", "go is not installed")
            if have_gnutls:
                code, out, err = run([
                    "gnutls-cli", "--x509cafile", path(identity, "ca.pem"),
                    "--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3", "-p", str(port),
                    "--sni-hostname", "localhost", "--verify-hostname", "localhost",
                    "127.0.0.1",
                ], stdin=b"GET /100000 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                expect_body(f"{who} <- gnutls-cli", code, out, err, 100_000)
            else:
                record("SKIP", f"{who} <- gnutls-cli", "gnutls-cli is not installed")
        if curl:
            for group in GROUPS:
                target = path(identity, "curl.out")
                code, out, err = run([
                    "curl", "--silent", "--show-error", "--cacert", path(identity, "ca.pem"),
                    "--tlsv1.3", "--curves", group, "--resolve", f"localhost:{port}:127.0.0.1",
                    "--output", target, f"https://localhost:{port}/250000",
                ])
                ok = code == 0 and open(target, "rb").read() == pattern(250_000)
                record("PASS" if ok else "FAIL", f"{who} <- curl {group}",
                       "250000 bytes verified" if ok else tail(err))
    finally:
        stop(process)


def client_auth_cases(go_client):
    """This provider's server verifying other stacks' client signatures."""
    for client in ["ed25519", "mldsa44", "mldsa65", "mldsa87", "rsa2048-sha256",
                   "rsa3072-sha384", "rsa4096-pss-sha512", "p256", "p384", "p521"]:
        process, port, _ = start([
            SERVE, "0", path("ed25519", "pem"), path("ed25519", "key"),
            "--client-ca", path(client, "ca.pem"),
        ])
        who = f"server[client auth {client}]"
        try:
            code, out, err = s_client(
                port, "ed25519", "-cert", path(client, "pem"), "-key", path(client, "key")
            )
            expect_body(f"{who} <- openssl", code, out, err, 100_000)
            if client.startswith("rsa"):
                for sigalg in ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512"]:
                    code, out, err = s_client(
                        port, "ed25519", "-cert", path(client, "pem"), "-key",
                        path(client, "key"), "-sigalgs", sigalg + ":ed25519",
                    )
                    expect_body(f"{who} <- openssl {sigalg}", code, out, err, 100_000)
            if go_client and not client.startswith("mldsa"):
                code, out, err = run([
                    go_client, "-addr", f"localhost:{port}", "-ca", path("ed25519", "ca.pem"),
                    "-cert", path(client, "pem"), "-key", path(client, "key"),
                    "-bytes", "100000",
                ])
                record("PASS" if code == 0 else "FAIL", f"{who} <- go",
                       out.decode().strip() or tail(err))
            code, out, err = s_client(port, "ed25519")
            expect_refusal(f"{who} <- openssl without a certificate", code, out, err)
            wrong = "p256" if client != "p256" else "p384"
            code, out, err = s_client(
                port, "ed25519", "-cert", path(wrong, "pem"), "-key", path(wrong, "key")
            )
            expect_refusal(f"{who} <- openssl certificate from another root", code, out, err)
        finally:
            stop(process)


# ---------------------------------------------------------------------------
# This provider as the client.


def get(port, identity, *options, size=100_000, target=None):
    target = target or f"/{size}"
    return run([
        GET, "--connect", f"127.0.0.1:{port}", "--ca", path(identity, "ca.pem"),
        "--path", target, "--expect-bytes", str(size), *options, "localhost",
    ], timeout=300)


def expect_get(name, code, out, *needles):
    text = out.decode()
    if code != 0:
        return record("FAIL", name, text.strip()[-300:])
    for needle in needles:
        if needle not in text:
            return record("FAIL", name, f"missing '{needle}': {text.strip()}")
    record("PASS", name, text.strip().removeprefix("localhost: "))


def openssl_server_cases():
    sizes = [100_000] if QUICK else [0, 1, 100_000, 20_000_000]
    for size in sizes:
        with open(os.path.join(WORK, f"f{size}"), "wb") as file:
            file.write(pattern(size))
    for identity in IDENTITIES:
        port = free_port()
        process, port, log = start([
            OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", path(identity, "pem"),
            "-key", path(identity, "key"), "-tls1_3", "-WWW", "-quiet",
        ], announces=False, port=port)
        who = f"client -> openssl[{identity}]"
        try:
            for group in GROUPS:
                for short, suite in SUITES.items():
                    code, out, err = get(
                        port, identity, "--group", group, "--suite", short, target="/f100000"
                    )
                    expect_get(f"{who} {group} {short}", code, out, group,
                               f"TLS13_{suite[4:]}")
            for size in sizes:
                code, out, err = get(port, identity, size=size, target=f"/f{size}")
                expect_get(f"{who} {size} bytes", code, out)
            other = "ed25519" if identity != "ed25519" else "mldsa65"
            code, out, err = get(port, other, target="/f100000")
            record("PASS" if code != 0 and b"failed" in out else "FAIL",
                   f"{who} wrong root", out.decode().strip()[-120:])
        finally:
            stop(process)

    # The server's CertificateVerify under each RSA-PSS hash.
    for sigalg in ["rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512"]:
        port = free_port()
        process, port, _ = start([
            OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-cert",
            path("rsa3072-sha384", "pem"), "-key", path("rsa3072-sha384", "key"),
            "-tls1_3", "-WWW", "-quiet", "-sigalgs", sigalg,
        ], announces=False, port=port)
        try:
            code, out, err = get(port, "rsa3072-sha384", target="/f100000")
            expect_get(f"client -> openssl[{sigalg}]", code, out)
        finally:
            stop(process)

    # OpenSSL verifying this provider's client signatures.
    for client in OURS:
        port = free_port()
        process, port, log = start([
            OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", path("p256", "pem"),
            "-key", path("p256", "key"), "-tls1_3", "-WWW", "-quiet",
            "-Verify", "1", "-CAfile", path(client, "ca.pem"), "-verify_return_error",
        ], announces=False, port=port)
        try:
            code, out, err = get(
                port, "p256", "--cert", path(client, "pem"), "--key", path(client, "key"),
                target="/f100000",
            )
            expect_get(f"client[{client} certificate] -> openssl", code, out)
            code, out, err = get(port, "p256", target="/f100000")
            record("PASS" if code != 0 else "FAIL",
                   f"client[no certificate] -> openssl requiring {client}",
                   out.decode().strip()[-120:])
        finally:
            stop(process)

    # Servers this client cannot talk to.
    for name, options in [("TLS 1.2 only", ["-tls1_2"]),
                          ("P-256 only", ["-tls1_3", "-groups", "P-256"])]:
        port = free_port()
        process, port, _ = start([
            OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", path("p256", "pem"),
            "-key", path("p256", "key"), "-WWW", "-quiet", *options,
        ], announces=False, port=port)
        try:
            code, out, err = get(port, "p256", target="/f100000")
            record("PASS" if code != 0 and b"failed" in out else "FAIL",
                   f"client -> openssl {name}", out.decode().strip()[-120:])
        finally:
            stop(process)


def go_server_cases(go_server):
    for identity in ["ed25519", "rsa2048-sha256", "rsa4096-pss-sha512", "p256", "p384", "p521"]:
        process, port, _ = start(
            [go_server, "-cert", path(identity, "pem"), "-key", path(identity, "key")]
        )
        who = f"client -> go[{identity}]"
        try:
            for group in GROUPS:
                for short in SUITES:
                    code, out, err = get(port, identity, "--group", group, "--suite", short)
                    expect_get(f"{who} {group} {short}", code, out, group)
            if not QUICK:
                code, out, err = get(port, identity, size=20_000_000)
                expect_get(f"{who} 20000000 bytes", code, out)
        finally:
            stop(process)
    # Go asks for the hybrid when the client's first flight has no share for
    # the only group it accepts: never the case here, since this client
    # always sends both. Go verifying this provider's Ed25519 client signature:
    process, port, _ = start([
        go_server, "-cert", path("p256", "pem"), "-key", path("p256", "key"),
        "-client-ca", path("ed25519", "ca.pem"),
    ])
    try:
        code, out, err = get(
            port, "p256", "--cert", path("ed25519", "pem"), "--key", path("ed25519", "key")
        )
        expect_get("client[ed25519 certificate] -> go", code, out)
        code, out, err = get(port, "p256")
        record("PASS" if code != 0 else "FAIL", "client[no certificate] -> go requiring one",
               out.decode().strip()[-120:])
    finally:
        stop(process)


def gnutls_server_cases():
    for identity in ["ed25519", "rsa2048-sha256", "rsa3072-pss-sha384", "p256", "p384", "p521"]:
        port = free_port()
        process, port, _ = start([
            "gnutls-serv", "--http", "-p", str(port), "--x509certfile", path(identity, "pem"),
            "--x509keyfile", path(identity, "key"),
            "--priority", "NORMAL:-VERS-ALL:+VERS-TLS1.3",
        ], announces=False, port=port)
        try:
            for short in SUITES:
                code, out, err = run([
                    GET, "--connect", f"127.0.0.1:{port}", "--ca", path(identity, "ca.pem"),
                    "--suite", short, "--path", "/", "localhost",
                ])
                ok = code == 0 and b"200 OK" in out
                record("PASS" if ok else "FAIL", f"client -> gnutls-serv[{identity}] {short}",
                       out.decode().strip().removeprefix("localhost: ")[-160:])
        finally:
            stop(process)


def hqc_cases():
    process, port, log = start(
        [SERVE, "0", path("mldsa65", "pem"), path("mldsa65", "key"), "--hqc"]
    )
    try:
        for short in SUITES:
            code, out, err = get(port, "mldsa65", "--group", "X25519HQC1", "--suite", short)
            expect_get(f"client -> server X25519HQC1 {short}", code, out, "0xfe48")
        # A standard client meets the HQC server on X25519.
        code, out, err = s_client(port, "mldsa65")
        expect_body("server[hqc] <- openssl", code, out, err, 100_000, "X25519")
    finally:
        stop(process)


def build_go(source):
    if not shutil.which("go"):
        return None
    binary = os.path.join(WORK, os.path.splitext(source)[0])
    code, out, err = run(
        ["go", "build", "-o", binary, os.path.join(HERE, source)],
        timeout=300, cwd=WORK,
    )
    if code != 0:
        print(f"go build {source} failed: {err.decode()[-300:]}")
        return None
    return binary


def main():
    print(f"OpenSSL: {OPENSSL_VERSION}")
    cargo = run(["cargo", "build", "--release", "--locked", "--examples"], cwd=CRATE, timeout=1800)
    if cargo[0] != 0:
        sys.exit(cargo[2].decode()[-2000:])
    make_identities()
    go_client, go_server = build_go("client.go"), build_go("server.go")
    have_gnutls = bool(shutil.which("gnutls-cli") and shutil.which("gnutls-serv"))
    curl_version = run(["curl", "--version"])[1].decode() if shutil.which("curl") else ""
    curl = bool(re.search(r"OpenSSL/3\.([5-9]|\d\d)", curl_version))
    if not curl:
        record("SKIP", "server <- curl", "curl is not built on OpenSSL 3.5 or later")

    for identity in OURS:
        our_server_cases(identity, go_client, have_gnutls, curl)
    client_auth_cases(go_client)
    openssl_server_cases()
    if go_server:
        go_server_cases(go_server)
    else:
        record("SKIP", "client -> go", "go is not installed")
    if have_gnutls:
        gnutls_server_cases()
    else:
        record("SKIP", "client -> gnutls-serv", "gnutls-serv is not installed")
    hqc_cases()


try:
    main()
finally:
    for process in list(servers):
        stop(process)
    shutil.rmtree(WORK, ignore_errors=True)

counts = {status: sum(1 for r in results if r[0] == status) for status in ("PASS", "FAIL", "SKIP")}
print(f"\n{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped")
for status, name, detail in results:
    if status == "FAIL":
        print(f"  FAIL {name}: {detail}")
sys.exit(1 if counts["FAIL"] else 0)
