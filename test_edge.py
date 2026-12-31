#!/usr/bin/env python3
"""End-to-end test of the argo-c client against a simulated edge.

Simulates the Cloudflare edge with Python h2 (TLS + HTTP/2 client role,
streams initiated by the edge like the real edge does) and a local HTTP/1.1
origin. Verifies: TLS+ALPN, h2 role reversal, control-stream capnp
registration, HTTP forwarding with serialized response headers, and
websocket 101->200 mapping. Run from the repo root:  python3 test_edge.py
"""
import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time

import h2.connection
import h2.config
import h2.events

EDGE_PORT = 17844
ORIGIN_PORT = 18081
FAKE_TOKEN = base64.b64encode(json.dumps({
    "a": "acct",
    "s": "c2VjcmV0",
    "t": "123e4567-e89b-12d3-a456-426614174000",
}).encode()).decode()

failures = []


def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures.append(label)


def origin_server(stop):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ORIGIN_PORT))
    srv.listen(8)
    srv.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=handle_origin, args=(conn,), daemon=True).start()
    srv.close()


def handle_origin(conn):
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                conn.close()
                return
            data += chunk
        path = data.split(b" ")[1]
        if path.startswith(b"/ws"):
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
            time.sleep(0.3)
        else:
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 5\r\n\r\nhello")
    except OSError:
        pass
    finally:
        conn.close()


class Edge:
    def __init__(self, sock):
        self.sock = sock
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True,
                                             header_encoding="utf-8"))
        self.responses = {}   # stream_id -> {"headers": [], "data": b""}
        self.ended = set()
        self.reset = set()
        self.conn.initiate_connection()
        self.sock.sendall(self.conn.data_to_send())

    def pump(self, duration=1.0):
        end = time.time() + duration
        while time.time() < end:
            self.sock.settimeout(0.1)
            try:
                data = self.sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                return False
            if not data:
                return False
            if os.environ.get("EDGE_DEBUG"):
                print(f"edge recv {len(data)} bytes")
            events = self.conn.receive_data(data)
            if os.environ.get("EDGE_DEBUG"):
                print("edge events:", [type(e).__name__ for e in events])
            for ev in events:
                if isinstance(ev, h2.events.SettingsAcknowledged):
                    pass
                elif isinstance(ev, h2.events.ResponseReceived):
                    self.responses.setdefault(ev.stream_id, {"headers": [], "data": b""})
                    self.responses[ev.stream_id]["headers"] = ev.headers
                elif isinstance(ev, h2.events.DataReceived):
                    self.responses.setdefault(ev.stream_id, {"headers": [], "data": b""})
                    self.responses[ev.stream_id]["data"] += ev.data
                    self.conn.acknowledge_received_data(ev.flow_controlled_length,
                                                        ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    self.ended.add(ev.stream_id)
                elif isinstance(ev, h2.events.StreamReset):
                    self.reset.add(ev.stream_id)
            out = self.conn.data_to_send()
            if out:
                self.sock.sendall(out)
        return True

    def send(self):
        out = self.conn.data_to_send()
        if out:
            self.sock.sendall(out)


def main():
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", "/tmp/argo-c-edge-key.pem", "-out", "/tmp/argo-c-edge-cert.pem",
        "-days", "1", "-nodes", "-subj", "/CN=h2.cftunnel.com",
    ], check=True, capture_output=True)

    stop = threading.Event()
    threading.Thread(target=origin_server, args=(stop,), daemon=True).start()
    time.sleep(0.3)

    # TLS edge listener
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", EDGE_PORT))
    lsock.listen(1)
    lsock.settimeout(15)

    client = subprocess.Popen(
        ["./argo-c", "--token", FAKE_TOKEN, "--edge", f"127.0.0.1:{EDGE_PORT}",
         "--insecure", "--forward", f"127.0.0.1:{ORIGIN_PORT}", "--ha", "1"],
        stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)

    try:
        raw, _ = lsock.accept()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/tmp/argo-c-edge-cert.pem", "/tmp/argo-c-edge-key.pem")
        ctx.set_alpn_protocols(["h2"])
        tls = ctx.wrap_socket(raw, server_side=True)
        check(tls.selected_alpn_protocol() == "h2", "ALPN negotiates h2")
        edge = Edge(tls)
        edge.pump(1.0)  # client preface + settings

        # --- control stream: registration ---
        edge.conn.send_headers(1, [
            (":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "h2.cftunnel.com"),
            ("cf-cloudflared-proxy-connection-upgrade", "control-stream"),
        ])
        edge.send()
        edge.pump(1.5)
        control_data = edge.responses.get(1, {"data": b""})["data"]
        check(len(control_data) > 0, "control stream: bootstrap+register received")

        fakereturn = subprocess.check_output(["./dump", "fakereturn"]).decode().strip()
        hexpart = fakereturn.split(":", 1)[1]
        edge.conn.send_data(1, bytes.fromhex(hexpart))
        edge.send()
        edge.pump(1.5)
        after = edge.responses.get(1, {"data": b""})["data"]
        check(len(after) > len(control_data), "control stream: finish received after register")

        # --- HTTP data stream forwarding ---
        edge.conn.send_headers(3, [
            (":method", "GET"), (":scheme", "https"), (":path", "/foo?x=1"), (":authority", "example.com"),
        ])
        edge.send()
        edge.pump(2.0)
        resp = edge.responses.get(3)
        check(resp is not None, "http stream: response received")
        if resp:
            headers = dict(resp["headers"])
            check(headers.get(":status") == "200", "http stream: status 200")
            check("cf-cloudflared-response-headers" in headers,
                  "http stream: serialized response headers present")
            check(resp["data"] == b"hello", "http stream: body forwarded from origin")
            if "cf-cloudflared-response-headers" in headers:
                serialized = headers["cf-cloudflared-response-headers"]
                decoded = []
                for part in serialized.split(";"):
                    n, v = part.split(":", 1)
                    n += "=" * (-len(n) % 4)
                    v += "=" * (-len(v) % 4)
                    decoded.append((base64.b64decode(n).decode(),
                                    base64.b64decode(v).decode()))
                decoded_lower = [(n.lower(), v) for n, v in decoded]
                check(("content-type", "text/plain") in decoded_lower,
                      "http stream: origin headers serialized correctly")

        # --- websocket stream: 101 -> 200 mapping ---
        edge.conn.send_headers(5, [
            (":method", "GET"), (":scheme", "https"), (":path", "/ws"), (":authority", "example.com"),
            ("cf-cloudflared-proxy-connection-upgrade", "websocket"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
            ("connection", "keep-alive"), ("upgrade", "websocket"),
        ])
        edge.send()
        edge.pump(2.0)
        wresp = edge.responses.get(5)
        check(wresp is not None, "ws stream: response received")
        if wresp:
            headers = dict(wresp["headers"])
            check(headers.get(":status") == "200", "ws stream: 101 mapped to 200")
            check("cf-cloudflared-response-headers" in headers,
                  "ws stream: serialized response headers present")

        # --- graceful shutdown: unregister on SIGTERM ---
        before = edge.responses.get(1, {"data": b""})["data"]
        client.terminate()
        edge.pump(2.0)
        after = edge.responses.get(1, {"data": b""})["data"]
        print(f"debug: control data before={len(before)} after={len(after)} "
              f"reset={edge.reset} ended={edge.ended}")
        check(len(after) > len(before), "shutdown: unregister sent on control stream")
        rc = client.wait(timeout=10)
        check(rc == 0, f"client exits cleanly on SIGTERM (rc={rc})")
    finally:
        stop.set()
        if client.poll() is None:
            client.kill()
        err = client.stderr.read().decode() if client.stderr else ""
        print("--- client stderr ---")
        print(err)
        lsock.close()

    print("=== %s ===" % ("ALL PASS" if not failures else f"{len(failures)} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
