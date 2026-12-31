#!/usr/bin/env python3
"""End-to-end test of the built-in VLESS-over-WebSocket server mode.

Runs argo-c with --uuid/--ws-path (no --forward) against the simulated
edge, performs the capnp registration, then drives a VLESS handshake:
masked WS binary frame carrying the VLESS request header, expecting the
VLESS response header frame back after the target connect.
"""
import base64
import socket
import ssl
import subprocess
import sys
import threading
import time

from test_edge import Edge, FAKE_TOKEN, origin_server

EDGE_PORT = 17845
ORIGIN_PORT = 18081
UUID_HEX = "77" * 16
UUID_STR = "77777777-7777-7777-7777-777777777777"

failures = []


def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures.append(label)


def ws_frame_client(opcode, payload):
    mask = b"\x37\xfa\x21\x3d"
    head = bytes([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([0x80 | n])
    else:
        head += bytes([0x80 | 126]) + n.to_bytes(2, "big")
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return head + mask + masked


def main():
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", "/tmp/argo-c-edge-key2.pem", "-out", "/tmp/argo-c-edge-cert2.pem",
        "-days", "1", "-nodes", "-subj", "/CN=h2.cftunnel.com",
    ], check=True, capture_output=True)

    stop = threading.Event()
    threading.Thread(target=origin_server, args=(stop,), daemon=True).start()
    time.sleep(0.3)

    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", EDGE_PORT))
    lsock.listen(1)
    lsock.settimeout(15)

    client = subprocess.Popen(
        ["./argo-c", "--token", FAKE_TOKEN, "--edge", f"127.0.0.1:{EDGE_PORT}",
         "--insecure", "--uuid", UUID_STR, "--ws-path", "/ws", "--ha", "1"],
        stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)

    try:
        raw, _ = lsock.accept()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/tmp/argo-c-edge-cert2.pem", "/tmp/argo-c-edge-key2.pem")
        ctx.set_alpn_protocols(["h2"])
        tls = ctx.wrap_socket(raw, server_side=True)
        edge = Edge(tls)
        edge.pump(1.0)

        # control stream registration
        edge.conn.send_headers(1, [
            (":method", "GET"), (":scheme", "https"), (":path", "/"),
            (":authority", "h2.cftunnel.com"),
            ("cf-cloudflared-proxy-connection-upgrade", "control-stream"),
        ])
        edge.send()
        edge.pump(1.5)
        fakereturn = subprocess.check_output(["./dump", "fakereturn"]).decode().strip()
        edge.conn.send_data(1, bytes.fromhex(fakereturn.split(":", 1)[1]))
        edge.send()
        edge.pump(1.0)

        # websocket stream targeting the built-in VLESS server
        edge.conn.send_headers(3, [
            (":method", "GET"), (":scheme", "https"), (":path", "/ws"),
            (":authority", "example.com"),
            ("cf-cloudflared-proxy-connection-upgrade", "websocket"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
            ("connection", "keep-alive"), ("upgrade", "websocket"),
        ])
        edge.send()
        edge.pump(1.5)
        resp = edge.responses.get(3)
        check(resp is not None, "vless: ws response received")
        if resp:
            headers = dict(resp["headers"])
            check(headers.get(":status") == "200", "vless: status 200")
            check("cf-cloudflared-response-headers" in headers,
                  "vless: serialized ws headers present")

        # VLESS request header: version 0, uuid, addons 0, cmd TCP(1),
        # port 18081, addr type IPv4(1), 127.0.0.1
        vless_req = (bytes([0]) + bytes.fromhex(UUID_HEX) + bytes([0, 1]) +
                     ORIGIN_PORT.to_bytes(2, "big") + bytes([1, 127, 0, 0, 1]))
        edge.conn.send_data(3, ws_frame_client(2, vless_req))
        edge.send()
        edge.pump(2.0)
        data = edge.responses.get(3, {"data": b""})["data"]
        # expect a server WS binary frame: 0x82 0x02 0x00 0x00
        check(len(data) >= 4 and data[-4:] == b"\x82\x02\x00\x00",
              "vless: VLESS response header frame received after target connect")

        client.terminate()
        rc = client.wait(timeout=10)
        check(rc == 0, f"client exits cleanly (rc={rc})")
    finally:
        stop.set()
        if client.poll() is None:
            client.kill()
        lsock.close()

    print("=== %s ===" % ("ALL PASS" if not failures else f"{len(failures)} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
