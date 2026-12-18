#!/usr/bin/env python3
import socket
import ssl
import sys

cert = sys.argv[1]
key = sys.argv[2]
port = int(sys.argv[3]) if len(sys.argv) > 3 else 18443

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = tls.recv(4096)
            if not chunk:
                break
            data += chunk
        print("tls-server recv", len(data), data[:60], flush=True)
        if b"GET http://" in data:
            body = b"tls-upstream-ok\n"
            tls.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: " +
                str(len(body)).encode() +
                b"\r\nConnection: close\r\n\r\n" + body
            )
        else:
            tls.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                req += chunk
            print("tls-server tunnel", len(req), req[:40], flush=True)
            body = b"tls-upstream-ok\n"
            tls.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: " +
                str(len(body)).encode() +
                b"\r\nConnection: close\r\n\r\n" + body
            )
        print("tls-server sent", body, flush=True)
        tls.close()
    except Exception as exc:
        print("tls-server:", exc, file=sys.stderr)
        conn.close()
