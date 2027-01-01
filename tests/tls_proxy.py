# SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
# SPDX-License-Identifier: MIT
"""Ends TLS on 127.0.0.1 and passes the bytes on to a local port, as Caddy or nginx do in front of a relay.
usage: tls_proxy.py <listen port> <target port> <certificate chain> <key>"""
import select, socket, ssl, sys, threading

listen, target = int(sys.argv[1]), int(sys.argv[2])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[3], sys.argv[4])


def serve(raw):
    # One thread per connection: two must not use the same TLS object at once.
    try:
        raw.settimeout(20)
        with ctx.wrap_socket(raw, server_side=True) as tls, socket.create_connection(("127.0.0.1", target), 20) as plain:
            while True:
                ready = [tls] if tls.pending() else select.select([tls, plain], [], [], 20)[0]
                if not ready:
                    return
                if tls in ready:
                    data = tls.recv(65536)
                    if not data:
                        return
                    plain.sendall(data)
                if plain in ready:
                    data = plain.recv(65536)
                    if not data:
                        tls.unwrap()
                        return
                    tls.sendall(data)
    except OSError:  # a client that refuses the certificate, or leaves early
        pass


srv = socket.create_server(("127.0.0.1", listen), backlog=64)
print("listening on port", listen, flush=True)
while True:
    threading.Thread(target=serve, args=(srv.accept()[0],), daemon=True).start()
