"""The update server. Machines fetch packages here, and it never calls one of them."""

import socket
import ssl
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class Server(ThreadingHTTPServer):
    daemon_threads, address_family = True, socket.AF_INET6   # which takes IPv4 as well

    def handle_error(self, request, client_address):
        pass


class Files(SimpleHTTPRequestHandler):
    timeout = 20

    def log_message(self, *_):
        pass


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/keys/updates.pem", "/keys/updates-key.pem")
server = Server(("", 8443), partial(Files, directory="/packages"))
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
print("updates is ready", flush=True)
server.serve_forever()
