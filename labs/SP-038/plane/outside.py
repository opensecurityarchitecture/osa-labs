"""A site on the lab's internet that hands out the files of one folder: the maker's updates, or the news of flaws."""

import os
import ssl
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class Files(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


server = ThreadingHTTPServer(("", 8443), partial(Files, directory="/files"))
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/keys/site.pem", "/keys/site-key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
print(os.environ["NAME"], "is ready", flush=True)
server.serve_forever()
