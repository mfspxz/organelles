#!/usr/bin/env python3
"""Lane 6 fixture server — one process, three fixture surfaces.

  * plain HTTP echo for ref-https-transport (GET /echo)
  * Cloudflare KV REST shape for ref-cf-storage
    (/accounts/<acct>/storage/kv/namespaces/<ns>/values/<key>)
  * Mem0 v1 shape for ref-mem0-client (/v1/memories/)

Usage: fixture_server.py <port_file> <request_log>
Binds 127.0.0.1 on an ephemeral port, writes the port to <port_file>,
appends one line per request to <request_log>. Serves until killed.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

KV = {}
MEM0_RECORD = {
    "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "memory": "lane6 fixture memory record",
    "user_id": "lane6",
    "metadata": {"source": "lane6-fixture"},
    "categories": ["fixture"],
    "created_at": "2026-12-04T00:00:00Z",
    "updated_at": "2026-12-04T00:00:00Z",
}
ADD_V1_RESPONSE = [{
    "message": "Memory processing has been queued for background execution",
    "status": "PENDING",
    "event_id": "11111111-2222-3333-4444-555555555555",
}]

LOG = open(sys.argv[2], "a", buffering=1)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, method):
        u = urlparse(self.path)
        LOG.write(f"{method} {self.path}\n")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        parts = [p for p in u.path.split("/") if p]

        if u.path == "/echo":
            return self._send(200, "lane6-ht-fixture", "text/plain")

        # Cloudflare KV: accounts/<a>/storage/kv/namespaces/<ns>/values/<key>
        if len(parts) == 8 and parts[0] == "accounts" and parts[2] == "storage":
            ns, key = parts[5], parts[7]
            if method == "PUT":
                KV[(ns, key)] = body
                return self._send(200, {"success": True, "errors": [],
                                         "messages": [], "result": None})
            if method == "GET":
                v = KV.get((ns, key))
                if v is None:
                    return self._send(404, {"success": False,
                                            "errors": [{"code": 10009,
                                                        "message": "key not found"}],
                                            "messages": [], "result": None})
                return self._send(200, v, "application/octet-stream")
            if method == "DELETE":
                KV.pop((ns, key), None)
                return self._send(200, {"success": True, "errors": [],
                                         "messages": [], "result": None})

        # Mem0 v1
        if u.path == "/v1/memories/" and method == "GET":
            return self._send(200, [MEM0_RECORD])
        if u.path == "/v1/memories/" and method == "POST":
            return self._send(200, ADD_V1_RESPONSE)
        if u.path == "/v1/memories/search/" and method == "POST":
            return self._send(200, {"results": [MEM0_RECORD]})

        return self._send(404, {"error": "no fixture route"})

    do_GET = lambda s: s._route("GET")
    do_PUT = lambda s: s._route("PUT")
    do_POST = lambda s: s._route("POST")
    do_DELETE = lambda s: s._route("DELETE")


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
with open(sys.argv[1], "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
