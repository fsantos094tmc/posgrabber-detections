"""Lab-only HTTP listener. Answers every POST; sets an inert 'response=' cookie.

The cookie value is a literal placeholder. It is not a command and nothing parses it.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200)
        # The 'nocookie' case lets us show rule 2 needs the cookie, not just the beacon.
        if "case=second_cookie" in self.path:
            self.send_header("Set-Cookie", "session=abc; Path=/")
        if "case=lookalike_cookie" in self.path:
            self.send_header("Set-Cookie", "xresponse=LAB-PLACEHOLDER")
        elif "case=nocookie" not in self.path:
            self.send_header("Set-Cookie", "response=LAB-PLACEHOLDER")
        self.send_header("Content-Length", "0")
        self.end_headers()


HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
