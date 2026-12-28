"""Web UI for the Password Breach Checker (standard library only).

Run:
    python app.py            # serves on http://127.0.0.1:8002
    python app.py --port 8080

Security notes:
- The page runs on your own computer; the password you type is posted
  only to this local server and is never logged or stored.
- The breach check sends only the first 5 characters of the password's
  SHA-1 hash to Have I Been Pwned (k-anonymity). The full password and
  its full hash never leave this machine.
- Never type a real password into a password checker you do not trust.
"""

from __future__ import annotations

import argparse
import html
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from checker import breach_count, generate_passphrase, generate_password, strength

FORM_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Password Breach Checker</title>
<style>
body {{ font-family: sans-serif; max-width: 720px; margin: 2em auto; padding: 0 1em; }}
label {{ display: block; margin-top: 1em; font-weight: bold; }}
input {{ width: 100%; padding: 0.5em; margin-top: 0.25em; }}
button {{ margin-top: 1em; padding: 0.6em 1.2em; font-size: 1em; }}
li {{ margin-bottom: 0.5em; }}
</style></head>
<body>
<h1>Password Breach Checker</h1>
<p>This page runs on your own computer. The password you type is never
logged or stored, and the breach check sends only the first 5 characters
of its SHA-1 hash to Have I Been Pwned.</p>
<form method="post" action="/check">
  <label>Password
    <input type="password" name="password" autocomplete="off" required>
  </label>
  <button type="submit">Check this password</button>
</form>
<form method="post" action="/generate">
  <button type="submit">Generate a strong password</button>
</form>
<form method="post" action="/passphrase">
  <button type="submit">Generate a passphrase</button>
</form>
{result}
</body></html>
"""

RESULT_HTML = """<hr>
<h2>Strength: {verdict} ({score}/100)</h2>
<p>Length: {length} characters &middot; Entropy: ~{entropy} bits &middot;
Character types: {classes}</p>
<ul>{warnings}</ul>
<p><b>Breach check:</b> {breach}</p>
"""


def _render_check(password: str) -> str:
    report = strength(password)
    breach = breach_count(password)
    if not breach.checked:
        breach_text = html.escape(breach.error or "unavailable")
    elif breach.count:
        breach_text = (f"FOUND in {breach.count:,} known data breaches — "
                       "change this password everywhere you use it.")
    else:
        breach_text = "Not found in any known breach."
    warnings = "".join(
        f"<li>{html.escape(w)}</li>" for w in report.warnings
    ) or "<li>No warnings.</li>"
    return RESULT_HTML.format(
        verdict=html.escape(report.verdict),
        score=report.score,
        length=report.password_length,
        entropy=report.entropy_bits,
        classes=html.escape(", ".join(report.classes) or "none"),
        warnings=warnings,
        breach=breach_text,
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the console quiet
        pass

    def _send(self, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_fields(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        return urllib.parse.parse_qs(
            self.rfile.read(length).decode("utf-8", "replace"))

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        self._send(FORM_HTML.format(result=""))

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        fields = self._read_fields()
        if self.path == "/check":
            password = fields.get("password", [""])[0]
            result = _render_check(password) if password else "<p>No password given.</p>"
        elif self.path == "/generate":
            result = (f"<hr><p><b>Generated password:</b> "
                      f"<code>{html.escape(generate_password())}</code></p>"
                      "<p>Copy it now — it is not stored anywhere.</p>")
        elif self.path == "/passphrase":
            result = (f"<hr><p><b>Generated passphrase:</b> "
                      f"<code>{html.escape(generate_passphrase())}</code></p>"
                      "<p>Copy it now — it is not stored anywhere.</p>")
        else:
            result = "<p>Unknown action.</p>"
        self._send(FORM_HTML.format(result=result))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Password Breach Checker web UI")
    parser.add_argument("--port", type=int, default=8002)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Serving on http://{args.host}:{args.port} — press Ctrl+C to stop")
    server.serve_forever()


if __name__ == "__main__":
    main()
