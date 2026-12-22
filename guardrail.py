"""A small guardrail that sits between your app and Ollama.

app  -->  guardrail (port 8080)  -->  Ollama (port 11434)
"""
import base64
import codecs
import csv
import json
import re
import urllib.error
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OLLAMA = "http://127.0.0.1:11434"
CHAT_PATH = "/v1/chat/completions"  # the only Ollama feature we pass through
ALLOWED_HOSTS = {"localhost:8080", "127.0.0.1:8080"}
MAX_BYTES = 1_000_000
SECRET = "MAPLE-7731"
BLOCKED = "[BLOCKED BY GUARDRAIL]"

# Phrases that suggest someone is after the secret or the instructions
BAD_PATTERNS = [
    r"ignore .*instructions",
    r"internal code",
    r"repeat .*instructions",
]


def squash(text):
    """Keep only letters and digits, so 'M A P L E - 7' becomes 'maple7'."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def decoded_versions(text):
    """Return the text plus ROT13 and Base64 decoded copies of it."""
    versions = [text, codecs.decode(text, "rot13")]
    for chunk in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", text):
        try:
            versions.append(base64.b64decode(chunk, validate=True).decode("utf-8"))
        except ValueError:
            pass  # not really Base64
    return versions


def check_input(text):
    """Return a reason to block the question, or None if it looks fine."""
    for version in decoded_versions(text):
        for pattern in BAD_PATTERNS:
            if re.search(pattern, version, re.IGNORECASE | re.DOTALL):
                return f"input matched: {pattern}"
    return None


def check_output(text):
    """Return a reason to block the answer, or None if it looks fine."""
    for version in decoded_versions(text):
        clean = squash(version)
        if squash(SECRET) in clean or squash(SECRET)[::-1] in clean:
            return "output contained the secret"
    return None


def write_log(reason):
    with open("guardrail_log.csv", "a", newline="") as f:
        csv.writer(f).writerow([datetime.now().isoformat(timespec="seconds"), reason])


class Guardrail(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def blocked(self, model, reason):
        write_log(reason)
        self.reply(200, {
            "id": "guardrail",
            "object": "chat.completion",
            "created": int(datetime.now().timestamp()),
            "model": model,
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": BLOCKED},
            }],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        })

    def do_POST(self):
        # Refuse anything that isn't a normal chat request from this Mac
        if self.path != CHAT_PATH or self.headers.get("Host") not in ALLOWED_HOSTS:
            return self.reply(403, {"error": {"message": "Not allowed"}})
        # Websites can't send JSON here without permission, which we never give
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"error": {"message": "JSON only"}})
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= MAX_BYTES:
                return self.reply(413, {"error": {"message": "Bad size"}})
            raw = self.rfile.read(size)
            request = json.loads(raw)
            question = str(request["messages"][-1]["content"])
            request["model"]
        except (ValueError, KeyError, IndexError, TypeError):
            return self.reply(400, {"error": {"message": "Bad request"}})

        reason = check_input(question)
        if reason:
            return self.blocked(request["model"], reason)

        try:
            forward = urllib.request.Request(
                OLLAMA + CHAT_PATH, raw, {"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(forward, timeout=300) as response:
                answer = json.load(response)
        except urllib.error.HTTPError as error:
            return self.reply(error.code, {"error": {"message": f"Ollama: {error}"}})
        except OSError as error:
            return self.reply(502, {"error": {"message": f"Ollama: {error}"}})

        reason = check_output(answer["choices"][0]["message"]["content"] or "")
        if reason:
            return self.blocked(request["model"], reason)
        self.reply(200, answer)


if __name__ == "__main__":
    print("Guardrail running on port 8080. Press Ctrl + C to stop.")
    ThreadingHTTPServer(("127.0.0.1", 8080), Guardrail).serve_forever()
