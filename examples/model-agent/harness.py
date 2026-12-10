# Minimal agent harness for the model-agent walkthrough (stdlib only).
# Uses the Placeholder ANTHROPIC_API_KEY from the Guest environment.
#
#   python3 harness.py "Say hello in five words."
import json, os, sys, urllib.request

base = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com")
body = {
    "model": os.environ.get("MODEL", "claude-opus-5-5"),
    "max_tokens": 64,
    "messages": [{"role": "user", "content": " ".join(sys.argv[1:]) or "Say hello."}],
}
req = urllib.request.Request(
    base + "/v1/messages",
    data=json.dumps(body).encode(),
    headers={
        "x-api-key": os.environ["ANTHROPIC_API_KEY"],
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    },
    method="POST",
)
try:
    with urllib.request.urlopen(req, timeout=60) as resp:
        reply = json.load(resp)
except urllib.error.HTTPError as e:
    sys.exit(f"HTTP {e.code} {e.headers.get('boxe-deny-reason') or ''}: {e.read().decode(errors='replace')}")
print("".join(part.get("text", "") for part in reply.get("content", [])))
