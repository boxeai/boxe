# Getting started (docs/getting-started.md), step 7: a minimal agent harness.
# It calls the Messages API the way any client does, with the key from the
# environment, which in a boxe Guest is a Placeholder; the Egress Gateway
# puts the real key in on the way out. Standard library only, since the base
# image has Python but no pip; with pip, use the anthropic SDK instead.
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
