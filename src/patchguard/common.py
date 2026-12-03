"""Shared helpers: secrets, GitHub REST (stdlib only), Bedrock Converse."""
import json
import os
import urllib.error
import urllib.request

import boto3

SEVERITY_WEIGHT = {"critical": 10, "high": 7, "medium": 4, "low": 1}
_cache = {}


def _client(name):
    if name not in _cache:
        _cache[name] = boto3.client(name)
    return _cache[name]


def secret():
    """{'github_token': ..., 'webhook_secret': ...} from Secrets Manager."""
    if "secret" not in _cache:
        raw = _client("secretsmanager").get_secret_value(SecretId=os.environ["SECRET_ID"])["SecretString"]
        _cache["secret"] = json.loads(raw)
    return _cache["secret"]


def gh(method, path, body=None):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"Bearer {secret()['github_token']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "patchguard",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            data = r.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"GitHub {e.code} {method} {path}: {e.read()[:300]!r}")
    return json.loads(data) if data else {}


def _gemini(system, user, max_tokens, json_mode):
    # Plain REST via urllib: no google-genai package, so nothing extra to bundle into the Lambda zip.
    # Thinking models count reasoning tokens against the output budget, so keep a generous floor.
    cfg = {"temperature": 0, "maxOutputTokens": max(max_tokens, 8192)}
    if json_mode:
        cfg["responseMimeType"] = "application/json"
    body = {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": cfg,
    }
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{os.environ['MODEL_ID']}:generateContent",
        method="POST",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": secret()["gemini_api_key"]},
    )
    try:
        with urllib.request.urlopen(req, timeout=100) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Gemini {e.code}: {e.read()[:300]!r}")
    cands = data.get("candidates") or []
    if not cands or "content" not in cands[0]:
        raise RuntimeError(f"Gemini returned no content: {str(data.get('promptFeedback') or data)[:200]}")
    parts = cands[0]["content"].get("parts", [])
    return "".join(p.get("text", "") for p in parts if not p.get("thought"))


def llm(system, user, max_tokens=4096, json_mode=False):
    """Provider switch: LLM_PROVIDER=bedrock (default) or gemini."""
    if os.environ.get("LLM_PROVIDER", "bedrock") == "gemini":
        return _gemini(system, user, max_tokens, json_mode)
    r = _client("bedrock-runtime").converse(
        modelId=os.environ["MODEL_ID"],
        system=[{"text": system}],
        messages=[{"role": "user", "content": [{"text": user}]}],
        inferenceConfig={"maxTokens": max_tokens, "temperature": 0},
    )
    return r["output"]["message"]["content"][0]["text"]


def parse_json(text):
    s, e = text.find("{"), text.rfind("}")
    if s < 0 or e < 0:
        raise ValueError("model returned no JSON")
    return json.loads(text[s:e + 1])


def risk_score(findings):
    return sum(SEVERITY_WEIGHT.get(f.get("severity", "medium"), 4) for f in findings)
