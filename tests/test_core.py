import base64, hashlib, hmac, json, os, sys, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.update(AWS_DEFAULT_REGION="us-east-1", MODEL_ID="x", SECRET_ID="x", TABLE_NAME="x")

from patchguard import analyze, comment, common, patch, webhook  # noqa: E402

ORIG = 'import os\n\ndef read(n):\n    return open(os.path.join("/srv", n)).read()\n'
FIXED = ('import os\n\ndef read(n):\n    p = os.path.realpath(os.path.join("/srv", n))\n'
         '    if not p.startswith("/srv/"):\n        raise ValueError("bad path")\n    return open(p).read()\n')
FINDING = {"file": "a.py", "cwe": "CWE-22", "severity": "high", "title": "Path traversal",
           "explanation": "x", "snippet": "y"}


class Core(unittest.TestCase):
    def test_signature(self):
        body = '{"a":1}'
        sig = "sha256=" + hmac.new(b"s", body.encode(), hashlib.sha256).hexdigest()
        self.assertTrue(webhook.verify(body, sig, "s"))
        self.assertFalse(webhook.verify(body, sig, "other"))
        self.assertFalse(webhook.verify(body, "", "s"))

    def test_extract_code(self):
        self.assertEqual(patch.extract_code("hi\n```python\nx=1\n```\nbye"), "x=1\n")

    def test_validate_rejects_syntax_error(self):
        ok, why = patch.validate("a.py", ORIG, "def (:\n", [FINDING])
        self.assertFalse(ok); self.assertIn("syntax", why)

    def test_validate_rescan(self):
        with mock.patch.object(patch, "llm", return_value='{"remaining":[],"new_issues":[]}'):
            self.assertTrue(patch.validate("a.py", ORIG, FIXED, [FINDING])[0])
        with mock.patch.object(patch, "llm", return_value='{"remaining":[{"cwe":"CWE-22","reason":"still"}]}'):
            self.assertFalse(patch.validate("a.py", ORIG, FIXED, [FINDING])[0])

    def test_patch_handler(self):
        meta = {"content": base64.b64encode(ORIG.encode()).decode()}
        replies = iter(["```python\n" + FIXED + "```", '{"remaining":[],"new_issues":[]}'])
        with mock.patch.object(patch, "gh", return_value=meta), mock.patch.object(patch, "llm", lambda *a, **k: next(replies)):
            out = patch.handler({"repo": "o/r", "head_sha": "abc", "path": "a.py", "findings": [FINDING]}, None)
        self.assertEqual(out["status"], "validated"); self.assertIn("+    if not p.startswith", out["diff"])

    def test_analyze_and_comment(self):
        reply = json.dumps({"findings": [FINDING, {**FINDING, "file": "ghost.py"}]})
        with mock.patch.object(analyze, "llm", return_value="```json\n" + reply + "\n```"):
            st = analyze.handler({"repo": "o/r", "pr_number": 1, "head_sha": "abcdef12", "files": [{"path": "a.py", "patch": "+x"}]}, None)
        self.assertEqual(st["finding_count"], 1); self.assertEqual(st["risk_score"], 7)
        body = comment.build_body({**st, "patches": [{"path": "a.py", "status": "validated", "diff": "-a\n+b\n", "note": ""}]})
        self.assertIn("CWE-22", body); self.assertIn("```diff", body)

    def test_gemini_provider(self):
        resp = mock.MagicMock()
        resp.read.return_value = json.dumps({"candidates": [{"content": {"parts": [
            {"text": "hidden", "thought": True}, {"text": '{"findings":[]}'}]}}]}).encode()
        resp.__enter__.return_value = resp
        with mock.patch.dict(os.environ, {"LLM_PROVIDER": "gemini"}), \
             mock.patch.object(common, "secret", return_value={"gemini_api_key": "k"}), \
             mock.patch("urllib.request.urlopen", return_value=resp) as uo:
            out = common.llm("sys", "usr", json_mode=True)
        self.assertEqual(out, '{"findings":[]}')
        req = uo.call_args[0][0]
        self.assertEqual(req.get_header("X-goog-api-key"), "k")
        self.assertEqual(json.loads(req.data)["generationConfig"]["responseMimeType"], "application/json")


if __name__ == "__main__":
    unittest.main()
