"""Step 1: pull the PR's changed, scannable files."""
from .common import gh

SCAN_EXT = (".py", ".js", ".ts", ".java", ".php", ".rb", ".go")
MAX_FILES = 8
MAX_PATCH_CHARS = 20_000  # keep Step Functions state well under its 256KB limit


def handler(event, ctx):
    files = gh("GET", f"/repos/{event['repo']}/pulls/{event['pr_number']}/files?per_page=100")
    out = [
        {"path": f["filename"], "patch": f["patch"][:MAX_PATCH_CHARS]}
        for f in files
        if f["status"] != "removed" and f["filename"].endswith(SCAN_EXT) and f.get("patch")
    ]
    return {**event, "files": out[:MAX_FILES]}
