"""Step 4: post the audit as a PR comment."""
import re

from .common import gh

SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
STATUS = {
    "validated": "✅ validated (syntax + independent re-scan)",
    "unverified": "⚠️ unverified - review carefully",
    "skipped": "⏭️ skipped",
    "error": "❌ patch generation failed",
}


def _fence(text):
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def build_body(event):
    patches = {p["path"]: p for p in event.get("patches", [])}
    lines = [f"## 🛡️ PatchGuard: {event['finding_count']} issue(s) found · risk score {event['risk_score']}", ""]
    for g in event["groups"]:
        lines += [f"### `{g['path']}`", "", "| Severity | CWE | Issue |", "|---|---|---|"]
        for f in g["findings"]:
            lines.append(f"| {SEV_ICON[f['severity']]} {f['severity']} | {f['cwe']} | {f['title']} |")
        lines.append("")
        for f in g["findings"]:
            lines.append(f"- **{f['cwe']}**: {f['explanation']}")
        p = patches.get(g["path"])
        if p:
            lines += ["", f"**Suggested fix:** {STATUS.get(p['status'], p['status'])}"]
            if p.get("note"):
                lines.append(f"> {p['note']}")
            if p.get("diff"):
                fence = _fence(p["diff"])
                lines += ["", "<details><summary>View patch</summary>", "", f"{fence}diff", p["diff"], fence, "", "</details>"]
        lines.append("")
    lines.append("<sub>Automated by PatchGuard. AI-generated patches can be wrong - review before merging.</sub>")
    return "\n".join(lines)[:60000]


def handler(event, ctx):
    r = gh("POST", f"/repos/{event['repo']}/issues/{event['pr_number']}/comments", {"body": build_body(event)})
    return {**event, "comment_url": r.get("html_url", "")}
