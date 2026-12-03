"""Step 5: persist the scan + roll up repo risk and CWE trends in DynamoDB."""
import os
from datetime import datetime, timezone

import boto3


def handler(event, ctx):
    t = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    repo, now = event["repo"], datetime.now(timezone.utc).isoformat()
    findings = event.get("findings", [])
    patches = event.get("patches", [])
    validated = sum(1 for p in patches if p.get("status") == "validated")

    t.put_item(Item={
        "repo": repo,
        "sk": f"PR#{int(event['pr_number']):06d}#{event['head_sha'][:8]}",
        "ts": now,
        "title": event.get("title", ""),
        "risk_score": int(event.get("risk_score", 0)),
        "findings": findings,
        "patch_status": {p["path"]: p["status"] for p in patches},
    })
    t.update_item(
        Key={"repo": repo, "sk": "SUMMARY"},
        UpdateExpression="ADD vuln_count :c, risk_score :r, prs_scanned :one, patches_validated :v SET last_scan = :t",
        ExpressionAttributeValues={":c": len(findings), ":r": int(event.get("risk_score", 0)),
                                   ":one": 1, ":v": validated, ":t": now},
    )
    for cwe in {f["cwe"] for f in findings}:
        t.update_item(
            Key={"repo": repo, "sk": f"CWE#{cwe}"},
            UpdateExpression="ADD hits :n SET last_seen = :t",
            ExpressionAttributeValues={":n": sum(1 for f in findings if f["cwe"] == cwe), ":t": now},
        )
    return {k: event[k] for k in ("repo", "pr_number", "risk_score") if k in event}
