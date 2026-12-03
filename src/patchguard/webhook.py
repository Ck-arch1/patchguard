"""API Gateway -> Lambda. Verify GitHub signature, start the workflow, return 202 fast."""
import base64
import hashlib
import hmac
import json
import os

import boto3

from . import common

SCANNED_ACTIONS = {"opened", "synchronize", "reopened"}


def verify(body: str, signature: str, secret: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature or "")


def _resp(code, msg=""):
    return {"statusCode": code, "body": json.dumps({"message": msg})}


def handler(event, ctx):
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode()

    if not verify(body, headers.get("x-hub-signature-256", ""), common.secret()["webhook_secret"]):
        return _resp(401, "bad signature")
    if headers.get("x-github-event") != "pull_request":
        return _resp(202, "ignored event")

    payload = json.loads(body)
    if payload.get("action") not in SCANNED_ACTIONS:
        return _resp(202, "ignored action")

    pr = payload["pull_request"]
    state = {
        "repo": payload["repository"]["full_name"],
        "pr_number": pr["number"],
        "head_sha": pr["head"]["sha"],
        "title": pr["title"],
    }
    # Deterministic name => GitHub redeliveries of the same commit are deduplicated by Step Functions.
    name = f"{state['repo'].replace('/', '_')}-{state['pr_number']}-{state['head_sha'][:12]}"[:80]
    sfn = boto3.client("stepfunctions")
    try:
        sfn.start_execution(stateMachineArn=os.environ["STATE_MACHINE_ARN"], name=name, input=json.dumps(state))
    except sfn.exceptions.ExecutionAlreadyExists:
        return _resp(200, "already scanning")
    return _resp(202, "scan started")
