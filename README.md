# PatchGuard

GitHub PR webhook -> API Gateway -> Lambda -> Step Functions (FetchDiff -> Analyze -> Map[Patch+Validate] -> Comment -> Record) -> DynamoDB.

## Deploy
1. **Bedrock**: enable model access in your region; copy the exact model / inference-profile ID.
2. **GitHub**: fine-grained token on the target repo (Contents: read, Pull requests: read & write).
3. **Secret**:
   ```
   aws secretsmanager create-secret --name patchguard/github \
     --secret-string '{"github_token":"ghp_...","webhook_secret":"<random string>"}'
   ```
4. **Deploy**: `sam build && sam deploy --guided` (set `ModelId`).
5. **Webhook**: repo Settings -> Webhooks -> payload URL = `WebhookUrl` output, content type `application/json`, same secret, event "Pull requests" only.
6. **Demo**: open a PR adding `demo/vulnerable_app.py`. Watch the execution in the Step Functions console, then the PR comment.

## Use Gemini instead of Bedrock
Get a key at aistudio.google.com, then add it to the secret and deploy with the Gemini provider:
```
aws secretsmanager put-secret-value --secret-id patchguard/github \
  --secret-string '{"github_token":"...","webhook_secret":"...","gemini_api_key":"..."}'
sam deploy --guided   # LlmProvider=gemini, ModelId=gemini-3.5-flash (check ai.google.dev/gemini-api/docs/models for current IDs)
```

## Test locally (no AWS)
`python tests/test_core.py`

## DynamoDB layout (table keys: `repo`, `sk`)
- `PR#<num>#<sha8>`: one item per scan (findings, risk, patch status)
- `SUMMARY`: running totals (vuln_count, risk_score, prs_scanned, patches_validated)
- `CWE#<id>`: hit counts per vulnerability class (trend data)
