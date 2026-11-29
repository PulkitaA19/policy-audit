import os
import boto3
from botocore.exceptions import BotoCoreError, ClientError

from verifier import verify_fix

# Uses the APAC cross-region inference profile in Mumbai (ap-south-1),
# which works without Marketplace EULA blocks.
DEFAULT_MODEL_ID = "apac.amazon.nova-lite-v1:0"
DEFAULT_REGION = "ap-south-1"


def _build_prompt(violation, retry_reason=None):
    fmt = "JSON" if violation["rule_id"].startswith("IAM-") else "YAML"
    prompt = (
        f"You are a cloud and container security engineer.\n"
        f"The following {fmt} fragment failed security rule {violation['rule_id']}: "
        f"{violation['message']}\n\n"
        f"Offending fragment:\n"
        f"{violation['fragment']}\n\n"
        f"Return ONLY a fixed, least-privilege version of this exact {fmt} fragment "
        f"that resolves {violation['rule_id']}. Do not include explanations or extra text."
    )
    if retry_reason:
        prompt += (
            f"\n\nYour previous response failed verification ({retry_reason}). "
            f"Return valid raw {fmt} only."
        )
    return prompt


def propose_fix(violation, model_id=None, region=None, retry_reason=None):
    model = model_id or os.getenv("BEDROCK_MODEL_ID", DEFAULT_MODEL_ID)
    aws_region = region or os.getenv("AWS_REGION", DEFAULT_REGION)

    client = boto3.client("bedrock-runtime", region_name=aws_region)
    prompt = _build_prompt(violation, retry_reason=retry_reason)

    try:
        response = client.converse(
            modelId=model,
            messages=[
                {
                    "role": "user",
                    "content": [{"text": prompt}],
                }
            ],
            inferenceConfig={
                "maxTokens": 512,
                "temperature": 0.0,
            },
        )
        return response["output"]["message"]["content"][0]["text"].strip()
    except (ClientError, BotoCoreError) as e:
        return f"[Bedrock error: {e}]"


def get_verified_fix(violation, model_id=None, region=None):
    raw = propose_fix(violation, model_id=model_id, region=region)
    if raw.startswith("[Bedrock error:"):
        return {
            "verified": False,
            "status": "[UNVERIFIED - manual review needed]",
            "reason": raw,
            "patch": raw,
        }

    ok, reason, cleaned = verify_fix(violation, raw)

    # Allow at most 1 retry if the first response failed to parse
    if not ok and (reason.startswith("Invalid JSON") or reason.startswith("Invalid YAML")):
        raw = propose_fix(violation, model_id=model_id, region=region, retry_reason=reason)
        if not raw.startswith("[Bedrock error:"):
            ok, reason, cleaned = verify_fix(violation, raw)

    return {
        "verified": ok,
        "status": "[VERIFIED]" if ok else "[UNVERIFIED - manual review needed]",
        "reason": reason,
        "patch": cleaned,
    }