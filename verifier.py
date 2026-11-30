import json
import re
import yaml

from rules import check_iam_policy, check_compose


def strip_code_fences(text):
    cleaned = text.strip()
    # Remove opening ```json / ```yaml / ``` and closing ```
    cleaned = re.sub(r"^```[a-zA-Z]*\n?", "", cleaned)
    cleaned = re.sub(r"\n?```$", "", cleaned)
    return cleaned.strip()


def verify_fix(violation, raw_suggestion):
    cleaned = strip_code_fences(raw_suggestion)
    rule_id = violation["rule_id"]

    if rule_id.startswith("IAM-"):
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as e:
            return False, f"Invalid JSON: {e.msg}", cleaned

        if not isinstance(parsed, dict):
            return False, "Expected a JSON object for IAM statement", cleaned

        # Handle either a single Statement object or a full policy wrapper
        policy = parsed if "Statement" in parsed else {"Statement": [parsed]}
        remaining = check_iam_policy(policy, violation["file"])

    else:
        try:
            parsed = yaml.safe_load(cleaned)
        except yaml.YAMLError as e:
            return False, f"Invalid YAML: {e}", cleaned

        if not isinstance(parsed, dict):
            return False, "Expected a YAML mapping for compose service", cleaned

        compose_data = parsed if "services" in parsed else {"services": parsed}
        remaining = check_compose(compose_data, violation["file"])

    still_triggered = any(v["rule_id"] == rule_id for v in remaining)
    if still_triggered:
        return False, f"Suggested fix still triggers {rule_id}", cleaned

    return True, "OK", cleaned