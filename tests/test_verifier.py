import fixer
from verifier import verify_fix


def test_verify_valid_iam_fix_with_code_fences():
    violation = {"rule_id": "IAM-001", "file": "iam.json"}
    raw = """```json
{
  "Sid": "ScopedS3",
  "Effect": "Allow",
  "Action": ["s3:GetObject"],
  "Resource": "arn:aws:s3:::my-bucket/*"
}
```"""
    ok, reason, cleaned = verify_fix(violation, raw)
    assert ok is True
    assert reason == "OK"
    assert not cleaned.startswith("```")


def test_verify_invalid_json_fails():
    violation = {"rule_id": "IAM-001", "file": "iam.json"}
    ok, reason, _ = verify_fix(violation, "{not valid json")
    assert ok is False
    assert reason.startswith("Invalid JSON")


def test_verify_fix_that_still_triggers_rule_fails():
    violation = {"rule_id": "IAM-002", "file": "iam.json"}
    raw = '{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}'
    ok, reason, _ = verify_fix(violation, raw)
    assert ok is False
    assert "IAM-002" in reason


def test_verify_valid_compose_fix():
    violation = {"rule_id": "DOC-001", "file": "docker-compose.yml"}
    raw = """```yaml
web:
  image: nginx:1.27
  privileged: false
  user: "1000:1000"
```"""
    ok, reason, _ = verify_fix(violation, raw)
    assert ok is True
    assert reason == "OK"


def test_get_verified_fix_retries_once_on_parse_error(monkeypatch):
    calls = []
    responses = [
        "{broken json",
        '{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::app/*"}',
    ]

    def fake_propose_fix(violation, model_id=None, region=None, retry_reason=None):
        calls.append(retry_reason)
        return responses.pop(0)

    monkeypatch.setattr(fixer, "propose_fix", fake_propose_fix)

    violation = {
        "rule_id": "IAM-001",
        "file": "iam.json",
        "message": 'Wildcard Action ("*") grants all permissions.',
        "fragment": '{"Effect": "Allow", "Action": "*", "Resource": "*"}',
    }
    result = fixer.get_verified_fix(violation)

    assert result["verified"] is True
    assert result["status"] == "[VERIFIED]"
    assert len(calls) == 2
    assert calls[0] is None
    assert calls[1].startswith("Invalid JSON")


def test_get_verified_fix_marks_unverified_when_rule_still_fails(monkeypatch):
    def fake_propose_fix(violation, model_id=None, region=None, retry_reason=None):
        return '{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}'

    monkeypatch.setattr(fixer, "propose_fix", fake_propose_fix)

    violation = {
        "rule_id": "IAM-002",
        "file": "iam.json",
        "message": 'Wildcard Resource ("*") applies to all AWS resources.',
        "fragment": '{"Effect": "Allow", "Action": "*", "Resource": "*"}',
    }
    result = fixer.get_verified_fix(violation)

    assert result["verified"] is False
    assert result["status"] == "[UNVERIFIED - manual review needed]"