from rules import check_iam_policy, check_compose


def test_iam_wildcard_action_and_resource():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "BadAdmin",
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
            }
        ],
    }
    violations = check_iam_policy(policy, "iam.json")
    rule_ids = [v["rule_id"] for v in violations]
    assert "IAM-001" in rule_ids
    assert "IAM-002" in rule_ids


def test_iam_least_privilege_passes():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ScopedRead",
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::my-bucket/*"],
            }
        ],
    }
    assert check_iam_policy(policy, "iam.json") == []


def test_iam_deny_wildcard_is_allowed():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ExplicitDenyAll",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
            }
        ],
    }
    assert check_iam_policy(policy, "iam.json") == []


def test_compose_flags_all_four_rules():
    compose = {
        "services": {
            "app": {
                "image": "nginx:1.27",
                "privileged": True,
                "network_mode": "host",
                "user": "root",
                "volumes": ["/var/run/docker.sock:/var/run/docker.sock"],
            }
        }
    }
    violations = check_compose(compose, "docker-compose.yml")
    rule_ids = {v["rule_id"] for v in violations}
    assert rule_ids == {"DOC-001", "DOC-002", "DOC-003", "DOC-004"}


def test_compose_missing_user_flags_doc_003():
    compose = {
        "services": {
            "app": {
                "image": "nginx:1.27",
                "ports": ["8080:80"],
            }
        }
    }
    violations = check_compose(compose, "docker-compose.yml")
    assert [v["rule_id"] for v in violations] == ["DOC-003"]


def test_compose_clean_service_passes():
    compose = {
        "services": {
            "app": {
                "image": "nginx:1.27",
                "user": "1000:1000",
                "ports": ["8080:80"],
            }
        }
    }
    assert check_compose(compose, "docker-compose.yml") == []