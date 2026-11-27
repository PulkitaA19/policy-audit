import json


def _as_list(val):
    if isinstance(val, list):
        return val
    return [val]


def check_iam_policy(policy, filepath):
    violations = []
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for idx, stmt in enumerate(statements):
        # Only flag Allow statements; Deny with "*" is usually intentional
        if stmt.get("Effect") != "Allow":
            continue

        sid = stmt.get("Sid", f"Statement[{idx}]")
        fragment = json.dumps(stmt, indent=2)

        actions = _as_list(stmt.get("Action", []))
        if "*" in actions:
            violations.append({
                "rule_id": "IAM-001",
                "file": filepath,
                "target": sid,
                "message": 'Wildcard Action ("*") grants all permissions.',
                "fragment": fragment,
            })

        resources = _as_list(stmt.get("Resource", []))
        if "*" in resources:
            violations.append({
                "rule_id": "IAM-002",
                "file": filepath,
                "target": sid,
                "message": 'Wildcard Resource ("*") applies to all AWS resources.',
                "fragment": fragment,
            })

    return violations


def check_compose(compose_data, filepath):
    import yaml

    violations = []
    services = compose_data.get("services") or {}

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue

        fragment = yaml.safe_dump({svc_name: svc}, sort_keys=False).strip()

        # DOC-001: privileged container
        if svc.get("privileged") is True:
            violations.append({
                "rule_id": "DOC-001",
                "file": filepath,
                "target": svc_name,
                "message": "Container runs with privileged: true.",
                "fragment": fragment,
            })

        # DOC-002: docker.sock mount (checks both short string and long dict syntax)
        volumes = svc.get("volumes") or []
        for vol in volumes:
            vol_str = vol if isinstance(vol, str) else str(vol.get("source", ""))
            if "docker.sock" in vol_str:
                violations.append({
                    "rule_id": "DOC-002",
                    "file": filepath,
                    "target": svc_name,
                    "message": "Container mounts the host docker.sock.",
                    "fragment": fragment,
                })
                break

        # DOC-003: root user or no user specified
        # Simplified check: assumes missing `user:` means the image defaults to root,
        # since we don't inspect the Dockerfile or base image here.
        user = svc.get("user")
        if user is None or str(user).strip() in ("root", "0", "0:0"):
            violations.append({
                "rule_id": "DOC-003",
                "file": filepath,
                "target": svc_name,
                "message": "Service runs as root or does not specify a non-root user.",
                "fragment": fragment,
            })

        # DOC-004: host networking
        if svc.get("network_mode") == "host":
            violations.append({
                "rule_id": "DOC-004",
                "file": filepath,
                "target": svc_name,
                "message": "Service uses network_mode: host.",
                "fragment": fragment,
            })

    return violations