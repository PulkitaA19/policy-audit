<div align="center">

# 🛡️ PolicyAudit

**A Python CLI and GitHub Actions gate that scans AWS IAM policies and `docker-compose.yml` files for risky misconfigurations, with optional AI-drafted fixes from Amazon Bedrock.**

![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white)
![AWS Bedrock](https://img.shields.io/badge/Amazon%20Bedrock-Nova%20Lite-FF9900?logo=amazonaws&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)
![Docker](https://img.shields.io/badge/Scans-Docker%20Compose-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-12%20offline%20unit%20tests-brightgreen)
![Focus](https://img.shields.io/badge/Focus-DevSecOps-critical)

[Core Idea](#-the-core-idea) • [How It Works](#-how-it-works) • [Rules](#-rules-checked) • [Quick Start](#-quick-start) • [AWS Setup](#-aws--bedrock-setup) • [CI Gate](#-github-actions-ci-gate) • [Limitations](#-known-limitations)

</div>

---

## 💡 The Core Idea

> **Deterministic code decides pass or fail. The AI never does.**

Plain Python rules decide whether a file is safe, so an LLM can't hallucinate a clean scan. When you pass `--fix`, PolicyAudit sends **only the offending fragment** to Amazon Bedrock, asks for a least-privilege fix, then **re-runs the failed rule on the suggestion** before showing it to you.

- 🔒 The pass/fail verdict is always made by Python code.
- ✂️ Only the single bad statement or service block is sent to the model, never the whole file.
- ✅ Every suggestion is verified and labeled `[VERIFIED]` or `[UNVERIFIED]`.
- 👀 Fixes are **read-only suggestions**. PolicyAudit never edits your files.

---

## 🧭 How It Works

```mermaid
flowchart LR
    A["📄 IAM JSON /<br/>docker-compose.yml"] --> B["🔍 rules.py<br/>(deterministic checks)"]
    B -->|violations found| C{"--fix enabled?"}
    B -->|no violations| P["✅ Exit 0"]
    C -->|no| F["❌ Exit 1<br/>+ report"]
    C -->|yes| D["🤖 fixer.py<br/>Amazon Bedrock suggests a patch"]
    D --> E["🧪 verifier.py<br/>parse + re-run the failed rule"]
    E -->|passes| V["[VERIFIED] suggestion"]
    E -->|fails| U["[UNVERIFIED] manual review"]
    V --> F
    U --> F
```

| File | Role |
| --- | --- |
| `policyaudit.py` | CLI entry point and report output (text or Markdown) |
| `rules.py` | The six deterministic security rules |
| `fixer.py` | Calls Bedrock `converse()` to draft a fix (1 retry on invalid output) |
| `verifier.py` | Checks the patch parses and no longer triggers the failed rule |

---

## 📋 Rules Checked

| Rule ID | Target | What It Flags |
| :--- | :--- | :--- |
| `IAM-001` | IAM JSON (`Effect: Allow`) | Wildcard `"Action": "*"` |
| `IAM-002` | IAM JSON (`Effect: Allow`) | Wildcard `"Resource": "*"` |
| `DOC-001` | `docker-compose.yml` | `privileged: true` |
| `DOC-002` | `docker-compose.yml` | Host `docker.sock` bind mount |
| `DOC-003` | `docker-compose.yml` | `user: root` / `0` / `0:0`, or a missing `user:` field |
| `DOC-004` | `docker-compose.yml` | `network_mode: host` |

---

## 📁 Project Structure

```text
policyaudit/
├── .github/workflows/
│   └── policyaudit.yml      # CI gate for pull requests
├── policyaudit.py           # CLI entry point
├── rules.py                 # Deterministic rules
├── fixer.py                 # Bedrock fix suggestions
├── verifier.py              # Verifies suggested patches
├── requirements.txt
├── samples/
│   ├── bad_iam.json         # Triggers IAM rules
│   ├── good_iam.json        # Passes
│   ├── bad_compose.yml      # Triggers DOC rules
│   └── good_compose.yml     # Passes
└── tests/
    ├── test_rules.py
    └── test_verifier.py
```

---

## 🚀 Quick Start

### 1. Install

```bash
git clone https://github.com/PulkitaA19/policy-audit.git
cd policy-audit

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the tests (offline, no AWS account needed)

```bash
python -m pytest -v
```

### 3. Scan files (offline, no AWS account needed)

```bash
# ❌ Fails with exit code 1
python policyaudit.py samples/bad_iam.json samples/bad_compose.yml

# ✅ Passes with exit code 0
python policyaudit.py samples/good_iam.json samples/good_compose.yml

# 📝 Markdown report (great for PR comments)
python policyaudit.py --format markdown samples/bad_compose.yml
```

### 4. Run with Amazon Bedrock fix suggestions (read-only)

Uses your default AWS CLI credentials (or set `AWS_PROFILE` if you use a named profile):

```bash
# Optional: set if you use a named AWS CLI profile
# export AWS_PROFILE=your-profile-name

export AWS_REGION=ap-south-1
export BEDROCK_MODEL_ID=apac.amazon.nova-lite-v1:0

python policyaudit.py --fix samples/bad_iam.json samples/bad_compose.yml
```

---

## ☁️ AWS & Bedrock Setup

PolicyAudit uses the Bedrock `converse()` API. It defaults to `apac.amazon.nova-lite-v1:0` in `ap-south-1`, and you can override both with `BEDROCK_MODEL_ID` and `AWS_REGION`.

The IAM user or role running `--fix` only needs `bedrock:InvokeModel` on the inference profile and foundation model:

<details>
<summary><b>Show the minimal IAM policy</b></summary>

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "InvokeNovaLiteAPAC",
      "Effect": "Allow",
      "Action": ["bedrock:InvokeModel"],
      "Resource": [
        "arn:aws:bedrock:*:<ACCOUNT_ID>:inference-profile/apac.amazon.nova-lite-v1:0",
        "arn:aws:bedrock:*::foundation-model/amazon.nova-lite-v1:0"
      ]
    }
  ]
}
```

</details>

---

## 🤖 GitHub Actions CI Gate

`.github/workflows/policyaudit.yml` runs on every pull request targeting `main`:

1. 🧪 Runs the offline `pytest` suite.
2. 🔎 Finds changed `.json`, `.yml`, and `.yaml` files in the PR (excluding `.github/**`).
3. 🛡️ Runs `policyaudit.py --format markdown`. It adds `--fix` automatically if the `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` repository secrets exist, and otherwise falls back to deterministic-only mode.
4. 💬 Posts the Markdown report as a PR comment and **fails the check** if any violations exist.

---

## 🖥️ Example Output (`--fix`)

<details>
<summary><b>Click to see a verified suggestion</b></summary>

```text
[IAM-001] samples/bad_iam.json (AdminWildcard): Wildcard Action ("*") grants all permissions.
--- offending fragment ---
{
  "Sid": "AdminWildcard",
  "Effect": "Allow",
  "Action": "*",
  "Resource": "*"
}
--------------------------
--- suggested fix (read-only) [VERIFIED] ---
{
  "Sid": "AdminSpecific",
  "Effect": "Allow",
  "Action": [
    "s3:ListBucket",
    "ec2:Describe*"
  ],
  "Resource": [
    "arn:aws:s3:::example-bucket",
    "arn:aws:ec2:*:*:instance/*"
  ]
}
---------------------------------
```

</details>

If Bedrock returns invalid JSON/YAML (even after 1 retry) or leaves the offending setting in place, the verifier tags the output `[UNVERIFIED - manual review needed]` with the exact reason.

---

## 🤔 Why Not Just Checkov?

For a real engineering team, **use Checkov, Trivy, or tfsec**. They ship with hundreds of maintained policies across Terraform, CloudFormation, Kubernetes, and Docker.

PolicyAudit isn't trying to replace them. It's a focused learning project that explores one DevOps + AI pattern:

| Idea | What it means here |
| --- | --- |
| 🧱 **Deterministic gate, AI assistant** | Pass/fail stays in Python so the LLM can't hallucinate a clean scan. |
| 🎯 **Minimal context** | Only the offending statement or service block goes to Bedrock. |
| 🔬 **Verify before display** | The suggestion is parsed and re-checked by the rule before a developer sees it, and stays read-only. |

---

## 🚧 Known Limitations

- **Small rule set:** only 6 rules. No Terraform HCL or Kubernetes manifests, and no IAM edge cases like `NotAction`, `NotResource`, or service-level wildcards (`s3:*`).
- **Simplified `DOC-003`:** a missing `user:` field is assumed to mean root, since the referenced `Dockerfile` or image isn't inspected. This can cause false positives on images that already set a non-root `USER`.
- **Single-rule verification:** `verify_fix()` checks that the patch parses and no longer triggers the one failed rule. It doesn't check whether the suggested IAM actions and ARNs fit what the app actually needs, which is why patches are never auto-applied.
- **Static CI credentials:** the workflow uses IAM access keys stored as repository secrets for `--fix`. A team setup should use GitHub Actions OIDC federation with a short-lived IAM role.
- **PR comment duplication:** each new commit on a failing PR posts a new comment instead of updating the existing one.

## 🔭 Future Improvements

- [ ] Switch CI to AWS OIDC federation (`aws-actions/configure-aws-credentials`)
- [ ] Make `verify_fix()` re-run **all** rules on the suggested patch
- [ ] Update a single PR comment instead of posting a new one each run
- [ ] Add rules for `NotAction`, `NotResource`, and service-level wildcards
- [ ] Support Terraform and Kubernetes manifests

---

<div align="center">

### 👩‍💻 Created by **Pulkita Agrawal**

If this project helped you, consider giving it a ⭐

</div>