# cloud-siem-detector

Real-time detection of risky AWS activity from CloudTrail, with every rule mapped to MITRE ATT&CK.

CloudTrail records every management API call in an AWS account. This project sends those events through EventBridge to a small Lambda function that checks them against detection rules written in YAML, then publishes an alert to SNS (email, Slack or a ticketing webhook) when one matches. The same rules run offline against exported CloudTrail logs, which makes them testable in CI and usable for incident response on historical data.

![tests](https://github.com/aiswaryapalla/cloud-siem-detector/actions/workflows/ci.yml/badge.svg)

## Architecture

```mermaid
flowchart LR
    A[AWS API calls<br/>and console sign-ins] --> B[CloudTrail<br/>multi-region, KMS-encrypted]
    B --> S3[(S3 log bucket<br/>versioned, private)]
    B --> C[EventBridge rule]
    C --> D[Lambda detector<br/>YAML rules]
    D --> E[SNS topic] --> F[Email / Slack / SOAR]
    D --> G[CloudWatch Logs<br/>JSON alerts for Logs Insights]
    D -. failures .-> H[SQS dead-letter queue]
```

## Detections

| ID | Detection | Severity | MITRE ATT&CK |
|---|---|---|---|
| CT-001 | Root account console sign-in | Critical | T1078.004 Valid Accounts: Cloud Accounts |
| CT-002 | Console sign-in without MFA | High | T1078.004 Valid Accounts: Cloud Accounts |
| CT-003 | CloudTrail logging stopped or modified | Critical | T1562.008 Disable or Modify Cloud Logs |
| CT-004 | GuardDuty disabled or detached | Critical | T1562.001 Disable or Modify Tools |
| CT-005 | AdministratorAccess policy attached | High | T1098.003 Additional Cloud Roles |
| CT-006 | Access key created for a different user | High | T1098.001 Additional Cloud Credentials |
| CT-007 | Security group opened to the internet | High | T1562.007 Disable or Modify Cloud Firewall |
| CT-008 | S3 bucket made public | High | T1530 Data from Cloud Storage |
| CT-009 | KMS key disabled or scheduled for deletion | High | T1485 Data Destruction |
| CT-010 | Unauthorized API call | Low | T1580 Cloud Infrastructure Discovery |

Each rule in [`rules/`](rules) carries a description and response steps, so the alert tells the on-call analyst what to check first.

### Writing a rule

```yaml
id: CT-007
title: Security group opened to the internet
severity: high
mitre:
  tactic: Defense Evasion
  technique: T1562.007 Impair Defenses: Disable or Modify Cloud Firewall
match:
  all:
    - field: eventName
      in: [AuthorizeSecurityGroupIngress, ModifySecurityGroupRules]
  any:
    - field: requestParameters.ipPermissions.items[].ipRanges.items[].cidrIp
      equals: 0.0.0.0/0
    - field: requestParameters.ipPermissions.items[].ipv6Ranges.items[].cidrIpv6
      equals: ::/0
```

Operators: `equals`, `in`, `contains`, `regex`, `exists`, and `not_equals_field` (compare two fields in the same event). `[]` in a path fans out over a list.

## Run it locally

```bash
pip install -r requirements.txt
python -m detector.cli samples/            # every sample, human-readable
python -m detector.cli samples/ --json     # JSON lines for a SIEM
python -m pytest                           # 27 tests
```

It also reads real CloudTrail log files, including the gzipped ones CloudTrail writes to S3:

```bash
aws s3 sync s3://<trail-bucket>/AWSLogs/<account>/CloudTrail/us-east-1/2026/11/20/ ./logs
python -m detector.cli ./logs --fail-on high
```

## Deploy to AWS

```bash
cd terraform
terraform init
terraform apply -var="alert_email=you@example.com"
```

Confirm the SNS subscription email, then trigger a test detection, for example by opening port 22 to `0.0.0.0/0` on a throwaway security group.

To exercise the detections with real attack techniques, use [Stratus Red Team](https://github.com/DataDog/stratus-red-team) in a sandbox account. Its CloudTrail stop, CloudTrail delete, create admin user, backdoor IAM user and open port 22 techniques map to CT-003, CT-005, CT-006 and CT-007. Run `stratus list --platform aws` for the exact technique names.

### Security of the deployment itself

- CloudTrail is multi-region with log file validation, encrypted with a customer managed KMS key that rotates yearly.
- The log bucket blocks all public access, is versioned, enforces TLS and expires logs after a configurable period.
- The Lambda role can write only its own log group, publish only to its own topic, and use only the KMS key, dead-letter queue and X-Ray tracing it needs.
- Rules are converted from YAML to JSON when Terraform packages the function, so the Lambda has no third-party dependencies.
- Failed invocations go to an encrypted dead-letter queue, so no event is silently dropped.
- Terraform is scanned with Checkov in CI. Eleven checks are skipped on purpose, each with its reason written next to it in [`main.tf`](terraform/main.tf) (for example, cross-region replication is out of scope for a lab).

## Limits and next steps

- Rules look at one event at a time. Threshold detections, such as 20 denied calls from one principal in five minutes, would need state (DynamoDB or CloudWatch Logs Insights scheduled queries).
- Data events (S3 object reads, Lambda invokes) are not enabled, to keep cost low.
- Next: export rules to Sigma format, add a Slack formatter, and forward alerts to Splunk HEC.

## License

MIT
