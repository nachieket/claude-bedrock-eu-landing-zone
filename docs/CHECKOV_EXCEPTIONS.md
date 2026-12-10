# Checkov exceptions

`checkov --config-file .checkov.yaml`: 63 passed, 0 failed, 11 skipped. Each skip is a
deliberate demo decision with its production answer. Three findings were fixed rather than
skipped: the default security group is locked down, VPC flow logs go to the audit bucket, and
the audit bucket has a lifecycle (retention) rule.

| Check | What it wants | Why skipped in the demo | Production answer |
| --- | --- | --- | --- |
| CKV2_AWS_10 | CloudTrail to CloudWatch Logs | Cost; S3 delivery plus log-file validation is the evidence | Send to the SIEM via CloudWatch or a log pipeline |
| CKV2_AWS_62 | S3 event notifications | No consumer in the demo | Notify the SIEM on new log objects |
| CKV_AWS_18 | S3 server access logging | Needs a second bucket | Access logs to a separate log-archive account |
| CKV_AWS_144 | Cross-region replication | Copying audit logs to another region would contradict the residency stance | Same-region copy into a separate log-archive account with Object Lock |
| CKV_AWS_252 | CloudTrail SNS topic | No subscriber | Alerting through the SIEM |
| CKV_AWS_115 | Lambda reserved concurrency | New AWS accounts can have a very low account-wide concurrency limit, and reserving concurrency can fail the apply | Reserve concurrency once account limits are raised |
| CKV_AWS_116 | Lambda dead-letter queue | Invoked synchronously; errors return to the caller | Add a DLQ if invoked asynchronously |
| CKV_AWS_173 | KMS for Lambda environment variables | Variables hold only the model ID and region, no secrets | Customer-managed key if any sensitive configuration is added |
| CKV_AWS_272 | Lambda code signing | Demo | AWS Signer profile and code-signing config |
| CKV_AWS_50 | X-Ray tracing | Would need an X-Ray endpoint in the private VPC (extra hourly cost) | Enable with an X-Ray interface endpoint |
| CKV_AWS_394 | Pin availability zones by zone ID | Demo takes the first AZ | Pin zone IDs in production |
