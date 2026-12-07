#!/usr/bin/env bash
set -euo pipefail

BUCKET="boveda-demo"

if ! awslocal s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
  awslocal s3api create-bucket --bucket "$BUCKET" >/dev/null
fi

awslocal s3api put-bucket-versioning \
  --bucket "$BUCKET" \
  --versioning-configuration Status=Enabled

echo "[localstack-init] S3 bucket '${BUCKET}' ready with versioning enabled"
