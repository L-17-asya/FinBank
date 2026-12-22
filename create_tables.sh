#!/usr/bin/env bash
set -euo pipefail
REGION="${AWS_REGION:-us-east-1}"

echo "Creating LogRecords table..."
aws dynamodb create-table --region "$REGION" \
  --table-name LogRecords \
  --attribute-definitions AttributeName=log_id,AttributeType=S AttributeName=timestamp,AttributeType=S \
  --key-schema AttributeName=log_id,KeyType=HASH AttributeName=timestamp,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST

echo "Creating ErrorSignatures table..."
aws dynamodb create-table --region "$REGION" \
  --table-name ErrorSignatures \
  --attribute-definitions AttributeName=signature_id,AttributeType=S AttributeName=service,AttributeType=S \
  --key-schema AttributeName=signature_id,KeyType=HASH AttributeName=service,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST

echo "Creating Incidents table..."
aws dynamodb create-table --region "$REGION" \
  --table-name Incidents \
  --attribute-definitions AttributeName=incident_id,AttributeType=S AttributeName=created_at,AttributeType=S \
  --key-schema AttributeName=incident_id,KeyType=HASH AttributeName=created_at,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST

echo "Creating AlertHistory table..."
aws dynamodb create-table --region "$REGION" \
  --table-name AlertHistory \
  --attribute-definitions AttributeName=alert_id,AttributeType=S AttributeName=timestamp,AttributeType=S \
  --key-schema AttributeName=alert_id,KeyType=HASH AttributeName=timestamp,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST
