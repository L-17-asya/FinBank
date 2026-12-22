#!/usr/bin/env bash
set -euo pipefail
REGION="${AWS_REGION:-us-east-1}"
TOPIC_NAME="${SNS_TOPIC_NAME:-logsight-alerts}"

TOPIC_ARN=$(aws sns create-topic --region "$REGION" --name "$TOPIC_NAME" --query 'TopicArn' --output text)
echo "Created SNS Topic: $TOPIC_ARN"
echo "Subscribe an email with:"
echo "  aws sns subscribe --region $REGION --topic-arn $TOPIC_ARN --protocol email --notification-endpoint your-email@example.com"
