#!/bin/sh
# Register the boxe Sandbox Token issuer as an IAM OIDC provider (once per
# AWS account and issuer; see docs/reference/credential-providers.md).
#
# Real AWS STS requires https://$ISSUER_HOST/.well-known/openid-configuration
# and its JWKS URL to be publicly reachable over HTTPS (the default install
# serves boxe-identity-issuer.boxe-system.svc in-cluster only).
#
# Client ID sts.amazonaws.com matches the <issuer host>:aud condition in
# trust-policy.json and trust-policy-one-sandbox.json.
set -eu

ISSUER_HOST="${ISSUER_HOST:-boxe-issuer.example.com}"   # placeholder

aws iam create-open-id-connect-provider \
  --url "https://${ISSUER_HOST}" \
  --client-id-list sts.amazonaws.com

# The provider's ARN, for the trust policies' Principal.Federated:
#   arn:aws:iam::<account>:oidc-provider/${ISSUER_HOST}
