#!/bin/sh
# Register the boxe Sandbox Token issuer as an IAM OIDC provider. Once per
# AWS account and issuer. See docs/reference/credential-providers.md
# ("AWS setup").
#
# ISSUER_HOST is the host of boxe-identity --issuer: every Sandbox Token's
# iss is https://$ISSUER_HOST, and STS fetches
# https://$ISSUER_HOST/.well-known/openid-configuration and the keys it
# names. The install serves the issuer in-cluster only
# (boxe-identity-issuer.boxe-system.svc), which AWS cannot reach: the issuer
# must be exposed at a URL AWS can reach first. That is not shipped and has
# not been tested against AWS.
#
# The client ID is the audience the AWS Credential Provider asks tokens for:
# sts.amazonaws.com. The trust policies beside this file
# (trust-policy.json, trust-policy-one-sandbox.json) check it as
# <issuer host>:aud.
set -eu

ISSUER_HOST="${ISSUER_HOST:-boxe-issuer.example.com}"   # placeholder

aws iam create-open-id-connect-provider \
  --url "https://${ISSUER_HOST}" \
  --client-id-list sts.amazonaws.com

# The provider's ARN, for the trust policies' Principal.Federated:
#   arn:aws:iam::<account>:oidc-provider/${ISSUER_HOST}
