# The Guest image of the SigV4 e2e test (test/e2e/sigv4_test.go): the
# unmodified AWS CLI v2 (copied whole from Amazon's image) and boto3 (an
# SDK with its own signer, botocore), on Debian. Both are pinned. Nothing in
# it knows about boxe: the Guest signs with Placeholder keys from its
# environment and trusts the gateway's MITM root through AWS_CA_BUNDLE.
FROM amazon/aws-cli:2.42.5@sha256:4e569d37c0b93893f660946f9b00a442b1172b1c4ba86338a3a1af3937ed62b5 AS cli
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY --from=cli /usr/local/aws-cli /usr/local/aws-cli
RUN ln -s /usr/local/aws-cli/v2/current/bin/aws /usr/local/bin/aws && aws --version \
 && pip install --no-cache-dir boto3==1.44.13 && python3 -c "import boto3; print('boto3', boto3.__version__)"
COPY probe.py /usr/local/bin/sv-probe.py
CMD ["sleep", "infinity"]
