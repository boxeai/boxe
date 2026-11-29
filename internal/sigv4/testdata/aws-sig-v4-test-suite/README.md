# AWS SigV4 test suite (header signing)

The `v4/` directories are the AWS Signature Version 4 test suite as published
by AWS in aws-c-auth, `tests/aws-signing-test-suite/v4/`, at commit
f556deacd6e6d9dbf540ff00a9bf383688076874
(https://github.com/awslabs/aws-c-auth). They are the cases of the suite AWS
first published as `aws-sig-v4-test-suite.zip` (dated 2015-08-30), with
context files that state the signing parameters.

Only the files used for header signing are copied: `context.json`,
`request.txt` and `header-*.txt`. The `query-*.txt` files (presigned URLs)
are left out because boxe does not support query-string authentication.

Licence: Apache License 2.0, copyright Amazon.com, Inc. or its affiliates.
See `LICENSE` and `NOTICE` in this directory. The files are unmodified.
