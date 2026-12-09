package sigv4

import (
	"errors"
	"testing"
)

func TestCheckHost(t *testing.T) {
	ok := []struct{ host, region, service string }{
		// Standard regional endpoints.
		{"sts.us-west-2.amazonaws.com", "us-west-2", "sts"},
		{"dynamodb.eu-central-1.amazonaws.com", "eu-central-1", "dynamodb"},
		{"lambda.us-west-2.amazonaws.com:443", "us-west-2", "lambda"},
		{"STS.US-WEST-2.AMAZONAWS.COM.", "us-west-2", "sts"},
		{"s3.cn-north-1.amazonaws.com.cn", "cn-north-1", "s3"},
		{"ec2.us-gov-west-1.amazonaws.com", "us-gov-west-1", "ec2"},
		// FIPS.
		{"sts-fips.us-east-1.amazonaws.com", "us-east-1", "sts"},
		{"dynamodb-fips.us-gov-west-1.amazonaws.com", "us-gov-west-1", "dynamodb"},
		{"bucket.s3-fips.us-east-1.amazonaws.com", "us-east-1", "s3"},
		{"s3-fips.dualstack.us-east-1.amazonaws.com", "us-east-1", "s3"},
		{"sts-fips.us-east-1.api.aws", "us-east-1", "sts"},
		// Dual-stack.
		{"s3.dualstack.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"bucket.s3.dualstack.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"sts.us-west-2.api.aws", "us-west-2", "sts"},
		{"ec2.eu-west-1.api.aws", "eu-west-1", "ec2"},
		{"s3.cn-north-1.api.amazonwebservices.com.cn", "cn-north-1", "s3"},
		// S3 virtual-hosted, path-style, legacy, access points, control.
		{"bucket.s3.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"my.dotted.bucket.s3.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"s3.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"s3-us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"bucket.s3-us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"ap-123456789012.s3-accesspoint.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"ap-123456789012.s3-accesspoint.dualstack.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"123456789012.s3-control.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"s3-control.us-west-2.amazonaws.com", "us-west-2", "s3"},
		// Global endpoints.
		{"sts.amazonaws.com", "us-east-1", "sts"},
		{"iam.amazonaws.com", "us-east-1", "iam"},
		{"route53.amazonaws.com", "us-east-1", "route53"},
		{"s3.amazonaws.com", "us-east-1", "s3"},
		{"bucket.s3.amazonaws.com", "us-east-1", "s3"},
		{"us-east-1.s3.amazonaws.com", "us-east-1", "s3"}, // a bucket named like a region
		{"bucket.s3-external-1.amazonaws.com", "us-east-1", "s3"},
		// Endpoint prefix differs from the signing name.
		{"email.us-west-2.amazonaws.com", "us-west-2", "ses"},
		{"bedrock-runtime.us-east-1.amazonaws.com", "us-east-1", "bedrock"},
		{"runtime.sagemaker.us-east-1.amazonaws.com", "us-east-1", "sagemaker"},
		{"abc123.execute-api.us-east-1.amazonaws.com", "us-east-1", "execute-api"},
		{"streams.dynamodb.us-east-1.amazonaws.com", "us-east-1", "dynamodb"},
		{"api.ecr.us-east-1.amazonaws.com", "us-east-1", "ecr"},
		{"data-ats.iot.us-east-1.amazonaws.com", "us-east-1", "iotdata"},
		// VPC interface endpoints.
		{"vpce-0123456789abcdef0-abcdefgh.sts.us-west-2.vpce.amazonaws.com", "us-west-2", "sts"},
		{"vpce-0123456789abcdef0-abcdefgh-us-west-2a.sts.us-west-2.vpce.amazonaws.com", "us-west-2", "sts"},
		{"bucket.vpce-0123456789abcdef0-abcdefgh.s3.us-west-2.vpce.amazonaws.com", "us-west-2", "s3"},
	}
	for _, tc := range ok {
		if err := checkHost(tc.host, Scope{Date: "20261129", Region: tc.region, Service: tc.service}); err != nil {
			t.Errorf("checkHost(%s, %s/%s) = %v, want ok", tc.host, tc.region, tc.service, err)
		}
	}

	bad := []struct{ host, region, service string }{
		// Region mismatch, in every form.
		{"sts.us-west-2.amazonaws.com", "us-east-1", "sts"},
		{"sts-fips.us-east-1.amazonaws.com", "us-west-2", "sts"},
		{"s3.dualstack.us-west-2.amazonaws.com", "eu-west-1", "s3"},
		{"sts.us-west-2.api.aws", "us-east-1", "sts"},
		{"bucket.s3.us-west-2.amazonaws.com", "us-east-1", "s3"},
		{"s3-us-west-2.amazonaws.com", "us-east-1", "s3"},
		{"sts.amazonaws.com", "us-west-2", "sts"},
		{"bucket.s3.amazonaws.com", "eu-west-1", "s3"},
		{"vpce-0123.sts.us-west-2.vpce.amazonaws.com", "us-east-1", "sts"},
		// Service mismatch.
		{"sts.us-west-2.amazonaws.com", "us-west-2", "s3"},
		{"bucket.s3.us-west-2.amazonaws.com", "us-west-2", "sts"},
		{"s3.us-west-2.amazonaws.com", "us-west-2", "s3express"},
		{"sts.amazonaws.com", "us-east-1", "iam"},
		{"iam.amazonaws.com", "us-east-1", "sts"},
		{"email.us-west-2.amazonaws.com", "us-west-2", "email"},
		{"bedrock-runtime.us-east-1.amazonaws.com", "us-east-1", "bedrock-runtime"},
		{"123456789012.s3-control.us-west-2.amazonaws.com", "us-west-2", "s3-control"},
		// OpenSearch domain endpoints put the region before the service;
		// they need Options.Endpoint.
		{"search-domain-abc.us-east-1.es.amazonaws.com", "us-east-1", "es"},
		// Extra labels where the service takes none.
		{"evil.sts.us-west-2.amazonaws.com", "us-west-2", "sts"},
		{"sts.evil.us-west-2.amazonaws.com", "us-west-2", "sts"},
		{"sts.us-west-2.evil.amazonaws.com", "us-west-2", "sts"},
		{"a.b.execute-api.us-east-1.amazonaws.com", "us-east-1", "execute-api"},
		{"execute-api.us-east-1.amazonaws.com", "us-east-1", "execute-api"},
		// Not AWS, or a look-alike suffix.
		{"sts.us-west-2.amazonaws.com.evil.com", "us-west-2", "sts"},
		{"sts.us-west-2.notamazonaws.com", "us-west-2", "sts"},
		{"minio.example.com", "us-east-1", "s3"},
		{"amazonaws.com", "us-east-1", "sts"},
		{"10.0.0.1", "us-east-1", "s3"},
		{"[::1]:443", "us-east-1", "s3"},
		{"", "us-east-1", "s3"},
		{"sts..us-west-2.amazonaws.com", "us-west-2", "sts"},
		// Partition and region shape.
		{"s3.cn-north-1.amazonaws.com", "cn-north-1", "s3"},
		{"s3.us-west-2.amazonaws.com.cn", "us-west-2", "s3"},
		{"s3.us-iso-east-1.amazonaws.com", "us-iso-east-1", "s3"},
		{"s3.auto.amazonaws.com", "auto", "s3"},
		// Dual-stack label only under amazonaws.com, vpce only with a vpce- label.
		{"sts.dualstack.us-west-2.api.aws", "us-west-2", "sts"},
		{"sts.us-west-2.vpce.amazonaws.com", "us-west-2", "sts"},
		{"evil.sts.us-west-2.vpce.amazonaws.com", "us-west-2", "sts"},
	}
	for _, tc := range bad {
		err := checkHost(tc.host, Scope{Date: "20261129", Region: tc.region, Service: tc.service})
		if !errors.Is(err, ErrHostMismatch) {
			t.Errorf("checkHost(%s, %s/%s) = %v, want ErrHostMismatch", tc.host, tc.region, tc.service, err)
		}
	}
}

// TestCustomEndpoint: a hostname that is not AWS is accepted only with an
// Endpoint naming the scope, and then only that scope.
func TestCustomEndpoint(t *testing.T) {
	r := s3Get()
	r.Authority = "minio.storage.svc:9000"
	if _, err := Parse(r, Options{}); !errors.Is(err, ErrHostMismatch) {
		t.Fatalf("custom host without Endpoint: %v", err)
	}
	if _, err := Parse(r, Options{Endpoint: &Endpoint{Region: "us-west-2", Service: "s3"}}); err != nil {
		t.Fatalf("custom host with Endpoint: %v", err)
	}
	if _, err := Parse(r, Options{Endpoint: &Endpoint{Region: "us-west-2", Service: "sts"}}); !errors.Is(err, ErrHostMismatch) {
		t.Fatalf("custom host, other service: %v", err)
	}
}
