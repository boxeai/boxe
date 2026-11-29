package egress

import (
	"context"
	"fmt"
	"sync"
	"time"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/sigv4"
)

// AWSCredentialTimeout bounds one FetchAWSCredentials call (P3.4, D53): the
// most CheckCredentialTimeout allows (4.5 s), so it is strictly above the aws
// provider's own bound on a fetch (credprovider.AWSFetchBound, 4 s) and the
// Guest gets the provider's refusal, not the gateway's timeout.
const AWSCredentialTimeout = InnerExtprocTimeout - CredentialMargin

// CheckAWSCredentialTimeout refuses an aws deadline that CheckCredentialTimeout
// refuses or that is not strictly above the provider's own bound.
func CheckAWSCredentialTimeout(d time.Duration) error {
	if err := CheckCredentialTimeout(d); err != nil {
		return err
	}
	if d <= credprovider.AWSFetchBound {
		return fmt.Errorf("aws credential timeout %s must be above the aws provider's own %s bound", d, credprovider.AWSFetchBound)
	}
	return nil
}

// AWSRequest is what the gateway asks the aws provider for: the rule's
// reference and the Sandbox, every Sandbox field taken from the verified
// Sandbox Certificate of the tunnel the request came in on (D35), never
// from anything the Guest sent.
type AWSRequest struct {
	// URI is the allowing rule's resignAwsSigV4 credentialUri.
	URI string
	// SandboxSPIFFEID, SandboxName and SandboxUID come from the identity
	// extension of the tunnel's Sandbox Certificate.
	SandboxSPIFFEID, SandboxName, SandboxUID string
}

// AWSCredentials are keys to re-sign with. String redacts them, so a value
// logged by accident leaks nothing.
type AWSCredentials struct {
	Keys sigv4.Credentials
	// Expire is the expiry STS reported; zero for static keys.
	Expire time.Time
}

func (AWSCredentials) String() string   { return "AWSCredentials{REDACTED}" }
func (AWSCredentials) GoString() string { return "AWSCredentials{REDACTED}" }

// FetchAWS implements Credentials: one FetchAWSCredentials call to the
// URI's provider.
func (p *ProviderCredentials) FetchAWS(ctx context.Context, r AWSRequest) (AWSCredentials, error) {
	pr, err := p.route(r.URI, rpcFetchAWSCredentials)
	if err != nil {
		return AWSCredentials{}, err
	}
	timeout := p.AWSTimeout
	if timeout <= 0 {
		timeout = AWSCredentialTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := pr.Client.FetchAWSCredentials(ctx, &credproviderv1.FetchAWSCredentialsRequest{
		Uri: r.URI, SandboxSpiffeId: r.SandboxSPIFFEID, SandboxName: r.SandboxName, SandboxUid: r.SandboxUID,
	})
	if err != nil {
		return AWSCredentials{}, err
	}
	c := AWSCredentials{Keys: sigv4.Credentials{
		AccessKeyID: resp.GetAccessKeyId(), SecretAccessKey: resp.GetSecretAccessKey(), SessionToken: resp.GetSessionToken(),
	}}
	if resp.GetExpireTime() != nil {
		c.Expire = resp.GetExpireTime().AsTime()
	}
	return c, nil
}

// AWSCacheMargin is how long before expire_time the gateway stops serving
// cached role credentials (D38: the provider refreshes at the same margin).
const AWSCacheMargin = 5 * time.Minute

// defaultAWSCacheEntries caps the gateway's cache; beyond it new
// credentials are used but not cached.
const defaultAWSCacheEntries = 10000

// AWSCache holds expiring (role) credentials a provider served, in memory
// only, keyed by the credential URI plus the Sandbox's SPIFFE ID and UID
// (the credential provider contract): a re-created Sandbox (same SPIFFE ID,
// new UID) never meets its predecessor's entry. It holds successes only; an
// entry lapses at expire_time minus AWSCacheMargin and is dropped by a
// provider refusal for its key (D38). Static keys (no expire_time) are never
// cached, so a rotated or unlabelled Secret, or a revoked grant, takes
// effect on the next request, as for replaceHeaders (D12, D57).
type AWSCache struct {
	// Max caps the entries (default 10000).
	Max int

	mu      sync.Mutex
	entries map[awsCacheKey]awsCacheEntry
}

type awsCacheKey struct {
	uri, spiffeID, sandboxUID string
}

type awsCacheEntry struct {
	creds AWSCredentials
	lapse time.Time
}

func keyOf(r AWSRequest) awsCacheKey {
	return awsCacheKey{uri: r.URI, spiffeID: r.SandboxSPIFFEID, sandboxUID: r.SandboxUID}
}

// get returns the cached credentials for r if they have not lapsed at now.
func (c *AWSCache) get(r AWSRequest, now time.Time) (AWSCredentials, bool) {
	if c == nil {
		return AWSCredentials{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := keyOf(r)
	e, ok := c.entries[k]
	if !ok {
		return AWSCredentials{}, false
	}
	if !now.Before(e.lapse) {
		delete(c.entries, k)
		return AWSCredentials{}, false
	}
	return e.creds, true
}

// put caches expiring credentials that outlive the margin.
func (c *AWSCache) put(r AWSRequest, creds AWSCredentials, now time.Time) {
	if c == nil || creds.Expire.IsZero() {
		return
	}
	lapse := creds.Expire.Add(-AWSCacheMargin)
	if !now.Before(lapse) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[awsCacheKey]awsCacheEntry{}
	}
	max := c.Max
	if max <= 0 {
		max = defaultAWSCacheEntries
	}
	if len(c.entries) >= max {
		for k, e := range c.entries {
			if !now.Before(e.lapse) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= max {
			return
		}
	}
	c.entries[keyOf(r)] = awsCacheEntry{creds: creds, lapse: lapse}
}

// evict drops r's entry after the provider refused it, and with
// sandboxWide every entry of r's Sandbox UID: the refusal was about the
// Sandbox itself (no longer eligible, not who it claims), not the role.
func (c *AWSCache) evict(r AWSRequest, sandboxWide bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, keyOf(r))
	if sandboxWide {
		for k := range c.entries {
			if k.sandboxUID == r.SandboxUID {
				delete(c.entries, k)
			}
		}
	}
}

// Len is the number of entries, lapsed ones included until swept.
func (c *AWSCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
