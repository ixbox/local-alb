// Package albkeys fetches and caches the ES256 public keys that an AWS
// Application Load Balancer uses to sign the x-amzn-oidc-data header.
package albkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultURLTemplate is the regional public key endpoint for commercial regions.
// GovCloud uses a different (S3) endpoint; override via the ALB_KEY_URL setting.
const DefaultURLTemplate = "https://public-keys.auth.elb.{region}.amazonaws.com/{kid}"

var kidRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Fetcher retrieves PEM public keys by kid. Keys never change for a given kid,
// so successful lookups are cached forever; failures are cached briefly to
// avoid hammering the endpoint with unknown kids.
type Fetcher struct {
	tmpl   string
	region string
	client *http.Client
	negTTL time.Duration

	mu   sync.Mutex
	keys map[string]*ecdsa.PublicKey
	neg  map[string]time.Time
}

func New(tmpl, region string, client *http.Client) *Fetcher {
	if tmpl == "" {
		tmpl = DefaultURLTemplate
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Fetcher{
		tmpl:   tmpl,
		region: region,
		client: client,
		negTTL: time.Minute,
		keys:   map[string]*ecdsa.PublicKey{},
		neg:    map[string]time.Time{},
	}
}

// URL returns the key URL for kid.
func (f *Fetcher) URL(kid string) string {
	return strings.NewReplacer("{region}", f.region, "{kid}", url.PathEscape(kid)).Replace(f.tmpl)
}

func (f *Fetcher) Get(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	if !kidRe.MatchString(kid) {
		return nil, fmt.Errorf("invalid kid format %q", kid)
	}
	f.mu.Lock()
	if k, ok := f.keys[kid]; ok {
		f.mu.Unlock()
		return k, nil
	}
	if until, ok := f.neg[kid]; ok && time.Now().Before(until) {
		f.mu.Unlock()
		return nil, fmt.Errorf("key %q failed recently; not retrying until %s", kid, until.Format(time.RFC3339))
	}
	f.mu.Unlock()

	k, err := f.fetch(ctx, kid)

	f.mu.Lock()
	defer f.mu.Unlock()
	if err != nil {
		if len(f.neg) > 1000 {
			f.neg = map[string]time.Time{}
		}
		f.neg[kid] = time.Now().Add(f.negTTL)
		return nil, err
	}
	f.keys[kid] = k
	return k, nil
}

func (f *Fetcher) fetch(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	u := f.URL(kid)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d", u, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", u, err)
	}
	return ParsePEM(body)
}

// ParsePEM parses a PEM-encoded PKIX P-256 public key.
func ParsePEM(b []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block in key response")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("public key is not an ECDSA P-256 key")
	}
	return ec, nil
}
