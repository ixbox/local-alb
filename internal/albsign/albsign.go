// Package albsign mints x-amzn-oidc-data tokens the way an ALB does: an ES256
// JWT whose header carries signer/iss/client/exp, whose payload is the user
// info claims, and whose segments are base64url encoded *with* padding.
package albsign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Signer struct {
	Key    *ecdsa.PrivateKey
	Kid    string
	PEM    []byte // public key, PKIX PEM (what the ALB key endpoint serves)
	Signer string // ALB ARN placed in the "signer" header field
}

// LoadOrCreate reads a PKCS#8 P-256 key from path, generating it on first
// use, so the kid stays stable across restarts (backends cache keys by kid).
func LoadOrCreate(path, signerARN string) (*Signer, error) {
	var key *ecdsa.PrivateKey
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: no PEM block", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%s: not a P-256 key", path)
		}
		key = ec
	case errors.Is(err, os.ErrNotExist):
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return New(key, signerARN)
}

func New(key *ecdsa.PrivateKey, signerARN string) (*Signer, error) {
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	h := hex.EncodeToString(sum[:16])
	return &Signer{
		Key:    key,
		Kid:    h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32],
		PEM:    pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
		Signer: signerARN,
	}, nil
}

// KeyHandler serves GET .../{kid} like public-keys.auth.elb.<region>.amazonaws.com.
func (s *Signer) KeyHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("kid") != s.Kid {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(s.PEM)
	}
}

// Header returns the standard ALB JWT header.
func (s *Signer) Header(issuer, clientID string, exp time.Time) map[string]any {
	return map[string]any{
		"typ": "JWT", "kid": s.Kid, "alg": "ES256",
		"iss": issuer, "client": clientID, "signer": s.Signer, "exp": exp.Unix(),
	}
}

// Encode builds a token from header and claims. alg "ES256" is signed with
// key; "HS256" uses hmacKey; anything else yields an empty signature.
func Encode(header, claims map[string]any, key *ecdsa.PrivateKey, hmacKey []byte, pad bool) (string, error) {
	enc := base64.RawURLEncoding
	if pad {
		enc = base64.URLEncoding
	}
	hj, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cj, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := enc.EncodeToString(hj) + "." + enc.EncodeToString(cj)
	var sig []byte
	switch header["alg"] {
	case "ES256":
		sig, err = jwt.SigningMethodES256.Sign(input, key)
	case "HS256":
		sig, err = jwt.SigningMethodHS256.Sign(input, hmacKey)
	}
	if err != nil {
		return "", err
	}
	return input + "." + enc.EncodeToString(sig), nil
}

// Sign produces a genuine ALB-style token.
func (s *Signer) Sign(issuer, clientID string, exp time.Time, claims map[string]any) (string, error) {
	return Encode(s.Header(issuer, clientID, exp), claims, s.Key, nil, true)
}
