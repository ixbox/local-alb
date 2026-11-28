// Package forge imitates an ALB + Cognito pair for local testing: it serves
// the public keys and mints x-amzn-oidc-* headers, both valid and deliberately
// broken, so the verifier can be exercised without AWS.
package forge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type User struct {
	Sub      string
	Username string
	Email    string
	Groups   []string
}

type Params struct {
	Region     string
	ALBArn     string
	UserPoolID string
	ClientID   string
	User       User
}

func DefaultParams() Params {
	return Params{
		Region:     "ap-northeast-1",
		ALBArn:     "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:loadbalancer/app/dev-alb/0123456789abcdef",
		UserPoolID: "ap-northeast-1_DevPool01",
		ClientID:   "devclientid0123456789",
		User: User{
			Sub:      "11111111-2222-3333-4444-555555555555",
			Username: "dev-user",
			Email:    "dev-user@example.com",
			Groups:   []string{"testers"},
		},
	}
}

type IdP struct {
	Params
	albKey   *ecdsa.PrivateKey
	albKid   string
	albPEM   []byte
	cogKey   *rsa.PrivateKey
	cogKid   string
	rogueEC  *ecdsa.PrivateKey
	rogueRSA *rsa.PrivateKey
	jwks     []byte
}

func NewIdP(p Params) (*IdP, error) {
	i := &IdP{Params: p, albKid: "dev-alb-kid-0001", cogKid: "dev-cognito-kid-0001"}
	var err error
	if i.albKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	if i.rogueEC, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	if i.cogKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return nil, err
	}
	if i.rogueRSA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&i.albKey.PublicKey)
	if err != nil {
		return nil, err
	}
	i.albPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	b64 := base64.RawURLEncoding.EncodeToString
	i.jwks, err = json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": i.cogKid, "use": "sig", "alg": "RS256",
		"n": b64(i.cogKey.N.Bytes()),
		"e": b64(big.NewInt(int64(i.cogKey.E)).Bytes()),
	}}})
	return i, err
}

func (i *IdP) Issuer() string {
	return fmt.Sprintf("https://cognito-idp.%s.amazonaws.com/%s", i.Region, i.UserPoolID)
}

// Handler serves GET /alb-keys/{kid} (PEM) and GET /cognito/jwks.json.
// Point ALB_KEY_URL at <base>/alb-keys/{kid} and COGNITO_JWKS_URL at
// <base>/cognito/jwks.json.
func (i *IdP) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /alb-keys/{kid}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("kid") != i.albKid {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(i.albPEM)
	})
	mux.HandleFunc("GET /cognito/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(i.jwks)
	})
	return mux
}

// Scenario describes one forged request.
type Scenario struct {
	Name  string
	Title string
	// ExpectFail is the check ID expected to fail; empty means the request
	// should pass verification.
	ExpectFail string
	build      func(*spec)
}

type spec struct {
	dataHeader   map[string]any
	dataClaims   map[string]any
	pad          bool
	signKey      *ecdsa.PrivateKey
	algNone      bool
	hs256        bool
	tamper       bool
	identity     *string
	omitData     bool
	omitAccess   bool
	omitIdentity bool
	access       jwt.MapClaims
	accessKey    *rsa.PrivateKey
	extra        http.Header
}

func ptr(s string) *string { return &s }

var Scenarios = []Scenario{
	{Name: "valid", Title: "正常 (ALB と同じく base64 padding 付き)", build: func(*spec) {}},
	{Name: "valid-nopad", Title: "正常 (padding なし)", build: func(s *spec) { s.pad = false }},
	{Name: "spoofed-forward-headers", Title: "正常トークン + クライアントが X-Auth-Request-User 等を偽装", build: func(s *spec) {
		s.extra = http.Header{
			"X-Auth-Request-User":  {"admin"},
			"X-Auth-Request-Email": {"admin@example.com"},
			"X-Forwarded-User":     {"admin"},
			"X_Auth_Request_User":  {"admin"},
		}
	}},
	{Name: "expired", Title: "data トークンの期限切れ", ExpectFail: "data.exp", build: func(s *spec) {
		s.dataHeader["exp"] = float64(time.Now().Add(-10 * time.Minute).Unix())
	}},
	{Name: "wrong-signer", Title: "別の ALB が署名 (signer 不一致)", ExpectFail: "data.signer", build: func(s *spec) {
		s.dataHeader["signer"] = "arn:aws:elasticloadbalancing:ap-northeast-1:999999999999:loadbalancer/app/evil/ffffffffffffffff"
	}},
	{Name: "tampered", Title: "署名後に payload を改ざん (email 書換)", ExpectFail: "data.signature", build: func(s *spec) { s.tamper = true }},
	{Name: "rogue-key", Title: "正規 kid を名乗る別鍵で署名", ExpectFail: "data.signature", build: func(s *spec) { s.signKey = nil }},
	{Name: "alg-none", Title: "alg=none (署名なし)", ExpectFail: "data.alg", build: func(s *spec) { s.algNone = true }},
	{Name: "alg-hs256", Title: "alg=HS256 で公開鍵を HMAC 鍵に流用", ExpectFail: "data.alg", build: func(s *spec) { s.hs256 = true }},
	{Name: "unknown-kid", Title: "存在しない kid", ExpectFail: "data.key", build: func(s *spec) { s.dataHeader["kid"] = "no-such-kid" }},
	{Name: "wrong-client", Title: "client が別アプリクライアント", ExpectFail: "data.client", build: func(s *spec) { s.dataHeader["client"] = "otherclient" }},
	{Name: "wrong-issuer", Title: "iss が別ユーザープール", ExpectFail: "data.iss", build: func(s *spec) {
		s.dataHeader["iss"] = "https://cognito-idp.ap-northeast-1.amazonaws.com/ap-northeast-1_Other"
	}},
	{Name: "identity-mismatch", Title: "x-amzn-oidc-identity だけ別人", ExpectFail: "identity.match", build: func(s *spec) { s.identity = ptr("99999999-0000-0000-0000-000000000000") }},
	{Name: "missing-data", Title: "x-amzn-oidc-data なし (ALB 迂回)", ExpectFail: "data.present", build: func(s *spec) { s.omitData = true }},
	{Name: "no-legacy-headers", Title: "旧来ヘッダ (identity / accesstoken) なし。ALLOWED_GROUPS 未設定なら成功", ExpectFail: "access.present", build: func(s *spec) {
		s.omitAccess, s.omitIdentity = true, true
	}},
	{Name: "access-expired", Title: "アクセストークン期限切れ", ExpectFail: "access.exp", build: func(s *spec) {
		s.access["exp"] = time.Now().Add(-10 * time.Minute).Unix()
	}},
	{Name: "access-wrong-client", Title: "アクセストークンの client_id 不一致", ExpectFail: "access.client_id", build: func(s *spec) { s.access["client_id"] = "otherclient" }},
	{Name: "access-id-token", Title: "アクセストークン欄に ID トークン (token_use=id)", ExpectFail: "access.token_use", build: func(s *spec) {
		s.access["token_use"] = "id"
	}},
	{Name: "access-sub-mismatch", Title: "アクセストークンが別ユーザー", ExpectFail: "access.sub", build: func(s *spec) { s.access["sub"] = "99999999-0000-0000-0000-000000000000" }},
	{Name: "access-rogue-key", Title: "アクセストークンを別鍵で署名", ExpectFail: "access.signature", build: func(s *spec) { s.accessKey = nil }},
	{Name: "no-group", Title: "許可グループ未所属 (ALLOWED_GROUPS 設定時のみ失敗)", ExpectFail: "authz.groups", build: func(s *spec) { s.access["cognito:groups"] = []string{"others"} }},
}

func FindScenario(name string) (Scenario, bool) {
	for _, s := range Scenarios {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}

// Headers mints the request headers an ALB would add for the scenario.
func (i *IdP) Headers(name string, now time.Time) (http.Header, error) {
	sc, ok := FindScenario(name)
	if !ok {
		return nil, fmt.Errorf("unknown scenario %q", name)
	}
	exp := float64(now.Add(2 * time.Minute).Unix())
	s := &spec{
		pad:     true,
		signKey: i.albKey,
		dataHeader: map[string]any{
			"typ": "JWT", "kid": i.albKid, "alg": "ES256",
			"iss": i.Issuer(), "client": i.ClientID, "signer": i.ALBArn, "exp": exp,
		},
		dataClaims: map[string]any{
			// Payload = claims from the user info endpoint; exp lives in the JWT header.
			"sub": i.User.Sub, "email_verified": "true", "email": i.User.Email,
			"username": i.User.Username,
		},
		access: jwt.MapClaims{
			"sub": i.User.Sub, "cognito:groups": i.User.Groups, "iss": i.Issuer(),
			"version": 2, "client_id": i.ClientID, "token_use": "access",
			"scope": "openid email", "auth_time": now.Unix(), "iat": now.Unix(),
			"exp": now.Add(time.Hour).Unix(), "jti": "dev-jti", "username": i.User.Username,
		},
		accessKey: i.cogKey,
	}
	sc.build(s)
	if s.signKey == nil {
		s.signKey = i.rogueEC
	}
	if s.accessKey == nil {
		s.accessKey = i.rogueRSA
	}

	h := http.Header{}
	if !s.omitData {
		tok, err := i.dataToken(s)
		if err != nil {
			return nil, err
		}
		h.Set("X-Amzn-Oidc-Data", tok)
	}
	if !s.omitIdentity {
		id := i.User.Sub
		if s.identity != nil {
			id = *s.identity
		}
		h.Set("X-Amzn-Oidc-Identity", id)
	}
	if !s.omitAccess {
		t := jwt.NewWithClaims(jwt.SigningMethodRS256, s.access)
		t.Header["kid"] = i.cogKid
		tok, err := t.SignedString(s.accessKey)
		if err != nil {
			return nil, err
		}
		h.Set("X-Amzn-Oidc-Accesstoken", tok)
	}
	for k, vs := range s.extra {
		h[k] = vs // keep non-canonical keys such as X_Auth_Request_User as-is
	}
	return h, nil
}

func (i *IdP) dataToken(s *spec) (string, error) {
	enc := base64.RawURLEncoding
	if s.pad {
		enc = base64.URLEncoding
	}
	if s.algNone {
		s.dataHeader["alg"] = "none"
	}
	if s.hs256 {
		s.dataHeader["alg"] = "HS256"
	}
	hj, _ := json.Marshal(s.dataHeader)
	cj, _ := json.Marshal(s.dataClaims)
	input := enc.EncodeToString(hj) + "." + enc.EncodeToString(cj)

	var sig []byte
	var err error
	switch {
	case s.algNone:
	case s.hs256:
		sig, err = jwt.SigningMethodHS256.Sign(input, i.albPEM)
	default:
		sig, err = jwt.SigningMethodES256.Sign(input, s.signKey)
	}
	if err != nil {
		return "", err
	}
	if s.tamper {
		s.dataClaims["email"] = "admin@example.com"
		cj, _ = json.Marshal(s.dataClaims)
		parts := strings.SplitN(input, ".", 2)
		input = parts[0] + "." + enc.EncodeToString(cj)
	}
	return input + "." + enc.EncodeToString(sig), nil
}
