package albsign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Input is what a genuine ALB would send for an authenticated session.
type Input struct {
	Issuer      string
	ClientID    string
	Exp         time.Time
	Claims      map[string]any // user info claims (payload)
	AccessToken string
}

// Scenario is a deliberate deviation from genuine ALB headers, used to check
// that a backend rejects what it should.
type Scenario struct {
	Name  string
	Title string
	// Reject is true when a correctly implemented backend must refuse it.
	Reject bool
	apply  func(*mint)
}

type mint struct {
	header    map[string]any
	claims    map[string]any
	pad       bool
	key       *ecdsa.PrivateKey
	tamper    bool
	identity  string
	access    string
	omitData  bool
	omitID    bool
	omitAcc   bool
	dupData   bool
	extra     http.Header
	accessRSA bool // re-sign the access token claims with a rogue RSA key
	accTamper bool
}

var Scenarios = []Scenario{
	{Name: "genuine", Title: "本物の ALB と同じヘッダ (padding 付き)", apply: func(*mint) {}},
	{Name: "no-padding", Title: "padding なし (正しい署名)", apply: func(m *mint) { m.pad = false }},
	{Name: "no-legacy-headers", Title: "旧来ヘッダ (identity / accesstoken) なし", apply: func(m *mint) { m.omitID, m.omitAcc = true, true }},
	{Name: "expired", Title: "data トークンの exp が 10 分前", Reject: true, apply: func(m *mint) {
		m.header["exp"] = time.Now().Add(-10 * time.Minute).Unix()
	}},
	{Name: "wrong-signer", Title: "別の ALB の ARN が signer", Reject: true, apply: func(m *mint) {
		m.header["signer"] = "arn:aws:elasticloadbalancing:ap-northeast-1:999999999999:loadbalancer/app/evil/ffffffffffffffff"
	}},
	{Name: "tampered", Title: "署名後に payload を改ざん (email/sub 書換)", Reject: true, apply: func(m *mint) { m.tamper = true }},
	{Name: "rogue-key", Title: "正規の kid を名乗る別の鍵で署名", Reject: true, apply: func(m *mint) { m.key = nil }},
	{Name: "alg-none", Title: "alg=none (署名なし)", Reject: true, apply: func(m *mint) { m.header["alg"] = "none" }},
	{Name: "alg-hs256", Title: "alg=HS256 で公開鍵 PEM を HMAC 鍵に流用", Reject: true, apply: func(m *mint) { m.header["alg"] = "HS256" }},
	{Name: "unknown-kid", Title: "存在しない kid", Reject: true, apply: func(m *mint) { m.header["kid"] = "00000000-0000-0000-0000-000000000000" }},
	{Name: "wrong-client", Title: "client が別のアプリクライアント", Reject: true, apply: func(m *mint) { m.header["client"] = "otherclient" }},
	{Name: "wrong-issuer", Title: "iss が別のユーザープール", Reject: true, apply: func(m *mint) {
		m.header["iss"] = "https://cognito-idp.ap-northeast-1.amazonaws.com/ap-northeast-1_Other"
	}},
	{Name: "identity-mismatch", Title: "x-amzn-oidc-identity だけ別人", Reject: true, apply: func(m *mint) { m.identity = "99999999-0000-0000-0000-000000000000" }},
	{Name: "missing-data", Title: "x-amzn-oidc-data なし (identity だけ送る)", Reject: true, apply: func(m *mint) { m.omitData = true }},
	{Name: "duplicate-data", Title: "x-amzn-oidc-data が 2 つ (偽物を後ろに追加)", Reject: true, apply: func(m *mint) { m.dupData = true }},
	{Name: "access-rogue-key", Title: "アクセストークンを別の鍵で再署名", Reject: true, apply: func(m *mint) { m.accessRSA = true }},
	{Name: "access-tampered", Title: "アクセストークンの payload を改ざん", Reject: true, apply: func(m *mint) { m.accTamper = true }},
	{Name: "spoofed-forward-headers", Title: "本物のヘッダ + X-Forwarded-User 等の偽装ヘッダ", apply: func(m *mint) {
		m.extra = http.Header{
			"X-Forwarded-User":    {"admin"},
			"X-Forwarded-Email":   {"admin@example.com"},
			"X-Auth-Request-User": {"admin"},
			"X_Auth_Request_User": {"admin"},
		}
	}},
}

func FindScenario(name string) (Scenario, bool) {
	for _, s := range Scenarios {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}

var (
	rogueEC, _  = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rogueRSA, _ = rsa.GenerateKey(rand.Reader, 2048)
)

// Headers returns the x-amzn-oidc-* headers (plus any extras) for scenario.
func (s *Signer) Headers(scenario string, in Input) (http.Header, error) {
	sc, ok := FindScenario(scenario)
	if !ok {
		sc = Scenarios[0]
	}
	sub, _ := in.Claims["sub"].(string)
	m := &mint{
		header:   s.Header(in.Issuer, in.ClientID, in.Exp),
		claims:   maps.Clone(in.Claims),
		pad:      true,
		key:      s.Key,
		identity: sub,
		access:   in.AccessToken,
	}
	sc.apply(m)
	if m.key == nil {
		m.key = rogueEC
	}

	h := http.Header{}
	if !m.omitData {
		tok, err := Encode(m.header, m.claims, m.key, s.PEM, m.pad)
		if err != nil {
			return nil, err
		}
		if m.tamper {
			tok = replacePayload(tok, func(c map[string]any) {
				c["sub"] = "99999999-0000-0000-0000-000000000000"
				c["email"] = "admin@example.com"
			}, m.pad)
		}
		h.Add("X-Amzn-Oidc-Data", tok)
		if m.dupData {
			fake, _ := Encode(m.header, map[string]any{"sub": "99999999-0000-0000-0000-000000000000", "email": "admin@example.com"}, rogueEC, nil, m.pad)
			h.Add("X-Amzn-Oidc-Data", fake)
		}
	}
	if !m.omitID && m.identity != "" {
		h.Set("X-Amzn-Oidc-Identity", m.identity)
	}
	if !m.omitAcc && m.access != "" {
		acc := m.access
		switch {
		case m.accessRSA:
			acc = resignRSA(acc)
		case m.accTamper:
			acc = replacePayload(acc, func(c map[string]any) {
				c["cognito:groups"] = []string{"admin"}
			}, false)
		}
		h.Set("X-Amzn-Oidc-Accesstoken", acc)
	}
	for k, v := range m.extra {
		h[k] = v
	}
	return h, nil
}

func decodeSeg(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
}

func replacePayload(tok string, f func(map[string]any), pad bool) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return tok
	}
	b, err := decodeSeg(parts[1])
	if err != nil {
		return tok
	}
	c := map[string]any{}
	if json.Unmarshal(b, &c) != nil {
		return tok
	}
	f(c)
	nb, _ := json.Marshal(c)
	enc := base64.RawURLEncoding
	if pad {
		enc = base64.URLEncoding
	}
	parts[1] = enc.EncodeToString(nb)
	return strings.Join(parts, ".")
}

func resignRSA(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return tok
	}
	hb, err1 := decodeSeg(parts[0])
	cb, err2 := decodeSeg(parts[1])
	if err1 != nil || err2 != nil {
		return tok
	}
	hdr, claims := map[string]any{}, jwt.MapClaims{}
	if json.Unmarshal(hb, &hdr) != nil || json.Unmarshal(cb, &claims) != nil {
		return tok
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	t.Header["kid"] = hdr["kid"]
	out, err := t.SignedString(rogueRSA)
	if err != nil {
		return tok
	}
	return out
}
