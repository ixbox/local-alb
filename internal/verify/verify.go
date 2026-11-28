// Package verify validates the headers an AWS ALB adds after Cognito
// authentication (x-amzn-oidc-data / -accesstoken / -identity) and reports
// the outcome of every individual check.
package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"

	"github.com/example/local-alb/internal/albkeys"
)

const (
	HeaderData     = "X-Amzn-Oidc-Data"
	HeaderAccess   = "X-Amzn-Oidc-Accesstoken"
	HeaderIdentity = "X-Amzn-Oidc-Identity"
)

type Config struct {
	Region     string
	ALBArns    []string // accepted values of the "signer" header field
	UserPoolID string
	ClientID   string
	// Issuer defaults to https://cognito-idp.<region>.amazonaws.com/<pool>.
	Issuer string
	// ALBKeyURL is a template with {region} and {kid}.
	ALBKeyURL string
	// CognitoJWKSURL defaults to <Issuer>/.well-known/jwks.json.
	CognitoJWKSURL     string
	RequireAccessToken bool
	AllowedGroups      []string
	Leeway             time.Duration
	HTTPClient         *http.Client
}

func (c *Config) fill() error {
	if len(c.ALBArns) == 0 {
		return errors.New("ALB_ARN is required")
	}
	if c.ClientID == "" {
		return errors.New("COGNITO_CLIENT_ID is required")
	}
	if c.Issuer == "" {
		if c.Region == "" || c.UserPoolID == "" {
			return errors.New("AWS_REGION and COGNITO_USER_POOL_ID are required")
		}
		c.Issuer = fmt.Sprintf("https://cognito-idp.%s.amazonaws.com/%s", c.Region, c.UserPoolID)
	}
	if c.CognitoJWKSURL == "" {
		c.CognitoJWKSURL = c.Issuer + "/.well-known/jwks.json"
	}
	if c.ALBKeyURL == "" {
		c.ALBKeyURL = albkeys.DefaultURLTemplate
	}
	if strings.Contains(c.ALBKeyURL, "{region}") && c.Region == "" {
		return errors.New("AWS_REGION is required")
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return nil
}

type Verifier struct {
	cfg     Config
	albKeys *albkeys.Fetcher
	jwks    keyfunc.Keyfunc
	now     func() time.Time
}

// New builds a Verifier. The Cognito JWKS is fetched in the background; a
// failure at startup does not prevent the server from starting.
func New(ctx context.Context, cfg Config) (*Verifier, error) {
	if err := cfg.fill(); err != nil {
		return nil, err
	}
	kf, err := keyfunc.NewDefaultOverrideCtx(ctx, []string{cfg.CognitoJWKSURL}, keyfunc.Override{
		Client:      cfg.HTTPClient,
		HTTPTimeout: 10 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("cognito jwks: %w", err)
	}
	return &Verifier{
		cfg:     cfg,
		albKeys: albkeys.New(cfg.ALBKeyURL, cfg.Region, cfg.HTTPClient),
		jwks:    kf,
		now:     time.Now,
	}, nil
}

func (v *Verifier) Config() Config { return v.cfg }

// SetClock overrides the time source (tests).
func (v *Verifier) SetClock(now func() time.Time) { v.now = now }

type Status string

const (
	Pass Status = "pass"
	Fail Status = "fail"
	Skip Status = "skip"
)

type Check struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type TokenView struct {
	Present  bool           `json:"present"`
	Verified bool           `json:"signature_verified"`
	Header   map[string]any `json:"header,omitempty"`
	Claims   map[string]any `json:"claims,omitempty"`
	Raw      string         `json:"raw_preview,omitempty"`
}

type Identity struct {
	Sub      string   `json:"sub"`
	Username string   `json:"username,omitempty"`
	Email    string   `json:"email,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	Scope    string   `json:"scope,omitempty"`
}

type Result struct {
	OK             bool      `json:"ok"`
	VerifiedAt     time.Time `json:"verified_at"`
	Checks         []Check   `json:"checks"`
	Identity       *Identity `json:"identity,omitempty"`
	Data           TokenView `json:"data_token"`
	Access         TokenView `json:"access_token"`
	IdentityHeader string    `json:"identity_header,omitempty"`

	accessRaw string
}

func (r *Result) add(id, name string, st Status, format string, args ...any) bool {
	d := format
	if len(args) > 0 {
		d = fmt.Sprintf(format, args...)
	}
	r.Checks = append(r.Checks, Check{ID: id, Name: name, Status: st, Detail: d})
	return st != Fail
}

func (r *Result) Failed() []Check {
	var out []Check
	for _, c := range r.Checks {
		if c.Status == Fail {
			out = append(out, c)
		}
	}
	return out
}

// Check returns the check with the given id, if any.
func (r *Result) Check(id string) (Check, bool) {
	for _, c := range r.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return Check{}, false
}

// HTTPStatus is 403 when only authorization checks failed, 401 otherwise.
func (r *Result) HTTPStatus() int {
	if r.OK {
		return http.StatusOK
	}
	for _, c := range r.Failed() {
		if !strings.HasPrefix(c.ID, "authz.") {
			return http.StatusUnauthorized
		}
	}
	return http.StatusForbidden
}

// AccessTokenRaw returns the access token as received (only when verified).
func (r *Result) AccessTokenRaw() string { return r.accessRaw }

func (v *Verifier) Verify(ctx context.Context, h http.Header) *Result {
	res := &Result{VerifiedAt: v.now().UTC()}

	// A header that occurs more than once means someone besides the ALB
	// supplied it; refuse to pick one.
	dup := []string{}
	for _, k := range []string{HeaderData, HeaderAccess, HeaderIdentity} {
		if len(h.Values(k)) > 1 {
			dup = append(dup, k)
		}
	}
	if len(dup) > 0 {
		res.add("headers.single", "OIDCヘッダが重複していない", Fail, "重複: %s", strings.Join(dup, ", "))
	} else {
		res.add("headers.single", "OIDCヘッダが重複していない", Pass, "")
	}

	dataRaw := h.Get(HeaderData)
	dataClaims, dataOK := v.verifyData(ctx, dataRaw, res)
	dataSub, _ := dataClaims["sub"].(string)

	idHdr := h.Get(HeaderIdentity)
	res.IdentityHeader = idHdr
	// x-amzn-oidc-identity is a legacy, unsigned header (per the ALB docs the
	// only trustworthy source is the signed x-amzn-oidc-data). We never use it
	// as identity; we only require it to agree when it is present.
	const idName = "x-amzn-oidc-identity (旧来・署名なし) が data の sub と一致"
	switch {
	case idHdr == "":
		res.add("identity.match", idName, Skip, "ヘッダなし (旧来ヘッダのため必須にしない)")
	case dataSub == "":
		res.add("identity.match", idName, Skip, "data トークンの sub が取得できないため比較不可")
	case idHdr != dataSub:
		res.add("identity.match", idName, Fail, "identity=%q / sub=%q", idHdr, dataSub)
	default:
		res.add("identity.match", idName, Pass, "")
	}

	accRaw := h.Get(HeaderAccess)
	accClaims, accOK := v.verifyAccess(ctx, accRaw, dataSub, res)

	groups := stringSlice(accClaims["cognito:groups"])
	if len(v.cfg.AllowedGroups) > 0 {
		const n = "許可グループに所属 (cognito:groups)"
		switch {
		case !accOK:
			res.add("authz.groups", n, Fail, "グループ判定には検証済みアクセストークンが必要です")
		case slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(v.cfg.AllowedGroups, g) }):
			res.add("authz.groups", n, Pass, "所属: %v", groups)
		default:
			res.add("authz.groups", n, Fail, "所属 %v は許可 %v のいずれにも該当しません", groups, v.cfg.AllowedGroups)
		}
	}

	res.OK = len(res.Failed()) == 0
	if res.OK && dataOK {
		id := &Identity{
			Sub:    dataSub,
			Email:  str(dataClaims["email"]),
			Groups: groups,
			Scope:  str(accClaims["scope"]),
		}
		id.Username = firstNonEmpty(str(dataClaims["username"]), str(accClaims["username"]), str(dataClaims["cognito:username"]))
		res.Identity = id
		if accOK {
			res.accessRaw = accRaw
		}
	}
	return res
}

func (v *Verifier) verifyData(ctx context.Context, raw string, res *Result) (map[string]any, bool) {
	if raw == "" {
		res.add("data.present", "x-amzn-oidc-data が存在", Fail, "ヘッダがありません (ALB の認証アクションを経由していない可能性)")
		return map[string]any{}, false
	}
	res.add("data.present", "x-amzn-oidc-data が存在", Pass, "")
	res.Data.Present = true
	res.Data.Raw = preview(raw)

	// ALB emits base64url *with* padding, which strict JWT parsers reject.
	parser := jwt.NewParser(jwt.WithPaddingAllowed())
	claims := jwt.MapClaims{}
	unv, _, err := parser.ParseUnverified(raw, claims)
	if err != nil {
		res.add("data.decode", "JWT として decode できる", Fail, "%v", err)
		return map[string]any{}, false
	}
	res.add("data.decode", "JWT として decode できる (padding 許容)", Pass, "padding=%t", strings.Contains(raw, "="))
	res.Data.Header = unv.Header
	res.Data.Claims = claims
	hdr := unv.Header
	ok := true

	alg, _ := hdr["alg"].(string)
	algOK := res.add("data.alg", "alg が ES256", status(alg == "ES256"), "alg=%q", alg)

	signer, _ := hdr["signer"].(string)
	signerOK := res.add("data.signer", "signer が許可された ALB ARN", status(slices.Contains(v.cfg.ALBArns, signer)), "signer=%q", signer)

	kid, _ := hdr["kid"].(string)
	if algOK && signerOK {
		key, kerr := v.albKeys.Get(ctx, kid)
		if kerr != nil {
			res.add("data.key", "ALB 公開鍵を取得 (kid)", Fail, "%v", kerr)
			res.add("data.signature", "ES256 署名が正しい", Skip, "公開鍵が無いため未実施")
			ok = false
		} else {
			res.add("data.key", "ALB 公開鍵を取得 (kid)", Pass, "%s", v.albKeys.URL(kid))
			vp := jwt.NewParser(jwt.WithPaddingAllowed(), jwt.WithValidMethods([]string{"ES256"}), jwt.WithoutClaimsValidation())
			if _, err := vp.Parse(raw, func(*jwt.Token) (any, error) { return key, nil }); err != nil {
				ok = res.add("data.signature", "ES256 署名が正しい", Fail, "%v", err) && ok
			} else {
				res.Data.Verified = true
				res.add("data.signature", "ES256 署名が正しい", Pass, "")
			}
		}
	} else {
		res.add("data.signature", "ES256 署名が正しい", Skip, "alg / signer の検証に失敗したため鍵を取得しません")
		ok = false
	}

	now := v.now()
	expOK := true
	var details []string
	if exp, has := num(hdr["exp"]); has {
		details = append(details, "header.exp="+fmtUnix(exp))
		expOK = expOK && v.notExpired(exp, now)
	} else {
		details = append(details, "header.exp なし")
		expOK = false
	}
	if exp, has := num(claims["exp"]); has {
		details = append(details, "claims.exp="+fmtUnix(exp))
		expOK = expOK && v.notExpired(exp, now)
	}
	ok = res.add("data.exp", "有効期限内 (exp)", status(expOK), "%s", strings.Join(details, ", ")) && ok

	client, _ := hdr["client"].(string)
	ok = res.add("data.client", "client が Cognito アプリクライアント ID と一致", status(client == v.cfg.ClientID), "client=%q", client) && ok

	iss, _ := hdr["iss"].(string)
	ok = res.add("data.iss", "iss が Cognito ユーザープールと一致", status(iss == v.cfg.Issuer), "iss=%q", iss) && ok

	sub, _ := claims["sub"].(string)
	ok = res.add("data.sub", "sub が存在", status(sub != ""), "sub=%q", sub) && ok

	return claims, ok && algOK && signerOK && res.Data.Verified
}

func (v *Verifier) verifyAccess(ctx context.Context, raw, dataSub string, res *Result) (map[string]any, bool) {
	// ALB documents x-amzn-oidc-accesstoken as a legacy header that it does
	// not sign. For Cognito it is still a Cognito-signed JWT, so when present
	// we verify it against the user pool JWKS.
	const n = "x-amzn-oidc-accesstoken が存在"
	if raw == "" {
		switch {
		case v.cfg.RequireAccessToken:
			res.add("access.present", n, Fail, "ヘッダがありません (REQUIRE_ACCESS_TOKEN=true)")
		case len(v.cfg.AllowedGroups) > 0:
			res.add("access.present", n, Fail, "ヘッダがありません (ALLOWED_GROUPS の判定に必要)")
		default:
			res.add("access.present", n, Skip, "ヘッダなし (旧来ヘッダのため必須にしない)")
		}
		return map[string]any{}, false
	}
	res.add("access.present", n, Pass, "")
	res.Access.Present = true
	res.Access.Raw = preview(raw)

	claims := jwt.MapClaims{}
	unv, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	if err != nil {
		res.add("access.decode", "JWT として decode できる", Fail, "%v", err)
		return map[string]any{}, false
	}
	res.Access.Header = unv.Header
	res.Access.Claims = claims
	ok := true

	vp := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithoutClaimsValidation())
	if _, err := vp.Parse(raw, v.jwks.KeyfuncCtx(ctx)); err != nil {
		ok = res.add("access.signature", "RS256 署名が正しい (Cognito JWKS)", Fail, "%v", err) && ok
	} else {
		res.Access.Verified = true
		res.add("access.signature", "RS256 署名が正しい (Cognito JWKS)", Pass, "kid=%v", unv.Header["kid"])
	}

	exp, has := num(claims["exp"])
	ok = res.add("access.exp", "有効期限内 (exp)", status(has && v.notExpired(exp, v.now())), "exp=%s", fmtUnix(exp)) && ok

	iss := str(claims["iss"])
	ok = res.add("access.iss", "iss が Cognito ユーザープールと一致", status(iss == v.cfg.Issuer), "iss=%q", iss) && ok

	use := str(claims["token_use"])
	ok = res.add("access.token_use", "token_use が access", status(use == "access"), "token_use=%q", use) && ok

	cid := str(claims["client_id"])
	ok = res.add("access.client_id", "client_id がアプリクライアント ID と一致", status(cid == v.cfg.ClientID), "client_id=%q", cid) && ok

	sub := str(claims["sub"])
	ok = res.add("access.sub", "sub が data トークンと一致", status(sub != "" && sub == dataSub), "access.sub=%q / data.sub=%q", sub, dataSub) && ok

	return claims, ok && res.Access.Verified
}

func (v *Verifier) notExpired(exp float64, now time.Time) bool {
	return now.Before(time.Unix(int64(exp), 0).Add(v.cfg.Leeway))
}

func status(b bool) Status {
	if b {
		return Pass
	}
	return Fail
}

func num(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	}
	return 0, false
}

func fmtUnix(f float64) string {
	if f == 0 {
		return "(なし)"
	}
	return time.Unix(int64(f), 0).UTC().Format(time.RFC3339)
}

func str(v any) string { s, _ := v.(string); return s }

func stringSlice(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, a := range arr {
		if s, ok := a.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func preview(s string) string {
	if len(s) <= 48 {
		return s
	}
	return s[:24] + "…" + s[len(s)-16:]
}
