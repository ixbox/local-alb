// Package emulator is a local stand-in for an ALB listener rule with an
// authenticate-cognito (OIDC) action: it runs the real authorization-code
// flow against Cognito, keeps the session behind AWSELBAuthSessionCookie-0,
// and forwards requests to the backend with ALB-format x-amzn-oidc-* headers.
package emulator

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"

	"github.com/example/local-alb/internal/albsign"
)

const (
	callbackPath   = "/oauth2/idpresponse" // fixed by ALB
	nonceCookie    = "AWSALBAuthNonce"
	scenarioCookie = "localalb_scenario"
	scenarioHeader = "X-Localalb-Scenario"
	adminPrefix    = "/_localalb/"
	loginTimeout   = 15 * time.Minute // fixed by ALB
	claimsLimit    = 11 * 1024        // ALB returns 500 above this
)

type Config struct {
	Backend           *url.URL
	CognitoBaseURL    string // e.g. https://xxx.auth.ap-northeast-1.amazoncognito.com
	Issuer            string // https://cognito-idp.<region>.amazonaws.com/<pool>
	JWKSURL           string
	ClientID          string
	ClientSecret      string
	Scope             string
	SessionCookieName string
	SessionTimeout    time.Duration
	DataTokenTTL      time.Duration
	PublicBaseURL     string // optional; default derived from the request
	SkipAuthPaths     []string
	AllowUnauthPaths  []string
	DenyUnauthPaths   []string
	HTTPClient        *http.Client
}

type Emulator struct {
	cfg    Config
	signer *albsign.Signer
	jwks   keyfunc.Keyfunc
	rp     *httputil.ReverseProxy
	log    *slog.Logger

	mu       sync.Mutex
	sessions map[string]*session
	pending  map[string]*pending
}

type session struct {
	mu           sync.Mutex
	Claims       map[string]any
	AccessToken  string
	RefreshToken string
	AccessExp    time.Time
	Created      time.Time
	Expires      time.Time
	Refreshes    int
}

type pending struct {
	nonce, bind, orig string
	created           time.Time
}

func New(ctx context.Context, cfg Config, signer *albsign.Signer, log *slog.Logger) (*Emulator, error) {
	if cfg.Backend == nil || cfg.CognitoBaseURL == "" || cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, errors.New("backend, Cognito domain, issuer and client ID are required")
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = cfg.Issuer + "/.well-known/jwks.json"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	kf, err := keyfunc.NewDefaultOverrideCtx(ctx, []string{cfg.JWKSURL}, keyfunc.Override{Client: cfg.HTTPClient})
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	e := &Emulator{cfg: cfg, signer: signer, jwks: kf, log: log, sessions: map[string]*session{}, pending: map[string]*pending{}}
	e.rp = &httputil.ReverseProxy{
		Rewrite: e.rewrite,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Error("backend error", "err", err)
			http.Error(w, "502 Bad Gateway (local-alb: backend unreachable)", http.StatusBadGateway)
		},
	}
	return e, nil
}

func (e *Emulator) Signer() *albsign.Signer { return e.signer }

func (e *Emulator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == callbackPath:
		e.callback(w, r)
		return
	case strings.HasPrefix(p, adminPrefix) || p == strings.TrimSuffix(adminPrefix, "/"):
		e.admin(w, r)
		return
	}

	action := e.action(p)
	if action == "skip" {
		// No authenticate action on this rule: the ALB forwards the request,
		// client-supplied headers included. Backends must still verify.
		e.forward(w, r, nil, false)
		return
	}
	sess := e.session(r)
	if sess != nil {
		e.forward(w, r, sess, true)
		return
	}
	switch action {
	case "allow":
		e.forward(w, r, nil, true)
	case "deny":
		http.Error(w, "401 Authorization Required", http.StatusUnauthorized)
	default:
		e.startLogin(w, r)
	}
}

func (e *Emulator) action(path string) string {
	match := func(ps []string) bool {
		for _, p := range ps {
			if strings.HasSuffix(p, "*") && strings.HasPrefix(path, strings.TrimSuffix(p, "*")) || path == p {
				return true
			}
		}
		return false
	}
	switch {
	case match(e.cfg.SkipAuthPaths):
		return "skip"
	case match(e.cfg.DenyUnauthPaths):
		return "deny"
	case match(e.cfg.AllowUnauthPaths):
		return "allow"
	}
	return "authenticate"
}

func randID() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func (e *Emulator) baseURL(r *http.Request) string {
	if e.cfg.PublicBaseURL != "" {
		return strings.TrimSuffix(e.cfg.PublicBaseURL, "/")
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (e *Emulator) RedirectURI(r *http.Request) string { return e.baseURL(r) + callbackPath }

func (e *Emulator) startLogin(w http.ResponseWriter, r *http.Request) {
	state, nonce, bind := randID(), randID(), randID()
	e.mu.Lock()
	now := time.Now()
	for k, p := range e.pending {
		if now.Sub(p.created) > loginTimeout {
			delete(e.pending, k)
		}
	}
	e.pending[state] = &pending{nonce: nonce, bind: bind, orig: r.URL.RequestURI(), created: now}
	e.mu.Unlock()

	http.SetCookie(w, &http.Cookie{Name: nonceCookie, Value: bind, Path: "/", HttpOnly: true, Secure: isHTTPS(r), MaxAge: int(loginTimeout.Seconds())})
	q := url.Values{
		"client_id":     {e.cfg.ClientID},
		"redirect_uri":  {e.RedirectURI(r)},
		"response_type": {"code"},
		"scope":         {e.cfg.Scope},
		"state":         {state},
		"nonce":         {nonce},
	}
	http.Redirect(w, r, e.cfg.CognitoBaseURL+"/oauth2/authorize?"+q.Encode(), http.StatusFound)
}

func (e *Emulator) fail(w http.ResponseWriter, code int, msg string, args ...any) {
	m := fmt.Sprintf(msg, args...)
	e.log.Warn("auth failed", "status", code, "reason", m)
	http.Error(w, fmt.Sprintf("%d %s (local-alb: %s)", code, http.StatusText(code), m), code)
}

func (e *Emulator) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if errParam := q.Get("error"); errParam != "" {
		e.fail(w, http.StatusUnauthorized, "IdP returned error=%s %s", errParam, q.Get("error_description"))
		return
	}
	e.mu.Lock()
	p := e.pending[q.Get("state")]
	delete(e.pending, q.Get("state"))
	e.mu.Unlock()
	c, _ := r.Cookie(nonceCookie)
	switch {
	case p == nil:
		e.fail(w, http.StatusUnauthorized, "unknown or reused state")
		return
	case c == nil || c.Value != p.bind:
		e.fail(w, http.StatusUnauthorized, "%s cookie missing or mismatched", nonceCookie)
		return
	case time.Since(p.created) > loginTimeout:
		e.fail(w, http.StatusUnauthorized, "login not completed within 15 minutes")
		return
	}

	tok, err := e.tokenRequest(r.Context(), url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {q.Get("code")},
		"redirect_uri": {e.RedirectURI(r)},
	})
	if err != nil {
		e.fail(w, http.StatusUnauthorized, "token exchange: %v", err)
		return
	}
	if err := e.verifyIDToken(r.Context(), tok.IDToken, p.nonce); err != nil {
		e.fail(w, http.StatusUnauthorized, "id_token: %v", err)
		return
	}
	claims, err := e.userInfo(r.Context(), tok.AccessToken)
	if err != nil {
		e.fail(w, http.StatusUnauthorized, "userInfo: %v", err)
		return
	}
	cj, _ := json.Marshal(claims)
	if len(cj)+len(tok.AccessToken) > claimsLimit {
		e.fail(w, http.StatusInternalServerError, "user claims + access token exceed 11K (ELBAuthUserClaimsSizeExceeded)")
		return
	}

	now := time.Now()
	sess := &session{
		Claims: claims, AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken,
		AccessExp: now.Add(time.Duration(tok.ExpiresIn) * time.Second),
		Created:   now, Expires: now.Add(e.cfg.SessionTimeout),
	}
	id := randID()
	e.mu.Lock()
	e.sessions[id] = sess
	e.mu.Unlock()
	e.log.Info("login", "sub", claims["sub"], "access_exp", sess.AccessExp.Format(time.RFC3339))

	http.SetCookie(w, &http.Cookie{Name: nonceCookie, Value: "", Path: "/", MaxAge: -1})
	// ALB sets the cookie expiry to 7 days regardless of the session timeout.
	http.SetCookie(w, &http.Cookie{Name: e.cfg.SessionCookieName + "-0", Value: id, Path: "/", HttpOnly: true,
		Secure: isHTTPS(r), Expires: now.Add(7 * 24 * time.Hour)})
	http.Redirect(w, r, p.orig, http.StatusFound)
}

// session returns the live session for the request, refreshing the user
// claims with the refresh token when the access token has expired.
func (e *Emulator) session(r *http.Request) *session {
	c, err := r.Cookie(e.cfg.SessionCookieName + "-0")
	if err != nil {
		return nil
	}
	e.mu.Lock()
	sess := e.sessions[c.Value]
	e.mu.Unlock()
	if sess == nil {
		return nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	now := time.Now()
	if now.After(sess.Expires) {
		e.drop(c.Value)
		return nil
	}
	if now.Before(sess.AccessExp) {
		return sess
	}
	if sess.RefreshToken == "" {
		e.drop(c.Value)
		return nil
	}
	tok, err := e.tokenRequest(r.Context(), url.Values{"grant_type": {"refresh_token"}, "refresh_token": {sess.RefreshToken}})
	if err == nil {
		var claims map[string]any
		if claims, err = e.userInfo(r.Context(), tok.AccessToken); err == nil {
			sess.Claims, sess.AccessToken = claims, tok.AccessToken
			sess.AccessExp = now.Add(time.Duration(tok.ExpiresIn) * time.Second)
			if tok.RefreshToken != "" {
				sess.RefreshToken = tok.RefreshToken
			}
			sess.Refreshes++
			e.log.Info("refreshed", "sub", claims["sub"], "access_exp", sess.AccessExp.Format(time.RFC3339))
			return sess
		}
	}
	e.log.Warn("refresh failed; re-authenticating", "err", err)
	e.drop(c.Value)
	return nil
}

func (e *Emulator) drop(id string) {
	e.mu.Lock()
	delete(e.sessions, id)
	e.mu.Unlock()
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

func (e *Emulator) tokenRequest(ctx context.Context, form url.Values) (*tokenResponse, error) {
	if e.cfg.ClientSecret == "" {
		form.Set("client_id", e.cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.CognitoBaseURL+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if e.cfg.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(e.cfg.ClientID), url.QueryEscape(e.cfg.ClientSecret))
	}
	resp, err := e.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var t tokenResponse
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, err
	}
	if t.AccessToken == "" {
		return nil, errors.New("no access_token in response")
	}
	if t.ExpiresIn <= 0 {
		t.ExpiresIn = 3600
	}
	return &t, nil
}

func (e *Emulator) verifyIDToken(ctx context.Context, raw, nonce string) error {
	if raw == "" {
		return errors.New("missing (scope must include openid)")
	}
	claims := jwt.MapClaims{}
	_, err := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(e.cfg.Issuer),
		jwt.WithAudience(e.cfg.ClientID),
		jwt.WithExpirationRequired(),
	).ParseWithClaims(raw, claims, e.jwks.KeyfuncCtx(ctx))
	if err != nil {
		return err
	}
	if n, _ := claims["nonce"].(string); n != nonce {
		return errors.New("nonce mismatch")
	}
	return nil
}

func (e *Emulator) userInfo(ctx context.Context, access string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.cfg.CognitoBaseURL+"/oauth2/userInfo", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := e.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	claims := map[string]any{}
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, err
	}
	if s, _ := claims["sub"].(string); s == "" {
		return nil, errors.New("no sub in user info")
	}
	return claims, nil
}

type fwdKey struct{}

type fwd struct {
	headers     http.Header
	stripClient bool
}

func (e *Emulator) scenario(r *http.Request) string {
	if s := r.Header.Get(scenarioHeader); s != "" {
		return s
	}
	if c, err := r.Cookie(scenarioCookie); err == nil {
		return c.Value
	}
	return "genuine"
}

// OIDCHeaders returns what the ALB would add for sess under the scenario.
func (e *Emulator) OIDCHeaders(sess *session, scenario string) (http.Header, error) {
	return e.signer.Headers(scenario, albsign.Input{
		Issuer: e.cfg.Issuer, ClientID: e.cfg.ClientID, Exp: time.Now().Add(e.cfg.DataTokenTTL),
		Claims: sess.Claims, AccessToken: sess.AccessToken,
	})
}

func (e *Emulator) forward(w http.ResponseWriter, r *http.Request, sess *session, stripClient bool) {
	f := &fwd{stripClient: stripClient}
	if sess != nil {
		h, err := e.OIDCHeaders(sess, e.scenario(r))
		if err != nil {
			e.fail(w, http.StatusInternalServerError, "mint headers: %v", err)
			return
		}
		f.headers = h
	}
	e.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), fwdKey{}, f)))
}

func (e *Emulator) rewrite(pr *httputil.ProxyRequest) {
	f, _ := pr.In.Context().Value(fwdKey{}).(*fwd)
	pr.SetURL(e.cfg.Backend)
	pr.Out.Host = pr.In.Host // ALB preserves Host

	// X-Forwarded-* as an ALB would set them (append mode).
	clientIP, _, _ := net.SplitHostPort(pr.In.RemoteAddr)
	xff := pr.In.Header.Get("X-Forwarded-For")
	if xff != "" {
		xff += ", "
	}
	pr.Out.Header.Set("X-Forwarded-For", xff+clientIP)
	proto, port := "http", "80"
	if isHTTPS(pr.In) {
		proto, port = "https", "443"
	}
	if _, p, err := net.SplitHostPort(pr.In.Host); err == nil {
		port = p
	}
	pr.Out.Header.Set("X-Forwarded-Proto", proto)
	pr.Out.Header.Set("X-Forwarded-Port", port)
	pr.Out.Header.Set("X-Amzn-Trace-Id", traceID())
	pr.Out.Header.Del(scenarioHeader)

	if f == nil {
		return
	}
	if f.stripClient {
		for k := range pr.Out.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-amzn-oidc-") {
				delete(pr.Out.Header, k)
			}
		}
	}
	for k, vs := range f.headers {
		pr.Out.Header[k] = append([]string(nil), vs...)
	}
}

func traceID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return "Root=1-" + strconv.FormatInt(time.Now().Unix(), 16) + "-" + hex.EncodeToString(b)
}
