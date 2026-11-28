package emulator_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/example/local-alb/internal/albsign"
	"github.com/example/local-alb/internal/emulator"
	"github.com/example/local-alb/internal/mockcognito"
	"github.com/example/local-alb/internal/verify"
)

const clientID, secret = "cid", "csecret"

type env struct {
	alb      *httptest.Server
	verifier *verify.Verifier
	backend  chan http.Header
	client   *http.Client
}

func setup(t *testing.T, accessTTL time.Duration, mutate func(*emulator.Config)) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	var mockURL string
	mockSrv := httptest.NewUnstartedServer(nil)
	mockSrv.Start()
	mockURL = mockSrv.URL
	mock, err := mockcognito.New(mockcognito.Config{Issuer: mockURL, ClientID: clientID, ClientSecret: secret,
		AccessTTL: accessTTL, Users: mockcognito.DefaultUsers()})
	if err != nil {
		t.Fatal(err)
	}
	mockSrv.Config.Handler = mock.Handler()
	t.Cleanup(mockSrv.Close)

	recv := make(chan http.Header, 10)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recv <- r.Header.Clone()
		w.Write([]byte("backend:" + r.URL.Path))
	}))
	t.Cleanup(backend.Close)
	bu, _ := url.Parse(backend.URL)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, _ := albsign.New(key, "arn:aws:elasticloadbalancing:ap-northeast-1:000000000000:loadbalancer/app/local-alb/0")
	cfg := emulator.Config{
		Backend: bu, CognitoBaseURL: mockURL, Issuer: mockURL, ClientID: clientID, ClientSecret: secret,
		Scope: "openid email", SessionCookieName: "AWSELBAuthSessionCookie",
		SessionTimeout: time.Hour, DataTokenTTL: 2 * time.Minute,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	em, err := emulator.New(ctx, cfg, signer, log)
	if err != nil {
		t.Fatal(err)
	}
	alb := httptest.NewServer(em)
	t.Cleanup(alb.Close)

	v, err := verify.New(ctx, verify.Config{
		ALBArns: []string{signer.Signer}, ClientID: clientID, Issuer: mockURL,
		ALBKeyURL: alb.URL + "/_localalb/keys/{kid}", Leeway: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	return &env{alb: alb, verifier: v, backend: recv, client: &http.Client{Jar: jar}}
}

// login follows the redirect to mock Cognito and submits the login form.
func (e *env) login(t *testing.T, path string) *http.Response {
	t.Helper()
	resp, err := e.client.Get(e.alb.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Request.URL.Path, "/oauth2/authorize") {
		t.Fatalf("expected redirect to authorize, landed on %s", resp.Request.URL)
	}
	form := resp.Request.URL.Query()
	form.Set("username", "alice")
	resp, err = e.client.PostForm(resp.Request.URL.Scheme+"://"+resp.Request.URL.Host+"/oauth2/authorize", form)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (e *env) get(t *testing.T, path string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.alb.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestLoginFlowAndGenuineHeaders(t *testing.T) {
	e := setup(t, time.Hour, nil)
	resp := e.login(t, "/app/page?x=1")
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "backend:/app/page" {
		t.Fatalf("after login got %q (status %d)", b, resp.StatusCode)
	}
	h := <-e.backend
	if !strings.HasSuffix(h.Get("X-Amzn-Oidc-Data"), "=") {
		t.Errorf("data token should be padded: %s", h.Get("X-Amzn-Oidc-Data"))
	}
	res := e.verifier.Verify(context.Background(), h)
	if !res.OK {
		t.Fatalf("genuine headers failed verification: %+v", res.Failed())
	}
	if res.Identity.Email != "alice@example.com" || res.Identity.Sub != mockcognito.DefaultUsers()[0].Sub {
		t.Fatalf("identity: %+v", res.Identity)
	}
	if _, ok := res.Data.Claims["exp"]; ok {
		t.Errorf("exp should be in the JWT header only, payload: %v", res.Data.Claims)
	}
	for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Amzn-Trace-Id"} {
		if h.Get(k) == "" {
			t.Errorf("missing %s", k)
		}
	}
}

func TestScenariosAgainstVerifier(t *testing.T) {
	e := setup(t, time.Hour, nil)
	e.login(t, "/").Body.Close()
	<-e.backend
	for _, sc := range albsign.Scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			e.get(t, "/x", map[string]string{"X-LocalALB-Scenario": sc.Name})
			h := <-e.backend
			if h.Get("X-Localalb-Scenario") != "" {
				t.Error("scenario header leaked to backend")
			}
			res := e.verifier.Verify(context.Background(), h)
			if res.OK == sc.Reject {
				t.Fatalf("reject=%v but verifier OK=%v failed=%+v", sc.Reject, res.OK, res.Failed())
			}
		})
	}
}

func TestClientSuppliedOIDCHeadersReplaced(t *testing.T) {
	e := setup(t, time.Hour, nil)
	e.login(t, "/").Body.Close()
	<-e.backend
	e.get(t, "/x", map[string]string{"X-Amzn-Oidc-Identity": "evil", "X-Amzn-Oidc-Data": "forged"})
	h := <-e.backend
	if len(h.Values("X-Amzn-Oidc-Data")) != 1 || h.Get("X-Amzn-Oidc-Identity") == "evil" {
		t.Fatalf("client headers not replaced: %v", h)
	}
}

func TestRefreshOnAccessExpiry(t *testing.T) {
	e := setup(t, time.Hour, nil)
	e.login(t, "/").Body.Close()
	first := (<-e.backend).Get("X-Amzn-Oidc-Accesstoken")
	resp, _ := e.get(t, "/_localalb/expire-access", nil) // follows redirect to status page
	if resp.StatusCode != 200 {
		t.Fatalf("expire-access: %d", resp.StatusCode)
	}
	e.get(t, "/y", nil)
	second := (<-e.backend).Get("X-Amzn-Oidc-Accesstoken")
	if second == "" || second == first {
		t.Fatal("access token was not refreshed")
	}
}

func TestListenerRuleActions(t *testing.T) {
	e := setup(t, time.Hour, func(c *emulator.Config) {
		c.SkipAuthPaths = []string{"/health"}
		c.DenyUnauthPaths = []string{"/api/*"}
		c.AllowUnauthPaths = []string{"/public/*"}
	})
	noRedirect := *e.client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	e.client = &noRedirect

	if r, _ := e.get(t, "/api/items", nil); r.StatusCode != 401 {
		t.Errorf("deny path: %d", r.StatusCode)
	}
	if r, _ := e.get(t, "/public/a", nil); r.StatusCode != 200 {
		t.Errorf("allow path: %d", r.StatusCode)
	} else if h := <-e.backend; h.Get("X-Amzn-Oidc-Data") != "" {
		t.Error("allow path without session must not carry claims")
	}
	// No authenticate action: client headers pass through untouched.
	if r, _ := e.get(t, "/health", map[string]string{"X-Amzn-Oidc-Data": "forged"}); r.StatusCode != 200 {
		t.Errorf("skip path: %d", r.StatusCode)
	} else if h := <-e.backend; h.Get("X-Amzn-Oidc-Data") != "forged" {
		t.Error("skip path should pass client headers through")
	}
	r, _ := e.get(t, "/private", nil)
	if r.StatusCode != 302 || !strings.Contains(r.Header.Get("Location"), "/oauth2/authorize") {
		t.Errorf("authenticate path: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	loc, _ := url.Parse(r.Header.Get("Location"))
	q := loc.Query()
	if q.Get("redirect_uri") != e.alb.URL+"/oauth2/idpresponse" || q.Get("nonce") == "" || q.Get("state") == "" {
		t.Errorf("authorize params: %v", q)
	}
}

func TestCallbackRejectsForgedState(t *testing.T) {
	e := setup(t, time.Hour, nil)
	r, body := e.get(t, "/oauth2/idpresponse?code=x&state=forged", nil)
	if r.StatusCode != 401 {
		t.Fatalf("status %d: %s", r.StatusCode, body)
	}
}

func TestKeyEndpoint(t *testing.T) {
	e := setup(t, time.Hour, nil)
	e.login(t, "/").Body.Close()
	h := <-e.backend
	res := e.verifier.Verify(context.Background(), h)
	kid, _ := res.Data.Header["kid"].(string)
	r, body := e.get(t, "/_localalb/keys/"+kid, nil)
	if r.StatusCode != 200 || !strings.Contains(body, "BEGIN PUBLIC KEY") {
		t.Fatalf("key endpoint: %d %s", r.StatusCode, body)
	}
	_, js := e.get(t, "/_localalb/headers", nil)
	var hh map[string][]string
	if err := json.Unmarshal([]byte(js), &hh); err != nil || len(hh["X-Amzn-Oidc-Data"]) != 1 {
		t.Fatalf("headers endpoint: %s", js)
	}
}
