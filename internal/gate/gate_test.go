package gate_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/example/local-alb/internal/forge"
	"github.com/example/local-alb/internal/gate"
	"github.com/example/local-alb/internal/verify"
)

type stack struct {
	idp      *forge.IdP
	verifier *verify.Verifier
	gate     *httptest.Server
	received chan http.Header
}

func newStack(t *testing.T, strict bool, groups []string) *stack {
	t.Helper()
	p := forge.DefaultParams()
	idp, err := forge.NewIdP(p)
	if err != nil {
		t.Fatal(err)
	}
	keys := httptest.NewServer(idp.Handler())
	t.Cleanup(keys.Close)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := verify.New(ctx, verify.Config{
		Region: p.Region, ALBArns: []string{p.ALBArn}, UserPoolID: p.UserPoolID, ClientID: p.ClientID,
		ALBKeyURL: keys.URL + "/alb-keys/{kid}", CognitoJWKSURL: keys.URL + "/cognito/jwks.json",
		AllowedGroups: groups, Leeway: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	recv := make(chan http.Header, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recv <- r.Header.Clone()
		w.Write([]byte("upstream"))
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)

	g := gate.New(gate.Config{Upstream: u, Strict: strict, Dashboard: true, StripALBCookie: true, PreserveHost: true, ClientID: p.ClientID},
		v, slog.New(slog.NewTextHandler(io.Discard, nil)))
	gs := httptest.NewServer(g)
	t.Cleanup(gs.Close)
	return &stack{idp: idp, verifier: v, gate: gs, received: recv}
}

// do sends a raw request so that non-canonical header names survive.
func (s *stack) do(t *testing.T, path string, h http.Header) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, s.gate.URL+path, nil)
	for k, vs := range h {
		req.Header[k] = vs
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestScenarios(t *testing.T) {
	s := newStack(t, true, []string{"testers"})
	for _, sc := range forge.Scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			h, err := s.idp.Headers(sc.Name, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			res := s.verifier.Verify(context.Background(), h)
			if sc.ExpectFail == "" {
				if !res.OK {
					t.Fatalf("expected pass, failed: %+v", res.Failed())
				}
				return
			}
			if res.OK {
				t.Fatalf("expected failure of %s, but verification passed", sc.ExpectFail)
			}
			c, ok := res.Check(sc.ExpectFail)
			if !ok || c.Status != verify.Fail {
				t.Fatalf("expected check %s to fail; got %+v (all failed: %+v)", sc.ExpectFail, c, res.Failed())
			}
		})
	}
}

// Per the ALB docs only x-amzn-oidc-data is signed; the legacy headers are
// optional unless group checks need the access token.
func TestLegacyHeadersOptional(t *testing.T) {
	s := newStack(t, true, nil)
	h, _ := s.idp.Headers("no-legacy-headers", time.Now())
	res := s.verifier.Verify(context.Background(), h)
	if !res.OK || res.Identity == nil {
		t.Fatalf("expected pass without legacy headers: %+v", res.Failed())
	}
	for _, id := range []string{"identity.match", "access.present"} {
		if c, _ := res.Check(id); c.Status != verify.Skip {
			t.Errorf("%s: %+v, want skip", id, c)
		}
	}
}

func TestDuplicateHeaderRejected(t *testing.T) {
	s := newStack(t, true, nil)
	h, _ := s.idp.Headers("valid", time.Now())
	h.Add("X-Amzn-Oidc-Identity", "someone-else")
	res := s.verifier.Verify(context.Background(), h)
	if c, _ := res.Check("headers.single"); c.Status != verify.Fail {
		t.Fatalf("duplicate header not detected: %+v", c)
	}
}

func TestProxyStrictRejects(t *testing.T) {
	s := newStack(t, true, []string{"testers"})
	cases := map[string]int{"wrong-signer": 401, "missing-data": 401, "no-group": 403}
	for name, want := range cases {
		h, _ := s.idp.Headers(name, time.Now())
		resp := s.do(t, "/app", h)
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, want)
		}
		select {
		case <-s.received:
			t.Errorf("%s: request reached upstream", name)
		default:
		}
	}
}

func TestProxyInjectsAndStripsHeaders(t *testing.T) {
	s := newStack(t, true, nil)
	h, _ := s.idp.Headers("spoofed-forward-headers", time.Now())
	h.Set("Cookie", "AWSELBAuthSessionCookie-0=secret; app=keep")
	resp := s.do(t, "/app", h)
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	got := <-s.received
	u := forge.DefaultParams().User
	want := map[string]string{
		"X-Auth-Request-Verified": "true",
		"X-Auth-Request-User":     u.Username,
		"X-Auth-Request-Sub":      u.Sub,
		"X-Auth-Request-Email":    u.Email,
		"X-Auth-Request-Groups":   "testers",
		"X-Forwarded-User":        u.Username,
		"Cookie":                  "app=keep",
	}
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.Get(k), v)
		}
	}
	for _, k := range []string{"X_Auth_Request_User", "X-Amzn-Oidc-Data", "X-Amzn-Oidc-Accesstoken", "X-Auth-Request-Access-Token"} {
		if _, ok := got[k]; ok {
			t.Errorf("header %s should have been stripped", k)
		}
	}
	if len(got.Values("X-Auth-Request-User")) != 1 {
		t.Errorf("X-Auth-Request-User has multiple values: %v", got.Values("X-Auth-Request-User"))
	}
}

func TestReportModeForwardsWithoutIdentity(t *testing.T) {
	s := newStack(t, false, nil)
	h, _ := s.idp.Headers("tampered", time.Now())
	h.Set("X-Auth-Request-User", "admin")
	resp := s.do(t, "/app", h)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	got := <-s.received
	if got.Get("X-Auth-Request-Verified") != "false" || got.Get("X-Auth-Request-User") != "" {
		t.Fatalf("unexpected identity headers upstream: %v", got)
	}
}

func TestWhoamiAndHealthz(t *testing.T) {
	s := newStack(t, true, nil)
	if r := s.do(t, "/_auth/healthz", nil); r.StatusCode != 200 {
		t.Fatalf("healthz %d", r.StatusCode)
	}
	h, _ := s.idp.Headers("valid", time.Now())
	r := s.do(t, "/_auth/whoami", h)
	var res verify.Result
	if err := json.NewDecoder(r.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Identity == nil || res.Identity.Sub != forge.DefaultParams().User.Sub {
		t.Fatalf("whoami: %+v", res)
	}
	if r := s.do(t, "/_auth/", h); r.StatusCode != 200 {
		t.Fatalf("dashboard %d", r.StatusCode)
	}
}
