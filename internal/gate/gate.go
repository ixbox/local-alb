// Package gate is the HTTP front: it verifies ALB/Cognito headers on every
// request, then either reverse-proxies to the upstream with sanitized identity
// headers or renders the verification dashboard.
package gate

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/example/local-alb/internal/verify"
)

const Prefix = "/_auth"

type Config struct {
	Upstream          *url.URL // nil: dashboard-only mode
	Strict            bool     // reject failed requests (false: forward without identity)
	Dashboard         bool
	PassAccessToken   bool
	PassOIDCHeaders   bool
	PreserveHost      bool
	StripALBCookie    bool
	SessionCookieName string // ALB SessionCookieName; shards are <name>-0..3
	CognitoDomain     string
	ClientID          string
	LogoutRedirectURI string
}

type Gate struct {
	cfg Config
	v   *verify.Verifier
	rp  *httputil.ReverseProxy
	log *slog.Logger
}

type ctxKey struct{}

func New(cfg Config, v *verify.Verifier, log *slog.Logger) *Gate {
	g := &Gate{cfg: cfg, v: v, log: log}
	if cfg.Upstream != nil {
		g.rp = &httputil.ReverseProxy{
			Rewrite: g.rewrite,
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				log.Error("upstream error", "err", err, "path", r.URL.Path)
				http.Error(w, "bad gateway", http.StatusBadGateway)
			},
		}
	}
	return g
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == Prefix+"/healthz":
		w.Write([]byte("ok"))
		return
	case p == Prefix+"/logout":
		g.logout(w, r)
		return
	case p == Prefix+"/whoami" && g.cfg.Dashboard:
		g.whoami(w, r)
		return
	case (p == Prefix || p == Prefix+"/") && g.cfg.Dashboard:
		g.dashboard(w, r)
		return
	case strings.HasPrefix(p, Prefix+"/"):
		http.NotFound(w, r)
		return
	}

	if g.rp == nil {
		if g.cfg.Dashboard {
			g.dashboard(w, r)
		} else {
			http.NotFound(w, r)
		}
		return
	}

	res := g.v.Verify(r.Context(), r.Header)
	if !res.OK {
		ids := make([]string, 0)
		for _, c := range res.Failed() {
			ids = append(ids, c.ID)
		}
		g.log.Warn("verification failed", "path", p, "failed", ids, "strict", g.cfg.Strict, "remote", r.RemoteAddr)
		if g.cfg.Strict {
			writeJSON(w, res.HTTPStatus(), map[string]any{
				"error":  http.StatusText(res.HTTPStatus()),
				"failed": res.Failed(),
			})
			return
		}
	} else {
		g.log.Debug("verified", "path", p, "sub", res.Identity.Sub)
	}
	g.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, res)))
}

// identityHeader reports whether an inbound header could be mistaken for one
// this gate is responsible for. Underscore variants are included because some
// stacks (CGI/PHP/Rack/WSGI) treat "_" and "-" alike.
func identityHeader(name string) bool {
	n := strings.ReplaceAll(strings.ToLower(name), "_", "-")
	switch {
	case strings.HasPrefix(n, "x-auth-request-"), strings.HasPrefix(n, "x-amzn-oidc-"):
		return true
	case n == "x-forwarded-user", n == "x-forwarded-email", n == "x-forwarded-preferred-username",
		n == "x-forwarded-groups", n == "x-forwarded-access-token":
		return true
	}
	return false
}

func (g *Gate) rewrite(pr *httputil.ProxyRequest) {
	pr.SetURL(g.cfg.Upstream)
	if g.cfg.PreserveHost {
		pr.Out.Host = pr.In.Host
	}

	// Rewrite drops X-Forwarded-*; carry the ALB's values forward.
	xff := pr.In.Header.Get("X-Forwarded-For")
	if ip, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
		if xff != "" {
			xff += ", "
		}
		xff += ip
	}
	if xff != "" {
		pr.Out.Header.Set("X-Forwarded-For", xff)
	}
	for _, h := range []string{"X-Forwarded-Proto", "X-Forwarded-Port"} {
		if v := pr.In.Header.Get(h); v != "" {
			pr.Out.Header.Set(h, v)
		}
	}
	pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)

	for k := range pr.Out.Header {
		if identityHeader(k) {
			delete(pr.Out.Header, k)
		}
	}
	if g.cfg.StripALBCookie {
		stripCookies(pr.Out, g.cookieName()+"-")
	}

	res, _ := pr.In.Context().Value(ctxKey{}).(*verify.Result)
	verified := res != nil && res.OK && res.Identity != nil
	pr.Out.Header.Set("X-Auth-Request-Verified", strconv.FormatBool(verified))
	if !verified {
		return
	}
	id := res.Identity
	set := func(k, v string) {
		if v != "" {
			pr.Out.Header.Set(k, v)
		}
	}
	set("X-Auth-Request-Sub", id.Sub)
	set("X-Auth-Request-User", firstNonEmpty(id.Username, id.Sub))
	set("X-Auth-Request-Email", id.Email)
	set("X-Auth-Request-Preferred-Username", id.Username)
	set("X-Auth-Request-Groups", strings.Join(id.Groups, ","))
	// oauth2-proxy compatible names (--pass-user-headers)
	set("X-Forwarded-User", firstNonEmpty(id.Username, id.Sub))
	set("X-Forwarded-Email", id.Email)
	set("X-Forwarded-Groups", strings.Join(id.Groups, ","))
	if g.cfg.PassAccessToken {
		set("X-Auth-Request-Access-Token", res.AccessTokenRaw())
		set("X-Forwarded-Access-Token", res.AccessTokenRaw())
	}
	if g.cfg.PassOIDCHeaders {
		for _, k := range []string{verify.HeaderData, verify.HeaderAccess, verify.HeaderIdentity} {
			set(k, pr.In.Header.Get(k))
		}
	}
}

func (g *Gate) cookieName() string {
	if g.cfg.SessionCookieName == "" {
		return "AWSELBAuthSessionCookie"
	}
	return g.cfg.SessionCookieName
}

func stripCookies(r *http.Request, prefix string) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if !strings.HasPrefix(c.Name, prefix) {
			r.AddCookie(c)
		}
	}
}

func (g *Gate) logout(w http.ResponseWriter, r *http.Request) {
	secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	for i := range 4 {
		http.SetCookie(w, &http.Cookie{
			Name: fmt.Sprintf("%s-%d", g.cookieName(), i), Value: "", Path: "/",
			MaxAge: -1, Expires: time.Unix(0, 0), Secure: secure, HttpOnly: true,
		})
	}
	if g.cfg.CognitoDomain != "" && g.cfg.LogoutRedirectURI != "" {
		d := strings.TrimSuffix(strings.TrimPrefix(g.cfg.CognitoDomain, "https://"), "/")
		q := url.Values{"client_id": {g.cfg.ClientID}, "logout_uri": {g.cfg.LogoutRedirectURI}}
		http.Redirect(w, r, "https://"+d+"/logout?"+q.Encode(), http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<p>ALB のセッション Cookie を削除しました。Cognito 側のセッションも終了するには COGNITO_DOMAIN と LOGOUT_REDIRECT_URI を設定してください。</p>`)
}

type viewModel struct {
	Result     *verify.Result
	Config     verify.Config
	Mode       string
	Upstream   string
	DataJSON   string
	AccessJSON string
	ReqHeaders [][2]string
}

func (g *Gate) whoami(w http.ResponseWriter, r *http.Request) {
	res := g.v.Verify(r.Context(), r.Header)
	writeJSON(w, http.StatusOK, res)
}

//go:embed dashboard.html
var dashboardHTML string

var tmpl = template.Must(template.New("d").Parse(dashboardHTML))

func (g *Gate) dashboard(w http.ResponseWriter, r *http.Request) {
	res := g.v.Verify(r.Context(), r.Header)
	vm := viewModel{
		Result:   res,
		Config:   g.v.Config(),
		Mode:     map[bool]string{true: "strict", false: "report"}[g.cfg.Strict],
		Upstream: "(なし: ダッシュボード専用)",
	}
	if g.cfg.Upstream != nil {
		vm.Upstream = g.cfg.Upstream.String()
	}
	vm.DataJSON = pretty(map[string]any{"header": res.Data.Header, "claims": res.Data.Claims})
	vm.AccessJSON = pretty(map[string]any{"header": res.Access.Header, "claims": res.Access.Claims})
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := strings.Join(r.Header[k], ", ")
		switch strings.ToLower(k) {
		case "cookie", "authorization":
			v = "(redacted)"
		case "x-amzn-oidc-data", "x-amzn-oidc-accesstoken":
			if len(v) > 64 {
				v = v[:40] + "…" + v[len(v)-16:]
			}
		}
		vm.ReqHeaders = append(vm.ReqHeaders, [2]string{k, v})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := tmpl.Execute(w, vm); err != nil {
		g.log.Error("template", "err", err)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func pretty(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
