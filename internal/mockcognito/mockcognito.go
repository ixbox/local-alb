// Package mockcognito is a minimal stand-in for a Cognito user pool domain
// (authorize / token / userInfo / logout / JWKS) for offline use and tests.
// It implements only what an ALB uses.
package mockcognito

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type User struct {
	Sub      string
	Username string
	Email    string
	Groups   []string
}

type Config struct {
	Issuer       string // also the base URL the endpoints are served from
	ClientID     string
	ClientSecret string // empty: public client
	AccessTTL    time.Duration
	Users        []User
}

type Server struct {
	cfg  Config
	key  *rsa.PrivateKey
	kid  string
	mu   sync.Mutex
	code map[string]grant
	rt   map[string]grant
}

type grant struct {
	user    User
	nonce   string
	scope   string
	expires time.Time
}

func New(cfg Config) (*Server, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	if cfg.AccessTTL == 0 {
		cfg.AccessTTL = time.Hour
	}
	return &Server{cfg: cfg, key: k, kid: "mock-cognito-1", code: map[string]grant{}, rt: map[string]grant{}}, nil
}

func DefaultUsers() []User {
	return []User{
		{Sub: "11111111-2222-3333-4444-555555555555", Username: "alice", Email: "alice@example.com", Groups: []string{"testers"}},
		{Sub: "66666666-7777-8888-9999-000000000000", Username: "bob", Email: "bob@example.com"},
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /oauth2/authorize", s.authorize)
	mux.HandleFunc("POST /oauth2/authorize", s.login)
	mux.HandleFunc("POST /oauth2/token", s.token)
	mux.HandleFunc("GET /oauth2/userInfo", s.userInfo)
	mux.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	mux.HandleFunc("GET /logout", func(w http.ResponseWriter, r *http.Request) {
		if u := r.URL.Query().Get("logout_uri"); u != "" {
			http.Redirect(w, r, u, http.StatusFound)
			return
		}
		w.Write([]byte("logged out"))
	})
	return mux
}

func randID() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

var loginTmpl = template.Must(template.New("l").Parse(`<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>mock Cognito</title>
<style>body{font:15px -apple-system,"Hiragino Sans",sans-serif;margin:40px}button{font-size:15px;padding:8px 16px;margin:4px}</style></head><body>
<h1>mock Cognito ログイン</h1><p>オフライン検証用の偽 Cognito です。ログインするユーザーを選んでください。</p>
<form method="post">{{range $k, $v := .Query}}<input type="hidden" name="{{$k}}" value="{{index $v 0}}">{{end}}
{{range .Users}}<button name="username" value="{{.Username}}">{{.Username}} &lt;{{.Email}}&gt; {{.Groups}}</button><br>{{end}}
</form></body></html>`))

func (s *Server) checkAuthorize(q url.Values) string {
	switch {
	case q.Get("client_id") != s.cfg.ClientID:
		return "invalid client_id"
	case q.Get("response_type") != "code":
		return "unsupported response_type"
	case q.Get("redirect_uri") == "":
		return "missing redirect_uri"
	case !strings.Contains(" "+q.Get("scope")+" ", " openid "):
		return "scope must include openid"
	}
	return ""
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if msg := s.checkAuthorize(q); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	loginTmpl.Execute(w, map[string]any{"Query": q, "Users": s.cfg.Users})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	q := r.PostForm
	if msg := s.checkAuthorize(q); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	var user *User
	for i := range s.cfg.Users {
		if s.cfg.Users[i].Username == q.Get("username") {
			user = &s.cfg.Users[i]
		}
	}
	if user == nil {
		http.Error(w, "unknown user", http.StatusBadRequest)
		return
	}
	c := randID()
	s.mu.Lock()
	s.code[c] = grant{user: *user, nonce: q.Get("nonce"), scope: q.Get("scope"), expires: time.Now().Add(5 * time.Minute)}
	s.mu.Unlock()
	u, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	v := u.Query()
	v.Set("code", c)
	v.Set("state", q.Get("state"))
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) clientAuth(r *http.Request) bool {
	id, sec, ok := r.BasicAuth()
	if !ok {
		id, sec = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	return id == s.cfg.ClientID && sec == s.cfg.ClientSecret
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	if !s.clientAuth(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	var g grant
	var ok bool
	s.mu.Lock()
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		g, ok = s.code[r.PostForm.Get("code")]
		delete(s.code, r.PostForm.Get("code"))
		ok = ok && time.Now().Before(g.expires)
	case "refresh_token":
		g, ok = s.rt[r.PostForm.Get("refresh_token")]
	}
	s.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	exp := now.Add(s.cfg.AccessTTL)
	access := jwt.MapClaims{
		"sub": g.user.Sub, "iss": s.cfg.Issuer, "client_id": s.cfg.ClientID, "origin_jti": randID(),
		"token_use": "access", "scope": g.scope, "auth_time": now.Unix(), "exp": exp.Unix(),
		"iat": now.Unix(), "jti": randID(), "username": g.user.Username, "version": 2,
	}
	if len(g.user.Groups) > 0 {
		access["cognito:groups"] = g.user.Groups
	}
	id := jwt.MapClaims{
		"sub": g.user.Sub, "aud": s.cfg.ClientID, "iss": s.cfg.Issuer, "token_use": "id",
		"auth_time": now.Unix(), "exp": exp.Unix(), "iat": now.Unix(), "cognito:username": g.user.Username,
		"email": g.user.Email, "email_verified": true,
	}
	if g.nonce != "" {
		id["nonce"] = g.nonce
	}
	at, _ := s.sign(access)
	it, _ := s.sign(id)
	resp := map[string]any{"access_token": at, "id_token": it, "token_type": "Bearer", "expires_in": int(s.cfg.AccessTTL.Seconds())}
	if r.PostForm.Get("grant_type") == "authorization_code" {
		rt := randID()
		s.mu.Lock()
		s.rt[rt] = grant{user: g.user, scope: g.scope}
		s.mu.Unlock()
		resp["refresh_token"] = rt
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) sign(c jwt.MapClaims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	t.Header["kid"] = s.kid
	return t.SignedString(s.key)
}

func (s *Server) userInfo(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return &s.key.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(s.cfg.Issuer))
	if err != nil || claims["token_use"] != "access" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	for _, u := range s.cfg.Users {
		if u.Sub == claims["sub"] {
			out := map[string]any{"sub": u.Sub, "username": u.Username}
			if strings.Contains(" "+str(claims["scope"])+" ", " email ") {
				out["email"], out["email_verified"] = u.Email, "true"
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
}

func (s *Server) jwks(w http.ResponseWriter, r *http.Request) {
	b64 := base64.RawURLEncoding.EncodeToString
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": s.kid, "use": "sig", "alg": "RS256",
		"n": b64(s.key.N.Bytes()), "e": b64(big.NewInt(int64(s.key.E)).Bytes()),
	}}})
}

func str(v any) string { s, _ := v.(string); return s }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
