package emulator

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/example/local-alb/internal/albsign"
)

// admin serves the emulator's own pages under /_localalb/. None of these
// exist on a real ALB.
func (e *Emulator) admin(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, strings.TrimSuffix(adminPrefix, "/"))
	switch {
	case strings.HasPrefix(p, "/keys/"):
		r.SetPathValue("kid", strings.TrimPrefix(p, "/keys/"))
		e.signer.KeyHandler()(w, r)
	case p == "/scenario":
		name := r.URL.Query().Get("set")
		if _, ok := albsign.FindScenario(name); !ok {
			http.Error(w, "unknown scenario", http.StatusBadRequest)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: scenarioCookie, Value: name, Path: "/"})
		to := r.URL.Query().Get("to")
		if !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") {
			to = adminPrefix
		}
		http.Redirect(w, r, to, http.StatusFound)
	case p == "/headers":
		sess := e.session(r)
		if sess == nil {
			http.Error(w, "not logged in", http.StatusUnauthorized)
			return
		}
		h, err := e.OIDCHeaders(sess, e.scenario(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(h)
	case p == "/expire-access":
		// Make the next request refresh the user claims, as the ALB does
		// when the access token expires.
		if c, err := r.Cookie(e.cfg.SessionCookieName + "-0"); err == nil {
			e.mu.Lock()
			if s := e.sessions[c.Value]; s != nil {
				s.mu.Lock()
				s.AccessExp = time.Now().Add(-time.Second)
				s.mu.Unlock()
			}
			e.mu.Unlock()
		}
		http.Redirect(w, r, adminPrefix, http.StatusFound)
	case p == "/logout":
		if c, err := r.Cookie(e.cfg.SessionCookieName + "-0"); err == nil {
			e.drop(c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: e.cfg.SessionCookieName + "-0", Value: "", Path: "/", MaxAge: -1})
		q := url.Values{"client_id": {e.cfg.ClientID}, "logout_uri": {e.baseURL(r) + adminPrefix}}
		http.Redirect(w, r, e.cfg.CognitoBaseURL+"/logout?"+q.Encode(), http.StatusFound)
	case p == "/" || p == "":
		e.status(w, r)
	default:
		http.NotFound(w, r)
	}
}

type statusView struct {
	Cfg         Config
	Kid         string
	KeyURL      string
	RedirectURI string
	SignOutURL  string
	SignerARN   string
	LoggedIn    bool
	Claims      string
	AccessExp   time.Time
	SessExp     time.Time
	Refreshes   int
	Current     string
	Scenarios   []albsign.Scenario
}

func (e *Emulator) status(w http.ResponseWriter, r *http.Request) {
	v := statusView{
		Cfg: e.cfg, Kid: e.signer.Kid, SignerARN: e.signer.Signer,
		KeyURL:      e.baseURL(r) + adminPrefix + "keys/{kid}",
		RedirectURI: e.RedirectURI(r),
		SignOutURL:  e.baseURL(r) + adminPrefix,
		Current:     e.scenario(r),
		Scenarios:   albsign.Scenarios,
	}
	if s := e.session(r); s != nil {
		s.mu.Lock()
		b, _ := json.MarshalIndent(s.Claims, "", "  ")
		v.LoggedIn, v.Claims, v.AccessExp, v.SessExp, v.Refreshes = true, string(b), s.AccessExp, s.Expires, s.Refreshes
		s.mu.Unlock()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	statusTmpl.Execute(w, v)
}

var statusTmpl = template.Must(template.New("s").Funcs(template.FuncMap{
	"t": func(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05") },
}).Parse(`<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>local-alb</title>
<style>
body{font:14px/1.6 -apple-system,"Hiragino Sans",sans-serif;margin:24px;color:#1f2328;max-width:1100px}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f6f8fa;white-space:nowrap}code,pre{font:12px ui-monospace,Menlo,monospace;word-break:break-all}
pre{background:#f6f8fa;padding:12px;border:1px solid #d0d7de;white-space:pre-wrap}
.cur{background:#ddf4ff}.ng{color:#cf222e}.ok{color:#1a7f37}a.btn{display:inline-block;padding:4px 10px;border:1px solid #d0d7de;border-radius:6px;text-decoration:none;color:#1f2328;background:#f6f8fa;margin-right:6px}
</style></head><body>
<h1>local-alb</h1>
<p>ALB (authenticate-cognito) のローカル代替です。このページはエミュレータ独自のもので、本物の ALB にはありません。</p>

<h2>セッション</h2>
{{if .LoggedIn}}
<p class="ok">ログイン中</p>
<table>
<tr><th>アクセストークン期限</th><td>{{t .AccessExp}} (切れると refresh token で user claims を更新)</td></tr>
<tr><th>セッション期限 (SessionTimeout)</th><td>{{t .SessExp}}</td></tr>
<tr><th>refresh 回数</th><td>{{.Refreshes}}</td></tr>
</table>
<p><a class="btn" href="/">backend を開く</a><a class="btn" href="/_localalb/headers">送信ヘッダ (JSON)</a><a class="btn" href="/_localalb/expire-access">アクセストークンを失効させる</a><a class="btn" href="/_localalb/logout">ログアウト (Cognito も)</a></p>
<h3>user claims (x-amzn-oidc-data の payload)</h3><pre>{{.Claims}}</pre>
{{else}}
<p class="ng">未ログイン</p><p><a class="btn" href="/">backend を開く (ログインへ)</a></p>
{{end}}

<h2>ヘッダ改変シナリオ</h2>
<p>選んだシナリオは Cookie に保存され、以降 backend に送るヘッダに反映されます。1 リクエストだけ変える場合は <code>X-LocalALB-Scenario</code> ヘッダを付けます。「拒否すべき」のシナリオで backend が 401/403 を返せば、backend の検証は正しく動いています。</p>
<table><tr><th>シナリオ</th><th>内容</th><th>backend は</th><th></th></tr>
{{range .Scenarios}}<tr{{if eq .Name $.Current}} class="cur"{{end}}><td><code>{{.Name}}</code></td><td>{{.Title}}</td>
<td>{{if .Reject}}<span class="ng">拒否すべき</span>{{else}}<span class="ok">受け入れるべき</span>{{end}}</td>
<td><a href="/_localalb/scenario?set={{.Name}}">選択</a> / <a href="/_localalb/scenario?set={{.Name}}&to=/">選択して backend へ</a></td></tr>{{end}}
</table>

<h2>backend 側に設定する値</h2>
<table>
<tr><th>ALB 公開鍵 URL</th><td><code>{{.KeyURL}}</code><br>現在の kid: <code>{{.Kid}}</code></td></tr>
<tr><th>signer (ALB ARN)</th><td><code>{{.SignerARN}}</code></td></tr>
<tr><th>iss</th><td><code>{{.Cfg.Issuer}}</code></td></tr>
<tr><th>client</th><td><code>{{.Cfg.ClientID}}</code></td></tr>
</table>

<h2>Cognito 側に登録する値</h2>
<table>
<tr><th>許可されたコールバック URL</th><td><code>{{.RedirectURI}}</code></td></tr>
<tr><th>許可されたサインアウト URL</th><td><code>{{.SignOutURL}}</code> (エミュレータのログアウト用)</td></tr>
<tr><th>Cognito ドメイン</th><td><code>{{.Cfg.CognitoBaseURL}}</code></td></tr>
<tr><th>scope</th><td><code>{{.Cfg.Scope}}</code></td></tr>
</table>

<h2>リスナールール相当の設定</h2>
<table>
<tr><th>backend</th><td><code>{{.Cfg.Backend}}</code></td></tr>
<tr><th>認証なしで転送 (SKIP_AUTH_PATHS)</th><td><code>{{.Cfg.SkipAuthPaths}}</code></td></tr>
<tr><th>未認証なら 401 (DENY_UNAUTH_PATHS)</th><td><code>{{.Cfg.DenyUnauthPaths}}</code></td></tr>
<tr><th>未認証でも転送 (ALLOW_UNAUTH_PATHS)</th><td><code>{{.Cfg.AllowUnauthPaths}}</code></td></tr>
<tr><th>x-amzn-oidc-data の有効期間</th><td><code>{{.Cfg.DataTokenTTL}}</code></td></tr>
</table>
</body></html>`))
