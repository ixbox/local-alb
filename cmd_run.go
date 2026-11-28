package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/example/local-alb/internal/albsign"
	"github.com/example/local-alb/internal/emulator"
)

type runSettings struct {
	listen  string
	keyFile string
	albARN  string
	cfg     emulator.Config
}

func parseRun(args []string) (*runSettings, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	s := &runSettings{}
	var backend, region, pool, domain, issuer, skip, allow, deny, sessTO, dataTTL string
	fs.StringVar(&s.listen, "listen", env("LISTEN_ADDR", "127.0.0.1:8080"), "listen address [LISTEN_ADDR]")
	fs.StringVar(&backend, "backend", env("BACKEND", ""), "backend URL, e.g. http://127.0.0.1:3000 [BACKEND]")
	fs.StringVar(&region, "region", env("AWS_REGION", ""), "AWS region of the user pool [AWS_REGION]")
	fs.StringVar(&pool, "user-pool-id", env("COGNITO_USER_POOL_ID", ""), "Cognito user pool ID [COGNITO_USER_POOL_ID]")
	fs.StringVar(&domain, "cognito-domain", env("COGNITO_DOMAIN", ""), "Cognito domain: prefix, host, or URL [COGNITO_DOMAIN]")
	fs.StringVar(&s.cfg.ClientID, "client-id", env("COGNITO_CLIENT_ID", ""), "app client ID [COGNITO_CLIENT_ID]")
	fs.StringVar(&s.cfg.ClientSecret, "client-secret", env("COGNITO_CLIENT_SECRET", ""), "app client secret (the real ALB requires one) [COGNITO_CLIENT_SECRET]")
	fs.StringVar(&issuer, "issuer", env("COGNITO_ISSUER", ""), "issuer override (default https://cognito-idp.<region>.amazonaws.com/<pool>) [COGNITO_ISSUER]")
	fs.StringVar(&s.cfg.JWKSURL, "jwks-url", env("COGNITO_JWKS_URL", ""), "JWKS URL override [COGNITO_JWKS_URL]")
	fs.StringVar(&s.cfg.Scope, "scope", env("SCOPE", "openid"), "scope; ALB default is openid, add email/profile as configured on the ALB [SCOPE]")
	fs.StringVar(&s.cfg.SessionCookieName, "session-cookie-name", env("SESSION_COOKIE_NAME", "AWSELBAuthSessionCookie"), "[SESSION_COOKIE_NAME]")
	fs.StringVar(&sessTO, "session-timeout", env("SESSION_TIMEOUT", "168h"), "ALB SessionTimeout [SESSION_TIMEOUT]")
	fs.StringVar(&dataTTL, "data-token-ttl", env("DATA_TOKEN_TTL", "2m"), "exp of x-amzn-oidc-data, relative to each request [DATA_TOKEN_TTL]")
	fs.StringVar(&s.cfg.PublicBaseURL, "public-base-url", env("PUBLIC_BASE_URL", ""), "external base URL used for redirect_uri (default: from the request) [PUBLIC_BASE_URL]")
	fs.StringVar(&skip, "skip-auth-paths", env("SKIP_AUTH_PATHS", ""), "paths forwarded without authentication; trailing * = prefix [SKIP_AUTH_PATHS]")
	fs.StringVar(&allow, "allow-unauth-paths", env("ALLOW_UNAUTH_PATHS", ""), "OnUnauthenticatedRequest=allow paths [ALLOW_UNAUTH_PATHS]")
	fs.StringVar(&deny, "deny-unauth-paths", env("DENY_UNAUTH_PATHS", ""), "OnUnauthenticatedRequest=deny paths (401) [DENY_UNAUTH_PATHS]")
	fs.StringVar(&s.keyFile, "alb-key-file", env("ALB_KEY_FILE", ".local-alb/alb-key.pem"), "ES256 signing key (created if missing) [ALB_KEY_FILE]")
	fs.StringVar(&s.albARN, "alb-arn", env("ALB_ARN", ""), "value of the signer field (default: a dummy ARN) [ALB_ARN]")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	if backend == "" {
		return nil, fmt.Errorf("BACKEND is required")
	}
	u, err := url.Parse(backend)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("BACKEND must be an absolute URL, got %q", backend)
	}
	s.cfg.Backend = u

	switch {
	case domain == "":
		return nil, fmt.Errorf("COGNITO_DOMAIN is required")
	case strings.Contains(domain, "://"):
		s.cfg.CognitoBaseURL = strings.TrimSuffix(domain, "/")
	case strings.Contains(domain, "."):
		s.cfg.CognitoBaseURL = "https://" + strings.TrimSuffix(domain, "/")
	default:
		if region == "" {
			return nil, fmt.Errorf("AWS_REGION is required to expand domain prefix %q", domain)
		}
		s.cfg.CognitoBaseURL = fmt.Sprintf("https://%s.auth.%s.amazoncognito.com", domain, region)
	}

	if issuer == "" {
		if region == "" || pool == "" {
			return nil, fmt.Errorf("AWS_REGION and COGNITO_USER_POOL_ID are required (or COGNITO_ISSUER)")
		}
		issuer = fmt.Sprintf("https://cognito-idp.%s.amazonaws.com/%s", region, pool)
	}
	s.cfg.Issuer = issuer
	if s.cfg.ClientID == "" {
		return nil, fmt.Errorf("COGNITO_CLIENT_ID is required")
	}
	if !strings.Contains(" "+s.cfg.Scope+" ", " openid ") {
		return nil, fmt.Errorf("SCOPE must include openid")
	}
	if s.cfg.SessionTimeout, err = time.ParseDuration(sessTO); err != nil {
		return nil, fmt.Errorf("SESSION_TIMEOUT: %w", err)
	}
	if s.cfg.DataTokenTTL, err = time.ParseDuration(dataTTL); err != nil {
		return nil, fmt.Errorf("DATA_TOKEN_TTL: %w", err)
	}
	s.cfg.SkipAuthPaths, s.cfg.AllowUnauthPaths, s.cfg.DenyUnauthPaths = splitList(skip), splitList(allow), splitList(deny)
	if s.albARN == "" {
		r := region
		if r == "" {
			r = "ap-northeast-1"
		}
		s.albARN = fmt.Sprintf("arn:aws:elasticloadbalancing:%s:000000000000:loadbalancer/app/local-alb/0000000000000000", r)
	}
	return s, nil
}

func runEmulator(args []string) error {
	s, err := parseRun(args)
	if err != nil {
		return err
	}
	log := newLogger(envBool("DEBUG", false))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	signer, err := albsign.LoadOrCreate(s.keyFile, s.albARN)
	if err != nil {
		return err
	}
	em, err := emulator.New(ctx, s.cfg, signer, log)
	if err != nil {
		return err
	}
	base := s.cfg.PublicBaseURL
	if base == "" {
		base = "http://" + strings.Replace(s.listen, "127.0.0.1", "localhost", 1)
	}
	fmt.Fprintf(os.Stderr, `
local-alb: %[1]s -> %[2]s
  状態・シナリオ切替: %[1]s/_localalb/
  Cognito に登録するコールバック URL: %[1]s/oauth2/idpresponse
  backend に設定する値:
    ALB 公開鍵 URL  %[1]s/_localalb/keys/{kid}   (kid=%[3]s)
    signer          %[4]s
    iss             %[5]s
    client          %[6]s

`, base, s.cfg.Backend, signer.Kid, signer.Signer, s.cfg.Issuer, s.cfg.ClientID)
	return serve(ctx, log, map[string]http.Handler{s.listen: em})
}
