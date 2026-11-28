package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/example/local-alb/internal/gate"
	"github.com/example/local-alb/internal/verify"
)

type inspectSettings struct {
	listen string
	vc     verify.Config
	gc     gate.Config
	debug  bool
}

func parseInspect(args []string) (*inspectSettings, error) {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	s := &inspectSettings{}
	var albArns, groups, upstream, mode, skew string
	fs.StringVar(&s.listen, "listen", env("LISTEN_ADDR", "127.0.0.1:8081"), "listen address [LISTEN_ADDR]")
	fs.StringVar(&s.vc.Region, "region", env("AWS_REGION", ""), "AWS region [AWS_REGION]")
	fs.StringVar(&albArns, "alb-arn", env("ALB_ARN", ""), "accepted ALB ARN(s), comma separated [ALB_ARN]")
	fs.StringVar(&s.vc.UserPoolID, "user-pool-id", env("COGNITO_USER_POOL_ID", ""), "Cognito user pool ID [COGNITO_USER_POOL_ID]")
	fs.StringVar(&s.vc.ClientID, "client-id", env("COGNITO_CLIENT_ID", ""), "Cognito app client ID [COGNITO_CLIENT_ID]")
	fs.StringVar(&s.vc.Issuer, "issuer", env("COGNITO_ISSUER", ""), "issuer override [COGNITO_ISSUER]")
	fs.StringVar(&s.vc.ALBKeyURL, "alb-key-url", env("ALB_KEY_URL", ""), "ALB public key URL template with {region} {kid} [ALB_KEY_URL]")
	fs.StringVar(&s.vc.CognitoJWKSURL, "jwks-url", env("COGNITO_JWKS_URL", ""), "Cognito JWKS URL override [COGNITO_JWKS_URL]")
	fs.BoolVar(&s.vc.RequireAccessToken, "require-access-token", envBool("REQUIRE_ACCESS_TOKEN", false), "require x-amzn-oidc-accesstoken [REQUIRE_ACCESS_TOKEN]")
	fs.StringVar(&groups, "allowed-groups", env("ALLOWED_GROUPS", ""), "allowed cognito:groups [ALLOWED_GROUPS]")
	fs.StringVar(&skew, "clock-skew", env("CLOCK_SKEW", "30s"), "exp leeway [CLOCK_SKEW]")
	fs.StringVar(&upstream, "upstream", env("UPSTREAM", ""), "upstream URL; empty = dashboard only [UPSTREAM]")
	fs.StringVar(&mode, "mode", env("MODE", "strict"), "strict or report [MODE]")
	fs.BoolVar(&s.gc.Dashboard, "dashboard", envBool("DASHBOARD", true), "serve /_auth/ [DASHBOARD]")
	fs.BoolVar(&s.gc.PassAccessToken, "pass-access-token", envBool("PASS_ACCESS_TOKEN", false), "[PASS_ACCESS_TOKEN]")
	fs.BoolVar(&s.gc.PassOIDCHeaders, "pass-oidc-headers", envBool("PASS_OIDC_HEADERS", false), "[PASS_OIDC_HEADERS]")
	fs.BoolVar(&s.gc.PreserveHost, "preserve-host", envBool("PRESERVE_HOST", true), "[PRESERVE_HOST]")
	fs.BoolVar(&s.gc.StripALBCookie, "strip-alb-cookie", envBool("STRIP_ALB_COOKIE", true), "[STRIP_ALB_COOKIE]")
	fs.StringVar(&s.gc.SessionCookieName, "session-cookie-name", env("SESSION_COOKIE_NAME", "AWSELBAuthSessionCookie"), "[SESSION_COOKIE_NAME]")
	fs.StringVar(&s.gc.CognitoDomain, "cognito-domain", env("COGNITO_DOMAIN", ""), "for /_auth/logout [COGNITO_DOMAIN]")
	fs.StringVar(&s.gc.LogoutRedirectURI, "logout-redirect-uri", env("LOGOUT_REDIRECT_URI", ""), "[LOGOUT_REDIRECT_URI]")
	fs.BoolVar(&s.debug, "debug", envBool("DEBUG", false), "[DEBUG]")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	s.vc.ALBArns = splitList(albArns)
	s.vc.AllowedGroups = splitList(groups)
	d, err := time.ParseDuration(skew)
	if err != nil {
		return nil, fmt.Errorf("CLOCK_SKEW: %w", err)
	}
	s.vc.Leeway = d
	switch mode {
	case "strict":
		s.gc.Strict = true
	case "report":
	default:
		return nil, fmt.Errorf("MODE must be strict or report, got %q", mode)
	}
	if upstream != "" {
		u, err := url.Parse(upstream)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("UPSTREAM must be an absolute URL, got %q", upstream)
		}
		s.gc.Upstream = u
	}
	s.gc.ClientID = s.vc.ClientID
	return s, nil
}

func runInspect(args []string) error {
	s, err := parseInspect(args)
	if err != nil {
		return err
	}
	log := newLogger(s.debug)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	v, err := verify.New(ctx, s.vc)
	if err != nil {
		return err
	}
	log.Info("inspect starting", "listen", s.listen, "upstream", s.gc.Upstream, "strict", s.gc.Strict)
	return serve(ctx, log, map[string]http.Handler{s.listen: gate.New(s.gc, v, log)})
}
