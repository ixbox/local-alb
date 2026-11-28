package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/example/local-alb/internal/albsign"
	"github.com/example/local-alb/internal/emulator"
	"github.com/example/local-alb/internal/gate"
	"github.com/example/local-alb/internal/mockcognito"
	"github.com/example/local-alb/internal/verify"
)

// runDev starts everything offline:
//
//	browser -> local-alb :8080 -> inspect :8081 (verifier dashboard)
//	              \-> mock Cognito :9000
func runDev(args []string) error {
	fs := flag.NewFlagSet("dev", flag.ContinueOnError)
	albAddr := fs.String("alb", "127.0.0.1:8080", "emulator listen address")
	inspAddr := fs.String("inspect", "127.0.0.1:8081", "inspect backend listen address")
	idpAddr := fs.String("cognito", "127.0.0.1:9000", "mock Cognito listen address")
	accessTTL := fs.Duration("access-ttl", 5*time.Minute, "mock access token lifetime (short to exercise refresh)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := newLogger(true)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	const clientID, clientSecret = "local-dev-client", "local-dev-secret"
	issuer := "http://" + *idpAddr
	mock, err := mockcognito.New(mockcognito.Config{
		Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret,
		AccessTTL: *accessTTL, Users: mockcognito.DefaultUsers(),
	})
	if err != nil {
		return err
	}
	// The JWKS must be reachable before the verifiers start.
	ln, err := net.Listen("tcp", *idpAddr)
	if err != nil {
		return err
	}
	mockSrv := &http.Server{Handler: mock.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go mockSrv.Serve(ln)
	defer mockSrv.Close()

	albBase := "http://" + *albAddr
	run, err := parseRun([]string{
		"-listen", *albAddr, "-backend", "http://" + *inspAddr,
		"-cognito-domain", issuer, "-issuer", issuer,
		"-client-id", clientID, "-client-secret", clientSecret,
		"-scope", "openid email",
		"-skip-auth-paths", "/_auth/healthz",
		"-alb-key-file", ".local-alb/dev-alb-key.pem",
	})
	if err != nil {
		return err
	}
	signer, err := albsign.LoadOrCreate(run.keyFile, run.albARN)
	if err != nil {
		return err
	}
	em, err := emulator.New(ctx, run.cfg, signer, log)
	if err != nil {
		return err
	}

	v, err := verify.New(ctx, verify.Config{
		ALBArns: []string{signer.Signer}, ClientID: clientID, Issuer: issuer,
		ALBKeyURL: albBase + "/_localalb/keys/{kid}", Leeway: 30 * time.Second,
		AllowedGroups: nil,
	})
	if err != nil {
		return err
	}
	insp := gate.New(gate.Config{Dashboard: true, Strict: true, ClientID: clientID}, v, log)

	fmt.Fprintf(os.Stderr, `
dev stack (オフライン):
  browser -> local-alb http://localhost:%[4]s -> inspect (検証ダッシュボード) http://%[2]s
                 \-> mock Cognito %[3]s
  開く:       http://localhost:%[4]s/        (mock Cognito でログイン → 検証結果)
  状態/シナリオ: http://localhost:%[4]s/_localalb/
`, albBase, *inspAddr, issuer, portOf(*albAddr))

	return serve(ctx, log, map[string]http.Handler{*albAddr: em, *inspAddr: insp})
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}
