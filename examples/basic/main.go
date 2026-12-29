// Command basic runs a minimal Siesta server with the memory adapter.
package main

import (
	"context"
	"encoding/base64"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/brustolin/siesta"
	"github.com/brustolin/vigilia"
	"github.com/brustolin/vigilia/memory"
	vigiliahttp "github.com/brustolin/vigilia/siesta"
)

func main() {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("VIGILIA_SIGNING_KEY"))
	if err != nil || len(key) < 32 {
		log.Fatal("set VIGILIA_SIGNING_KEY to at least 32 random bytes encoded in base64")
	}
	auth, err := vigilia.New(vigilia.Config{
		Tokens: vigilia.TokenConfig{
			Issuer: "vigilia-example", Audience: "example-api",
			SigningKey: vigilia.SigningKey{ID: "v1", Algorithm: "HS256", Key: key},
		},
	}, vigilia.Dependencies{Store: memory.New()})
	if err != nil {
		log.Fatal(err)
	}
	app := siesta.New()
	err = vigiliahttp.Register(app, auth, vigiliahttp.Options{
		Enabled: []vigiliahttp.Endpoint{
			vigiliahttp.RegisterUser, vigiliahttp.Login, vigiliahttp.Renew,
			vigiliahttp.Logout, vigiliahttp.LogoutAll, vigiliahttp.ChangePassword, vigiliahttp.Me,
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	protected := app.Group("/api")
	protected.Use(auth.Authenticate())
	protected.Get("/hello", func(_ context.Context, _ siesta.Empty) (string, error) {
		return "Hello, authenticated user", nil
	})

	server := &http.Server{
		Addr: "127.0.0.1:8080", Handler: app, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
