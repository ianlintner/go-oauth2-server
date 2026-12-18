// Package app wires configuration, storage and the HTTP server into a
// runnable process. Everything that can be wrong at startup is checked here
// before the listener accepts a request: the server fails closed rather than
// serving in a degraded or half-configured state.
package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/config"
	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/dpop"
	"github.com/ianlintner/go-oauth2-server/internal/health"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/netutil"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/observability"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/social"
	"github.com/ianlintner/go-oauth2-server/internal/storage/postgres"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// shutdownTimeout bounds graceful shutdown so a stuck connection cannot hang
// the process indefinitely.
const shutdownTimeout = 10 * time.Second

// socialEndpoints converts the validated conformance-mode overrides into the
// registry's endpoint type. Config and social cannot share a type without an
// import cycle, so this is the single boundary between them.
func socialEndpoints(overrides config.ProviderEndpoints) map[string]social.Endpoints {
	if len(overrides) == 0 {
		return nil
	}
	out := make(map[string]social.Endpoints, len(overrides))
	for name, ep := range overrides {
		out[name] = social.Endpoints{Authorize: ep.Authorize, Token: ep.Token, Userinfo: ep.Userinfo}
	}
	return out
}

// dpopReplayCapacity bounds the in-memory DPoP jti replay store. Entries live
// about 90 seconds, so this tolerates roughly a thousand fresh proofs per
// second before the store fails closed with temporarily_unavailable.
const dpopReplayCapacity = 100_000

// Options are the injectable parts of Run; zero values mean production
// behavior.
type Options struct {
	// Getenv reads configuration (os.Getenv when nil).
	Getenv func(string) string
	// Listener, when set, replaces listening on the configured address. Tests
	// pass an ephemeral-port listener; Run takes ownership and closes it.
	Listener net.Listener
	// MTLSListener, when set, replaces listening on OAUTH2_MTLS_ADDR (tests).
	// It is used only when the mTLS listener is configured; Run takes
	// ownership and closes it. The plain TLS wrapping is still applied by Run.
	MTLSListener net.Listener
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Random seeds password hashing; crypto/rand when nil.
	Random oauth.Random
}

// Run validates configuration, opens storage, applies the conformance seed when
// that mode is on, and serves until ctx is canceled. It returns nil after a
// clean shutdown and an error for any startup or serve failure. The server does
// not listen on the configured address until every check has passed.
func Run(ctx context.Context, opts Options) error {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	rnd := opts.Random
	if rnd == nil {
		rnd = oauth.CryptoRandom{}
	}

	closeListener := func() {
		if opts.Listener != nil {
			_ = opts.Listener.Close()
		}
		if opts.MTLSListener != nil {
			_ = opts.MTLSListener.Close()
		}
	}

	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		closeListener()
		return err
	}

	var st oauth.Store
	if cfg.StorageDriver == "postgres" {
		st, err = postgres.Open(cfg.StorageDSN)
	} else {
		st, err = sqlite.Open(cfg.StorageDSN)
	}
	if err != nil {
		closeListener()
		return fmt.Errorf("open storage: %w", err)
	}
	defer func() { _ = st.Close() }()

	var seedClientCA []byte
	var conformanceDetail *health.ConformanceDetail
	var protectedResources []conformance.ProtectedResource
	acrValuesSupported := cfg.ACRValuesSupported
	if cfg.ConformanceMode {
		seed, err := conformance.LoadSeed(cfg.ConformanceSeed)
		if err != nil {
			closeListener()
			return err
		}
		// RFC 9207 iss must equal the advertised issuer; a mismatch would make
		// every conformance verdict meaningless, so refuse to start.
		if seed.Issuer != cfg.Issuer {
			closeListener()
			return fmt.Errorf("conformance seed issuer %q does not match OAUTH2_ISSUER %q", seed.Issuer, cfg.Issuer)
		}
		if seed.MTLS != nil {
			seedClientCA = []byte(seed.MTLS.ClientCA)
		}
		// RFC 9728 entries and the seeded ACR union are handed to server.New
		// here. Explicit config wins over the seed union; neither value is
		// published in discovery by this slice.
		protectedResources = seed.ProtectedResources
		if len(cfg.ACRValuesSupported) == 0 {
			acrValuesSupported = seed.ACRValuesSupported()
		}
		if err := conformance.Apply(ctx, st, rnd, seed); err != nil {
			closeListener()
			return fmt.Errorf("apply conformance seed: %w", err)
		}
		// The counters and public key identifiers come from the applied seed
		// and the signing key set. No secret is ever placed in this struct.
		conformanceDetail = &health.ConformanceDetail{
			SeedApplied: true,
			Clients:     len(seed.Clients),
			Users:       len(seed.Users),
		}
		log.Warn("conformance mode enabled: seeded test credentials are active; never use in production")
	}

	// The token-lifecycle service signs RFC 9068 access tokens with the
	// persisted signing key and serves introspection, revocation and JWKS.
	// Production refuses to invent a signing key; development/test fall back
	// to an ephemeral one only when the file carries placeholder material.
	ks, err := jwt.PrepareKeySet(cfg.SigningKeyFile, cfg.Environment == config.EnvProduction, jwt.WithClock(oauth.SystemClock{}))
	if err != nil {
		closeListener()
		return fmt.Errorf("signing keys: %w", err)
	}
	if conformanceDetail != nil {
		for _, key := range ks.JWKS().Keys {
			if key.KeyID != "" {
				conformanceDetail.SigningKeyIDs = append(conformanceDetail.SigningKeyIDs, key.KeyID)
			}
		}
	}
	signer := jwt.NewSigner(ks, jwt.WithType(token.AccessTokenType))
	verifier := jwt.NewVerifier(ks, jwt.WithRequiredType(token.AccessTokenType))
	tokens, err := token.New(token.Config{
		Issuer:              cfg.Issuer,
		Signer:              signer,
		Verifier:            verifier,
		Keys:                ks,
		IDSigner:            jwt.NewSigner(ks),
		IDVerifier:          jwt.NewVerifier(ks),
		LogoutSigner:        jwt.NewSigner(ks, jwt.WithType(token.LogoutTokenType)),
		IntrospectionSigner: jwt.NewSigner(ks, jwt.WithType(token.IntrospectionTokenType)),
		Store:               st,
		Clock:               oauth.SystemClock{},
		Random:              rnd,
	})
	if err != nil {
		closeListener()
		return fmt.Errorf("token service: %w", err)
	}

	svc, err := authcode.New(authcode.Config{
		Store:                  st,
		Clock:                  oauth.SystemClock{},
		Random:                 rnd,
		AllowInsecureRedirects: cfg.AllowInsecureRedirects,
		Tokens:                 tokens,
		MaxConcurrentHashes:    cfg.MaxConcurrentHashes,
		AuthFailureLimit:       cfg.AuthFailureLimit,
		Issuer:                 cfg.Issuer,
		TokenEndpoint:          cfg.Issuer + "/oauth/token",
		JWKSCache:              jwtassert.NewCache(nil, false),

		AuthorizationDetailsTypes:  cfg.AuthorizationDetailsTypes,
		RequireSignedRequestObject: cfg.RequireSignedRequestObject,
		ConformanceMode:            cfg.ConformanceMode,
		ProtectedResources:         protectedResources,
	})
	if err != nil {
		closeListener()
		return fmt.Errorf("authorization service: %w", err)
	}
	sessions, err := session.New([]byte(cfg.SessionSecret), oauth.SystemClock{}, cfg.CookieSecure, st.Sessions())
	if err != nil {
		closeListener()
		return fmt.Errorf("session manager: %w", err)
	}

	// Stateless DPoP server nonces (RFC 9449 §8–9); opt-in. Config has already
	// required a dedicated secret of sufficient length when they are on.
	var nonces *dpop.NonceSource
	if cfg.DPoPNonce != config.DPoPNonceOff {
		nonces, err = dpop.NewNonceSource(oauth.SystemClock{}, []byte(cfg.DPoPNonceSecret), dpop.DefaultNonceWindow)
		if err != nil {
			closeListener()
			return fmt.Errorf("dpop nonce source: %w", err)
		}
	}

	// Native RFC 8705 mTLS listener: all trust material is validated before
	// either port is opened.
	var (
		mtlsPool *x509.CertPool
		mtlsTLS  *tls.Config
	)
	if cfg.MTLSEnabled() {
		mtlsPool, mtlsTLS, err = mtlsConfig(cfg, seedClientCA)
		if err != nil {
			closeListener()
			return err
		}
	}

	listener := opts.Listener
	if listener == nil {
		listener, err = net.Listen("tcp", cfg.Addr)
		if err != nil {
			closeListener()
			return fmt.Errorf("listen on %s: %w", cfg.Addr, err)
		}
	}
	var mtlsListener net.Listener
	if cfg.MTLSEnabled() {
		mtlsListener = opts.MTLSListener
		if mtlsListener == nil {
			mtlsListener, err = net.Listen("tcp", cfg.MTLSAddr)
			if err != nil {
				_ = listener.Close()
				return fmt.Errorf("listen on %s: %w", cfg.MTLSAddr, err)
			}
		}
	} else if opts.MTLSListener != nil {
		_ = opts.MTLSListener.Close()
	}

	var metrics *observability.Metrics
	if cfg.MetricsEnabled {
		metrics = observability.New()
	}
	// The jti replay store lives in the primary database when the adapter
	// offers one (restart-safe, shared across instances); the in-memory store
	// is the fallback for process-local deployments.
	var replay dpop.ReplayStore = dpop.NewMemoryReplayStore(oauth.SystemClock{}, dpopReplayCapacity)
	if rs, ok := st.(interface {
		ReplayStore(oauth.Clock, int) dpop.ReplayStore
	}); ok && cfg.StorageDSN != config.MemoryDSN {
		replay = rs.ReplayStore(oauth.SystemClock{}, dpopReplayCapacity)
	}
	// The broadcaster's default client refuses loopback targets so a client
	// registration cannot turn logout into an SSRF probe. Conformance seeds
	// legitimately register the runner's loopback logout receiver, so only
	// test mode gets a client that may dial it; production keeps the default.
	var logoutHTTPClient *http.Client
	var keyRotator server.KeyRotator
	if cfg.ConformanceMode {
		keyRotator = ks
		logoutHTTPClient = &http.Client{
			Timeout: time.Second,
			Transport: &http.Transport{
				DialContext: netutil.PublicDialContext(true),
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}

	handler := observability.Trace(log, server.New(server.Deps{
		Metrics:                     metrics,
		Ping:                        st.Ping,
		Conformance:                 cfg.ConformanceMode,
		ConformanceDetail:           conformanceDetail,
		KeyRotator:                  keyRotator,
		MTLSBaseURL:                 cfg.MTLSBaseURL,
		ProviderBaseURLConfigurable: cfg.ProviderBaseURLConfigurable(),
		Service:                     svc,
		Sessions:                    sessions,
		Issuer:                      cfg.Issuer,
		Social:                      social.NewRegistryWithEndpoints(getenv, socialEndpoints(cfg.ProviderEndpoints)),
		SocialStateKey:              []byte(cfg.SessionSecret),
		SocialDefaultReturnTo:       cfg.SocialDefaultReturnTo,
		Users:                       st.Users(),
		SocialHTTPClient:            social.NewHTTPClient(5 * time.Second),
		SocialReplay:                st.JWTReplays(),
		Tokens:                      tokens,
		Clients:                     st.Clients(),
		LogoutHTTPClient:            logoutHTTPClient,
		Logger:                      log,
		ProtectedResources:          protectedResources,
		ACRValuesSupported:          acrValuesSupported,
		// DPoP replay state lives in the primary database when storage is
		// persistent (see replay above); server nonces are stateless.
		DPoP:               dpop.NewVerifier(dpop.Config{Clock: oauth.SystemClock{}, Replay: replay}),
		DPoPNonces:         nonces,
		DPoPNonceResources: cfg.DPoPNonce == config.DPoPNonceAll,

		RegistrationEnabled: cfg.DynamicRegistration,
		RegistrationScopes:  []string{"openid", "read"},
	}))
	srv := newServer(handler, cfg)

	serveErr := make(chan error, 2)
	var mtlsSrv *http.Server
	pending := 1
	if mtlsListener != nil {
		// The same handler, wrapped so only this listener's TLS connections
		// can yield a client certificate.
		mtlsSrv = newServer(server.WithClientCertificate(handler, mtlsPool), cfg)
		mtlsSrv.TLSConfig = mtlsTLS
		pending = 2
		go func() {
			log.Info("oauth2-server mTLS listening", "addr", mtlsListener.Addr().String())
			if err := mtlsSrv.Serve(tls.NewListener(mtlsListener, mtlsTLS)); err != nil && !errors.Is(err, http.ErrServerClosed) {
				serveErr <- err
				return
			}
			serveErr <- nil
		}()
	}
	go func() {
		// The listener is already open, so the logged address is the real one
		// (important when :0 is requested by CI).
		log.Info("oauth2-server listening", "addr", listener.Addr().String(), "environment", string(cfg.Environment))
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	select {
	case err := <-serveErr:
		// One listener ended on its own: stop the other, then report.
		_ = srv.Close()
		if mtlsSrv != nil {
			_ = mtlsSrv.Close()
		}
		return err
	case <-ctx.Done():
		log.Info("shutdown signal received, draining connections")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		var shutdownErr error
		if err := srv.Shutdown(shutdownCtx); err != nil {
			shutdownErr = fmt.Errorf("graceful shutdown: %w", err)
		}
		if mtlsSrv != nil {
			if err := mtlsSrv.Shutdown(shutdownCtx); err != nil && shutdownErr == nil {
				shutdownErr = fmt.Errorf("graceful shutdown: %w", err)
			}
		}
		if shutdownErr != nil {
			return shutdownErr
		}
		var serveResult error
		for range pending {
			if err := <-serveErr; err != nil && serveResult == nil {
				serveResult = err
			}
		}
		return serveResult
	}
}

// mtlsConfig builds the trust anchor and TLS configuration of the mTLS
// listener. The CA is the configured file, or in conformance mode the seed's
// public mtls.client_ca; having both (or neither) is ambiguous and refused.
func mtlsConfig(cfg config.Config, seedCA []byte) (*x509.CertPool, *tls.Config, error) {
	var (
		pool *x509.CertPool
		err  error
	)
	switch {
	case cfg.MTLSClientCAFile != "" && seedCA != nil:
		return nil, nil, errors.New("mTLS client CA is set both by OAUTH2_MTLS_CLIENT_CA_FILE and the conformance seed; refusing the ambiguous trust anchor")
	case cfg.MTLSClientCAFile != "":
		pool, err = mtls.LoadCAFile(cfg.MTLSClientCAFile)
	case seedCA != nil:
		pool, err = mtls.ParseCAPool(seedCA)
	default:
		return nil, nil, errors.New("mTLS listener enabled but no client CA is configured (OAUTH2_MTLS_CLIENT_CA_FILE or the conformance seed's mtls.client_ca)")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("mtls client CA: %w", err)
	}
	tlsCfg, err := mtls.ServerConfig(cfg.MTLSCert, cfg.MTLSKey, pool)
	if err != nil {
		return nil, nil, err
	}
	return pool, tlsCfg, nil
}

// readHeaderTimeout bounds how long a client may take to send request headers.
const readHeaderTimeout = 5 * time.Second

// newServer builds the HTTP server with bounded read, write and idle times and
// a bounded header size, taken from cfg.
func newServer(handler http.Handler, cfg config.Config) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
	}
}

// Main is the process entry used by cmd/oauth2-server: it runs until SIGINT or
// SIGTERM and returns the process exit code.
func Main(ctx context.Context) int {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)
	if err := Run(ctx, Options{Logger: logger}); err != nil {
		logger.Error("server exited with error", "error", err)
		return 1
	}
	return 0
}
