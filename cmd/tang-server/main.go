package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zerotang/tang-server/internal/keys"
	"github.com/zerotang/tang-server/internal/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "tang-server: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	// Support both `tang-server keygen ...` subcommand and `tang-server --keygen ...` flag.
	subcommandKeygen := false
	if len(args) > 0 && args[0] == "keygen" {
		subcommandKeygen = true
		args = args[1:]
	}

	fs := flag.NewFlagSet("tang-server", flag.ContinueOnError)
	keygenFlag := fs.Bool("keygen", false, "generate a fresh ES512 + ECMR Tang JWK pair and exit")
	keygenFormat := fs.String("keygen-format", "dir", "keygen output format: 'dir' (write *.jwk to TANG_KEY_DIR) or 'json' (print JWK Set JSON to stdout for Secret Manager)")
	keygenForce := fs.Bool("force", false, "with --keygen -keygen-format=dir, generate keys even if advertised keys already exist")
	keyDirFlag := fs.String("key-dir", envOrDefault("TANG_KEY_DIR", keys.DefaultKeyDir), "directory containing Tang *.jwk files (env: TANG_KEY_DIR)")
	keysFileFlag := fs.String("keys-file", os.Getenv("TANG_KEYS_FILE"), "path to JSON JWK Set file, e.g. mounted GCP Secret Manager volume (env: TANG_KEYS_FILE)")
	secretPrefixFlag := fs.String("secret-prefix", os.Getenv("TANG_SECRET_PREFIX"), "secret URL path prefix gating /adv and /rec (env: TANG_SECRET_PREFIX)")
	listenAddrFlag := fs.String("listen", defaultListenAddr(), "listen address (env: LISTEN_ADDR or PORT, default :8080)")
	tlsCertFlag := fs.String("tls-cert", os.Getenv("TLS_CERT_FILE"), "TLS certificate PEM file for direct HTTPS mode (env: TLS_CERT_FILE)")
	tlsKeyFlag := fs.String("tls-key", os.Getenv("TLS_KEY_FILE"), "TLS private key PEM file for direct HTTPS mode (env: TLS_KEY_FILE)")
	tlsMinVersionFlag := fs.String("tls-min-version", envOrDefault("TLS_MIN_VERSION", "1.3"), "minimum TLS version in direct HTTPS mode: '1.3' (recommended for X25519MLKEM768) or '1.2' (env: TLS_MIN_VERSION)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if subcommandKeygen || *keygenFlag {
		return runKeygen(*keygenFormat, *keyDirFlag, *keygenForce)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	keySet, source, err := keys.Load(keys.LoadConfig{
		KeysJSON: os.Getenv("TANG_KEYS_JSON"),
		KeysFile: *keysFileFlag,
		KeyDir:   *keyDirFlag,
	})
	if err != nil {
		return err
	}

	prefix, err := server.NormalizePrefix(*secretPrefixFlag)
	if err != nil {
		return err
	}

	handler, err := server.NewHandler(server.Config{
		Keys:         keySet,
		SecretPrefix: prefix,
		Logger:       logger,
	})
	if err != nil {
		return err
	}

	useTLS := *tlsCertFlag != "" || *tlsKeyFlag != ""
	if useTLS && (*tlsCertFlag == "" || *tlsKeyFlag == "") {
		return errors.New("both TLS_CERT_FILE and TLS_KEY_FILE must be set to enable native TLS mode")
	}

	var tlsCfg *tls.Config
	if useTLS {
		minVer, err := parseTLSMinVersion(*tlsMinVersionFlag)
		if err != nil {
			return err
		}
		tlsCfg = server.NewTLSConfig(minVer)
	}

	httpSrv := server.NewHTTPServer(*listenAddrFlag, handler, tlsCfg)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting tang-server",
			slog.String("listen", *listenAddrFlag),
			slog.String("key_source", string(source)),
			slog.Bool("secret_prefix_enabled", prefix != ""),
			slog.Bool("native_tls", useTLS),
			slog.Bool("pqc_x25519mlkem768_default", useTLS),
		)

		var serveErr error
		if useTLS {
			serveErr = httpSrv.ListenAndServeTLS(*tlsCertFlag, *tlsKeyFlag)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down tang-server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		return nil
	}
}

func runKeygen(format, keyDir string, force bool) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		payload, thp, err := keys.GenerateJSON()
		if err != nil {
			return err
		}
		if _, err := os.Stdout.Write(payload); err != nil {
			return fmt.Errorf("write JSON to stdout: %w", err)
		}
		fmt.Fprintf(os.Stderr, "generated fresh Tang key pair (JSON on stdout)\n")
		fmt.Fprintf(os.Stderr, "  signing key  (ES512) SHA-256 thumbprint: %s\n", thp.SignSHA256)
		fmt.Fprintf(os.Stderr, "  signing key  (ES512) SHA-1   thumbprint: %s\n", thp.SignSHA1)
		fmt.Fprintf(os.Stderr, "  exchange key (ECMR)  SHA-256 thumbprint: %s\n", thp.ExchangeSHA256)
		return nil

	case "dir":
		thp, created, err := keys.EnsureDirKeys(keyDir, force)
		if err != nil {
			return err
		}
		if !created {
			fmt.Fprintf(os.Stderr, "advertised keys already exist in %s (use --force to generate an additional pair)\n", keyDir)
			return nil
		}
		fmt.Fprintf(os.Stderr, "generated fresh Tang key pair in %s\n", keyDir)
		fmt.Fprintf(os.Stderr, "  signing key  (ES512) SHA-256 thumbprint: %s\n", thp.SignSHA256)
		fmt.Fprintf(os.Stderr, "  signing key  (ES512) SHA-1   thumbprint: %s\n", thp.SignSHA1)
		fmt.Fprintf(os.Stderr, "  exchange key (ECMR)  SHA-256 thumbprint: %s\n", thp.ExchangeSHA256)
		return nil

	default:
		return fmt.Errorf("invalid --keygen-format %q (must be 'dir' or 'json')", format)
	}
}

func defaultListenAddr() string {
	if addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR")); addr != "" {
		return addr
	}
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		if strings.HasPrefix(port, ":") {
			return port
		}
		return ":" + port
	}
	return ":8080"
}

func envOrDefault(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func parseTLSMinVersion(v string) (uint16, error) {
	switch strings.TrimSpace(v) {
	case "1.3":
		return tls.VersionTLS13, nil
	case "1.2":
		return tls.VersionTLS12, nil
	default:
		return 0, fmt.Errorf("unsupported TLS_MIN_VERSION %q (expected '1.3' or '1.2')", v)
	}
}
