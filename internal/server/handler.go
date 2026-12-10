package server

import (
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	tang "github.com/anatol/tang.go"
)

// Config configures the Tang HTTP handler and optional TLS settings.
type Config struct {
	Keys         *tang.KeySet
	SecretPrefix string
	Logger       *slog.Logger
}

// NormalizePrefix validates and normalizes TANG_SECRET_PREFIX into either "" (disabled)
// or "/<secret>" (leading slash, no trailing slash).
func NormalizePrefix(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "", nil
	}
	trimmed = strings.Trim(trimmed, "/")
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n?#") {
		return "", errors.New("TANG_SECRET_PREFIX must not contain whitespace, '?', or '#'")
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("TANG_SECRET_PREFIX contains invalid path segment %q", seg)
		}
	}
	return "/" + trimmed, nil
}

// NewTLSConfig builds a hardened TLS config for native ListenAndServeTLS mode (Option B).
// CurvePreferences is intentionally left nil so Go 1.24+ crypto/tls negotiates hybrid
// post-quantum X25519MLKEM768 by default over TLS 1.3.
func NewTLSConfig(minVersion uint16) *tls.Config {
	if minVersion == 0 {
		minVersion = tls.VersionTLS13
	}
	return &tls.Config{
		MinVersion: minVersion,
		// CurvePreferences MUST remain nil to preserve Go 1.24+ default X25519MLKEM768 support.
		CurvePreferences: nil,
	}
}

// NewHTTPServer constructs a hardened *http.Server for either Cloud Run HTTP mode or native TLS mode.
func NewHTTPServer(addr string, handler http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}
}

// NewHandler wraps github.com/anatol/tang.go with optional constant-time secret path gating
// via http.StripPrefix and structured slog logging for /adv and /rec events.
func NewHandler(cfg Config) (http.Handler, error) {
	if cfg.Keys == nil {
		return nil, errors.New("tang keyset is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	prefix, err := NormalizePrefix(cfg.SecretPrefix)
	if err != nil {
		return nil, err
	}

	tangSrv := tang.NewServer()
	tangSrv.Keys = cfg.Keys

	// Core handler after prefix stripping: synchronizes RequestURI (which anatol/tang.go reads),
	// sets application/jose+json on successful /adv responses, and logs structured events.
	tangCore := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		strippedPath := r.URL.Path
		event, thumbprint := classifyTangPath(strippedPath)

		rec := &statusRecorder{
			ResponseWriter: w,
			status:         http.StatusOK,
			isAdv:          event == "tang_adv",
		}

		// github.com/anatol/tang.go inspects req.RequestURI directly rather than req.URL.Path.
		// Sync RequestURI to the stripped URL.Path so http.StripPrefix routes /adv and /rec cleanly.
		r2 := r.Clone(r.Context())
		r2.RequestURI = strippedPath

		tangSrv.Handler.ServeHTTP(rec, r2)

		logTangEvent(logger, r, event, strippedPath, thumbprint, rec.status, rec.bytes, time.Since(start))
	})

	if prefix == "" {
		return tangCore, nil
	}

	stripped := http.StripPrefix(prefix, tangCore)

	// Gate all requests with exact segment-boundary + constant-time prefix verification so
	// scanners hitting "/", "/adv", or partial prefix matches always receive a clean 404
	// without leaking the configured secret prefix in logs or timing.
	prefixWithSlash := prefix + "/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if !hasSecretPrefix(r.URL.Path, prefixWithSlash) {
			http.NotFound(w, r)
			logBlockedRequest(logger, r, http.StatusNotFound, time.Since(start))
			return
		}
		stripped.ServeHTTP(w, r)
	}), nil
}

func hasSecretPrefix(path, prefixWithSlash string) bool {
	if len(path) < len(prefixWithSlash) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(path[:len(prefixWithSlash)]), []byte(prefixWithSlash)) == 1
}

func classifyTangPath(strippedPath string) (event string, thumbprint string) {
	switch {
	case strippedPath == "/adv":
		return "tang_adv", ""
	case strings.HasPrefix(strippedPath, "/adv/"):
		return "tang_adv", strings.TrimPrefix(strippedPath, "/adv/")
	case strings.HasPrefix(strippedPath, "/rec/"):
		return "tang_rec", strings.TrimPrefix(strippedPath, "/rec/")
	default:
		return "tang_unknown", ""
	}
}

func logTangEvent(
	logger *slog.Logger,
	r *http.Request,
	event, strippedPath, thumbprint string,
	status, bytesWritten int,
	dur time.Duration,
) {
	attrs := []slog.Attr{
		slog.String("event", event),
		slog.String("method", r.Method),
		slog.String("path", strippedPath),
		slog.Int("status", status),
		slog.Int("bytes", bytesWritten),
		slog.Float64("duration_ms", float64(dur.Microseconds())/1000.0),
		slog.String("remote_ip", clientIP(r)),
		slog.String("user_agent", r.UserAgent()),
	}
	if thumbprint != "" {
		attrs = append(attrs, slog.String("thumbprint", thumbprint))
	}
	if r.TLS != nil {
		attrs = append(attrs,
			slog.String("tls_version", tls.VersionName(r.TLS.Version)),
			slog.String("tls_curve", r.TLS.CurveID.String()),
		)
	}

	level := slog.LevelInfo
	if event == "tang_rec" && status >= 400 {
		level = slog.LevelWarn
	}
	logger.LogAttrs(r.Context(), level, "tang request", attrs...)
}

func logBlockedRequest(logger *slog.Logger, r *http.Request, status int, dur time.Duration) {
	attrs := []slog.Attr{
		slog.String("event", "tang_not_found"),
		slog.String("method", r.Method),
		slog.Int("status", status),
		slog.Float64("duration_ms", float64(dur.Microseconds())/1000.0),
		slog.String("remote_ip", clientIP(r)),
		slog.String("user_agent", r.UserAgent()),
	}
	if r.TLS != nil {
		attrs = append(attrs,
			slog.String("tls_version", tls.VersionName(r.TLS.Version)),
			slog.String("tls_curve", r.TLS.CurveID.String()),
		)
	}
	logger.LogAttrs(r.Context(), slog.LevelInfo, "unauthenticated or unknown path", attrs...)
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		if ip := strings.TrimSpace(first); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool
	isAdv       bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.wroteHeader = true
	sr.status = code
	if sr.isAdv && code == http.StatusOK && sr.Header().Get("Content-Type") == "" {
		sr.Header().Set("Content-Type", "application/jose+json")
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += n
	return n, err
}
