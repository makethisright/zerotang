package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/zerotang/tang-server/internal/keys"
)

func TestNormalizePrefix(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"/", "", false},
		{"secret-token", "/secret-token", false},
		{"/secret-token/", "/secret-token", false},
		{"/a/b/c/", "/a/b/c", false},
		{"/bad/../path", "", true},
		{"/has space", "", true},
		{"/has?query", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizePrefix(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizePrefix(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizePrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSecretPrefixGatingAdvAndECMRRecovery(t *testing.T) {
	sigKey, excKey, thp, err := keys.GeneratePair()
	if err != nil {
		t.Fatalf("GeneratePair: %v", err)
	}
	sigRaw, _ := json.Marshal(sigKey)
	excRaw, _ := json.Marshal(excKey)
	bundleRaw, _ := json.Marshal(keys.KeyBundle{Keys: []json.RawMessage{sigRaw, excRaw}})

	ks, err := keys.LoadFromJSON(bundleRaw)
	if err != nil {
		t.Fatalf("LoadFromJSON: %v", err)
	}

	const secret = "s3cr3t-p4th-9f8e7d6c"
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	h, err := NewHandler(Config{
		Keys:         ks,
		SecretPrefix: secret,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	ts := httptest.NewServer(h)
	defer ts.Close()

	// 1. Unauthenticated / scanner paths MUST return 404.
	for _, p := range []string{"/", "/adv", "/adv/" + thp.SignSHA256, "/rec/" + thp.ExchangeSHA256, "/" + secret, "/" + secret + "-extra/adv"} {
		resp, err := http.Get(ts.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s: got status %d, want 404", p, resp.StatusCode)
		}
	}

	// 2. GET /<secret>/adv returns 200 with application/jose+json.
	resp, err := http.Get(ts.URL + "/" + secret + "/adv")
	if err != nil {
		t.Fatalf("GET /<secret>/adv: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /<secret>/adv: status=%d, body=%s", resp.StatusCode, string(body))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/jose+json") {
		t.Fatalf("expected Content-Type application/jose+json, got %q", ct)
	}

	// 3. GET /<secret>/adv/<thp> returns 200 for valid signing thumbprint.
	resp, err = http.Get(ts.URL + "/" + secret + "/adv/" + thp.SignSHA256)
	if err != nil {
		t.Fatalf("GET /<secret>/adv/<thp>: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /<secret>/adv/<thp>: status=%d, want 200", resp.StatusCode)
	}

	// 4. Full ECMR mathematical roundtrip via POST /<secret>/rec/<exc-thp>.
	var serverExcPriv ecdsa.PrivateKey
	if err := jwk.Export(excKey, &serverExcPriv); err != nil {
		t.Fatalf("export server exc key: %v", err)
	}
	curve := serverExcPriv.Curve

	// Provisioning: client generates ephemeral key c, computes shared secret K = c * Q_s.
	cPriv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate cPriv: %v", err)
	}
	kx, ky := curve.ScalarMult(serverExcPriv.PublicKey.X, serverExcPriv.PublicKey.Y, cPriv.D.Bytes())

	// Recovery: client blinds C = c*G with fresh ephemeral E = e*G -> X = C + E, posts X to /rec/<thp>.
	ePriv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ePriv: %v", err)
	}
	xx, xy := curve.Add(cPriv.PublicKey.X, cPriv.PublicKey.Y, ePriv.PublicKey.X, ePriv.PublicKey.Y)
	xfrReqKey, err := jwk.Import(&ecdsa.PublicKey{Curve: curve, X: xx, Y: xy})
	if err != nil {
		t.Fatalf("import X: %v", err)
	}
	_ = xfrReqKey.Set(jwk.AlgorithmKey, "ECMR")
	_ = xfrReqKey.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpDeriveKey})
	reqJSON, err := json.Marshal(xfrReqKey)
	if err != nil {
		t.Fatalf("marshal X: %v", err)
	}

	recResp, err := http.Post(ts.URL+"/"+secret+"/rec/"+thp.ExchangeSHA256, "application/jwk+json", bytes.NewReader(reqJSON))
	if err != nil {
		t.Fatalf("POST /<secret>/rec/<thp>: %v", err)
	}
	recBody, _ := io.ReadAll(recResp.Body)
	_ = recResp.Body.Close()
	if recResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /rec: status=%d, body=%s", recResp.StatusCode, string(recBody))
	}

	respJWK, err := jwk.ParseKey(recBody)
	if err != nil {
		t.Fatalf("parse /rec response JWK: %v", err)
	}
	var yPub ecdsa.PublicKey
	if err := jwk.Export(respJWK, &yPub); err != nil {
		t.Fatalf("export Y: %v", err)
	}

	// Client unblinds: K' = Y - e * Q_s = d_s*(C + E) - e*(d_s*G) = d_s*C = c*Q_s = K.
	ex, ey := curve.ScalarMult(serverExcPriv.PublicKey.X, serverExcPriv.PublicKey.Y, ePriv.D.Bytes())
	negEy := new(big.Int).Sub(curve.Params().P, ey)
	recKx, recKy := curve.Add(yPub.X, yPub.Y, ex, negEy)

	if recKx.Cmp(kx) != 0 || recKy.Cmp(ky) != 0 {
		t.Fatal("ECMR recovered point does not match original shared secret K")
	}

	// 5. Verify structured logs contain tang_adv & tang_rec, and NEVER leak the secret prefix.
	logs := logBuf.String()
	if strings.Contains(logs, secret) {
		t.Fatalf("secret prefix leaked into structured logs:\n%s", logs)
	}
	if !strings.Contains(logs, `"event":"tang_adv"`) {
		t.Fatalf("expected tang_adv event in logs:\n%s", logs)
	}
	if !strings.Contains(logs, `"event":"tang_rec"`) || !strings.Contains(logs, thp.ExchangeSHA256) {
		t.Fatalf("expected tang_rec event with thumbprint in logs:\n%s", logs)
	}
}

func TestNativeTLSNegotiatesX25519MLKEM768(t *testing.T) {
	payload, _, err := keys.GenerateJSON()
	if err != nil {
		t.Fatalf("GenerateJSON: %v", err)
	}
	ks, err := keys.LoadFromJSON(payload)
	if err != nil {
		t.Fatalf("LoadFromJSON: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h, err := NewHandler(Config{
		Keys:         ks,
		SecretPrefix: "/pqc-test",
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	cert, pool := generateSelfSignedCert(t)
	tlsCfg := NewTLSConfig(tls.VersionTLS13)
	if tlsCfg.CurvePreferences != nil {
		t.Fatal("CurvePreferences MUST remain nil to preserve Go 1.24+ X25519MLKEM768 negotiation")
	}
	tlsCfg.Certificates = []tls.Certificate{cert}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := NewHTTPServer(ln.Addr().String(), h, tlsCfg)
	defer srv.Close()

	go func() {
		_ = srv.Serve(tls.NewListener(ln, tlsCfg))
	}()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: "localhost",
				// Leave CurvePreferences nil so default Go 1.24+ client offers X25519MLKEM768.
			},
		},
	}

	resp, err := client.Get("https://" + ln.Addr().String() + "/pqc-test/adv")
	if err != nil {
		t.Fatalf("HTTPS GET /pqc-test/adv: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	if resp.TLS == nil {
		t.Fatal("expected non-nil TLS connection state")
	}
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %s", tls.VersionName(resp.TLS.Version))
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected CurveID X25519MLKEM768, got %s (%d)", resp.TLS.CurveID.String(), resp.TLS.CurveID)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"tls_curve":"X25519MLKEM768"`) {
		t.Fatalf("expected server structured logs to record X25519MLKEM768, got:\n%s", logs)
	}
}

func generateSelfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate cert key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	x509Cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(x509Cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        x509Cert,
	}, pool
}
