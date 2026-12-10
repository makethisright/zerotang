package keys

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

func TestGenerateJSONAndLoadFromJSON(t *testing.T) {
	payload, thp, err := GenerateJSON()
	if err != nil {
		t.Fatalf("GenerateJSON: %v", err)
	}
	if thp.SignSHA256 == "" || thp.ExchangeSHA256 == "" {
		t.Fatalf("expected non-empty thumbprints, got %+v", thp)
	}

	ks, src, err := Load(LoadConfig{KeysJSON: string(payload)})
	if err != nil {
		t.Fatalf("Load(KeysJSON): %v", err)
	}
	if src != SourceEnvJSON {
		t.Fatalf("expected source %q, got %q", SourceEnvJSON, src)
	}
	if len(ks.DefaultAdvertisement) == 0 {
		t.Fatal("expected non-empty DefaultAdvertisement")
	}
}

func TestEnsureDirKeysAndLoadFromDir(t *testing.T) {
	dir := t.TempDir()

	thp, created, err := EnsureDirKeys(dir, false)
	if err != nil {
		t.Fatalf("EnsureDirKeys(first): %v", err)
	}
	if !created {
		t.Fatal("expected keys to be created in empty directory")
	}
	if thp == nil || thp.SignSHA256 == "" || thp.ExchangeSHA256 == "" {
		t.Fatalf("unexpected thumbprints: %+v", thp)
	}

	// Verify file permissions are 0600.
	sigPath := filepath.Join(dir, thp.SignSHA256+".jwk")
	fi, err := os.Stat(sigPath)
	if err != nil {
		t.Fatalf("stat signing key: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected key file mode 0600, got %o", perm)
	}

	// Second call without force must be a no-op.
	thp2, created2, err := EnsureDirKeys(dir, false)
	if err != nil {
		t.Fatalf("EnsureDirKeys(second): %v", err)
	}
	if created2 || thp2 != nil {
		t.Fatalf("expected second EnsureDirKeys without force to be no-op, got created=%v thp=%+v", created2, thp2)
	}

	// Loading from dir succeeds.
	ks, src, err := Load(LoadConfig{KeyDir: dir})
	if err != nil {
		t.Fatalf("Load(KeyDir): %v", err)
	}
	if src != SourceDir {
		t.Fatalf("expected source %q, got %q", SourceDir, src)
	}
	if len(ks.DefaultAdvertisement) == 0 {
		t.Fatal("expected non-empty advertisement")
	}
}

func TestLoadFromJSONWithUnadvertisedRotatedKeys(t *testing.T) {
	oldSig, oldExc, oldThp, err := GeneratePair()
	if err != nil {
		t.Fatalf("GeneratePair(old): %v", err)
	}
	newSig, newExc, newThp, err := GeneratePair()
	if err != nil {
		t.Fatalf("GeneratePair(new): %v", err)
	}

	mustMarshal := func(k jwk.Key) json.RawMessage {
		t.Helper()
		b, err := json.Marshal(k)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		return b
	}

	bundle := KeyBundle{
		Keys:             []json.RawMessage{mustMarshal(newSig), mustMarshal(newExc)},
		UnadvertisedKeys: []json.RawMessage{mustMarshal(oldSig), mustMarshal(oldExc)},
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}

	ks, err := LoadFromJSON(raw)
	if err != nil {
		t.Fatalf("LoadFromJSON: %v", err)
	}

	// Default advertisement should include new keys but NOT old keys.
	var jwsMsg struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(ks.DefaultAdvertisement, &jwsMsg); err != nil {
		t.Fatalf("unmarshal default adv: %v", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(jwsMsg.Payload)
	if err != nil {
		t.Fatalf("decode adv payload: %v", err)
	}
	pubSet, err := jwk.Parse(payloadBytes)
	if err != nil {
		t.Fatalf("parse pub set: %v", err)
	}

	foundNewExc := false
	for i := range pubSet.Len() {
		k, _ := pubSet.Key(i)
		thp, err := Thumbprint(k, crypto.SHA256)
		if err != nil {
			t.Fatalf("thumbprint: %v", err)
		}
		if thp == oldExcThp(t, oldExc) || thp == oldThp.SignSHA256 {
			t.Fatalf("rotated unadvertised key %s leaked into default advertisement", thp)
		}
		if thp == newThp.ExchangeSHA256 {
			foundNewExc = true
		}
	}
	if !foundNewExc {
		t.Fatal("new exchange key missing from default advertisement")
	}

	// Rotated old exchange key must still be usable for recovery.
	_, clientKey, _, err := GeneratePair()
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientPub, err := clientKey.PublicKey()
	if err != nil {
		t.Fatalf("client public key: %v", err)
	}
	if _, err := ks.RecoverKey(oldThp.ExchangeSHA256, clientPub); err != nil {
		t.Fatalf("expected rotated unadvertised key to still recover, got err: %v", err)
	}
}

func TestLoadRejectsBundleWithoutExchangeKey(t *testing.T) {
	sig, _, _, err := GeneratePair()
	if err != nil {
		t.Fatalf("GeneratePair: %v", err)
	}
	rawSig, err := json.Marshal(sig)
	if err != nil {
		t.Fatalf("marshal sig: %v", err)
	}
	raw, err := json.Marshal(KeyBundle{Keys: []json.RawMessage{rawSig}})
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}

	_, err = LoadFromJSON(raw)
	if err == nil || !strings.Contains(err.Error(), "ECMR") {
		t.Fatalf("expected ECMR validation error, got: %v", err)
	}
}

func TestLoadPrecedenceKeysFile(t *testing.T) {
	dir := t.TempDir()
	payload, _, err := GenerateJSON()
	if err != nil {
		t.Fatalf("GenerateJSON: %v", err)
	}
	jsonPath := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(jsonPath, payload, 0o600); err != nil {
		t.Fatalf("write keys.json: %v", err)
	}

	_, src, err := Load(LoadConfig{
		KeysFile: jsonPath,
		KeyDir:   filepath.Join(dir, "nonexistent"),
	})
	if err != nil {
		t.Fatalf("Load(KeysFile): %v", err)
	}
	if src != SourceFile {
		t.Fatalf("expected source %q, got %q", SourceFile, src)
	}
}

func oldExcThp(t *testing.T, k jwk.Key) string {
	t.Helper()
	thp, err := Thumbprint(k, crypto.SHA256)
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	return thp
}
