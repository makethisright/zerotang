package keys

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	tang "github.com/anatol/tang.go"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// DefaultKeyDir is the standard Tang key directory when no JSON payload or file is configured.
const DefaultKeyDir = "/var/db/tang"

// Source describes where the Tang keyset was loaded from.
type Source string

const (
	SourceEnvJSON Source = "env_json"
	SourceFile    Source = "json_file"
	SourceDir     Source = "key_dir"
)

// LoadConfig controls how Tang keys are discovered and loaded at startup.
// Precedence: KeysJSON > KeysFile > KeyDir.
type LoadConfig struct {
	KeysJSON string
	KeysFile string
	KeyDir   string
}

// KeyBundle is the JSON payload stored in GCP Secret Manager (or a single JSON file).
// It is backwards-compatible with standard RFC 7517 JWK Sets ({"keys": [...]}), while
// optionally supporting non-advertised rotated keys in "unadvertised_keys" so existing
// bound clients continue to decrypt during key rotation.
type KeyBundle struct {
	Keys             []json.RawMessage `json:"keys"`
	UnadvertisedKeys []json.RawMessage `json:"unadvertised_keys,omitempty"`
}

// PairThumbprints holds RFC 7638 thumbprints for a freshly generated signing + exchange key pair.
type PairThumbprints struct {
	SignSHA256     string `json:"sign_sha256"`
	SignSHA1       string `json:"sign_sha1"`
	ExchangeSHA256 string `json:"exchange_sha256"`
	ExchangeSHA1   string `json:"exchange_sha1"`
}

// Thumbprint returns the unpadded base64url RFC 7638 thumbprint for key k using hash h.
func Thumbprint(k jwk.Key, h crypto.Hash) (string, error) {
	raw, err := k.Thumbprint(h)
	if err != nil {
		return "", fmt.Errorf("compute thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// GeneratePair creates a fresh Tang key pair: one ES512 signing key and one ECMR exchange key.
func GeneratePair() (jwk.Key, jwk.Key, *PairThumbprints, error) {
	sigKey, err := tang.GenerateVerifyKey()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ES512 signing key: %w", err)
	}
	excKey, err := tang.GenerateExchangeKey()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ECMR exchange key: %w", err)
	}

	thp := &PairThumbprints{}
	if thp.SignSHA256, err = Thumbprint(sigKey, crypto.SHA256); err != nil {
		return nil, nil, nil, err
	}
	if thp.SignSHA1, err = Thumbprint(sigKey, crypto.SHA1); err != nil {
		return nil, nil, nil, err
	}
	if thp.ExchangeSHA256, err = Thumbprint(excKey, crypto.SHA256); err != nil {
		return nil, nil, nil, err
	}
	if thp.ExchangeSHA1, err = Thumbprint(excKey, crypto.SHA1); err != nil {
		return nil, nil, nil, err
	}

	return sigKey, excKey, thp, nil
}

// GenerateJSON generates a fresh ES512 + ECMR pair encoded as a JWK Set JSON document
// suitable for storing directly in GCP Secret Manager.
func GenerateJSON() ([]byte, *PairThumbprints, error) {
	sigKey, excKey, thp, err := GeneratePair()
	if err != nil {
		return nil, nil, err
	}

	sigRaw, err := json.Marshal(sigKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal signing key: %w", err)
	}
	excRaw, err := json.Marshal(excKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal exchange key: %w", err)
	}

	bundle := KeyBundle{
		Keys: []json.RawMessage{sigRaw, excRaw},
	}
	out, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("marshal key bundle: %w", err)
	}
	out = append(out, '\n')
	return out, thp, nil
}

// EnsureDirKeys generates a fresh ES512 + ECMR key pair in dir if no advertised *.jwk files
// exist (or unconditionally when force is true). Files are written with 0600 permissions.
// Returns (thumbprints, created, err).
func EnsureDirKeys(dir string, force bool) (*PairThumbprints, bool, error) {
	if dir == "" {
		dir = DefaultKeyDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("create key directory %s: %w", dir, err)
	}

	if !force {
		hasAdvertised, err := dirHasAdvertisedKeys(dir)
		if err != nil {
			return nil, false, err
		}
		if hasAdvertised {
			return nil, false, nil
		}
	}

	sigKey, excKey, thp, err := GeneratePair()
	if err != nil {
		return nil, false, err
	}

	if err := writeKeyFile(filepath.Join(dir, thp.SignSHA256+".jwk"), sigKey); err != nil {
		return nil, false, err
	}
	if err := writeKeyFile(filepath.Join(dir, thp.ExchangeSHA256+".jwk"), excKey); err != nil {
		return nil, false, err
	}

	return thp, true, nil
}

func dirHasAdvertisedKeys(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Errorf("read key directory %s: %w", dir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".jwk") && !strings.HasPrefix(name, ".") {
			return true, nil
		}
	}
	return false, nil
}

func writeKeyFile(path string, key jwk.Key) error {
	raw, err := json.Marshal(key)
	if err != nil {
		return fmt.Errorf("marshal JWK for %s: %w", path, err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return fmt.Errorf("write key file %s: %w", path, err)
	}
	return nil
}

// Load reads the Tang keyset according to cfg precedence (KeysJSON > KeysFile > KeyDir).
func Load(cfg LoadConfig) (*tang.KeySet, Source, error) {
	if strings.TrimSpace(cfg.KeysJSON) != "" {
		ks, err := LoadFromJSON([]byte(cfg.KeysJSON))
		if err != nil {
			return nil, SourceEnvJSON, fmt.Errorf("load keys from TANG_KEYS_JSON: %w", err)
		}
		return ks, SourceEnvJSON, nil
	}

	if strings.TrimSpace(cfg.KeysFile) != "" {
		raw, err := os.ReadFile(cfg.KeysFile)
		if err != nil {
			return nil, SourceFile, fmt.Errorf("read keys file %s: %w", cfg.KeysFile, err)
		}
		ks, err := LoadFromJSON(raw)
		if err != nil {
			return nil, SourceFile, fmt.Errorf("parse keys file %s: %w", cfg.KeysFile, err)
		}
		return ks, SourceFile, nil
	}

	dir := cfg.KeyDir
	if dir == "" {
		dir = DefaultKeyDir
	}
	ks, err := tang.ReadKeys(dir)
	if err != nil {
		return nil, SourceDir, fmt.Errorf("read keys from directory %s: %w", dir, err)
	}
	if err := validateAdvertisedExchangeKey(ks); err != nil {
		return nil, SourceDir, fmt.Errorf("validate keyset in %s: %w", dir, err)
	}
	return ks, SourceDir, nil
}

// LoadFromJSON parses a JWK Set / KeyBundle JSON payload into an active Tang KeySet.
func LoadFromJSON(data []byte) (*tang.KeySet, error) {
	var bundle KeyBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("unmarshal key bundle JSON: %w", err)
	}
	if len(bundle.Keys) == 0 {
		return nil, errors.New("key bundle contains no advertised keys in \"keys\"")
	}

	ks := tang.NewKeySet()

	for i, raw := range bundle.Keys {
		k, err := jwk.ParseKey(raw)
		if err != nil {
			return nil, fmt.Errorf("parse advertised key[%d]: %w", i, err)
		}
		if err := ks.AppendKey(k, true); err != nil {
			return nil, fmt.Errorf("append advertised key[%d]: %w", i, err)
		}
	}

	for i, raw := range bundle.UnadvertisedKeys {
		k, err := jwk.ParseKey(raw)
		if err != nil {
			return nil, fmt.Errorf("parse unadvertised key[%d]: %w", i, err)
		}
		if err := ks.AppendKey(k, false); err != nil {
			return nil, fmt.Errorf("append unadvertised key[%d]: %w", i, err)
		}
	}

	if err := ks.RecomputeAdvertisements(); err != nil {
		return nil, fmt.Errorf("compute Tang advertisements: %w", err)
	}
	if err := validateAdvertisedExchangeKey(ks); err != nil {
		return nil, err
	}
	return ks, nil
}

// validateAdvertisedExchangeKey checks that the signed default advertisement contains at least
// one ECMR deriveKey so misconfigured keysets fail fast at startup.
func validateAdvertisedExchangeKey(ks *tang.KeySet) error {
	if len(ks.DefaultAdvertisement) == 0 {
		return errors.New("keyset has empty default advertisement")
	}

	var adv struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(ks.DefaultAdvertisement, &adv); err != nil {
		return fmt.Errorf("unmarshal advertisement JWS: %w", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(adv.Payload)
	if err != nil {
		return fmt.Errorf("decode advertisement payload: %w", err)
	}
	pubSet, err := jwk.Parse(payloadBytes)
	if err != nil {
		return fmt.Errorf("parse advertised JWK set: %w", err)
	}

	hasExchange := false
	for i := range pubSet.Len() {
		k, ok := pubSet.Key(i)
		if !ok {
			continue
		}
		alg, ok := k.Algorithm()
		if !ok || alg.String() != "ECMR" {
			continue
		}
		ops, ok := k.KeyOps()
		if !ok || slices.Contains(ops, jwk.KeyOpDeriveKey) {
			hasExchange = true
			break
		}
	}
	if !hasExchange {
		return errors.New("keyset must include at least one advertised ECMR deriveKey")
	}
	return nil
}
