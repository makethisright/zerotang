<img src="assets/icon.svg" width="64" height="64" alt="">

# zerotang

Minimal, pure-Go (`CGO_ENABLED=0`) Tang server built on [`github.com/anatol/tang.go`](https://github.com/anatol/tang.go) for unattended early-boot decryption of **NixOS + ZFS native encryption** and **LUKS** volumes using stock `clevis-pin-tang` over hybrid post-quantum **TLS 1.3 (`X25519MLKEM768`)**.

Everything — Go binary, minimal distroless OCI image, OpenTofu + GCP provider, image push (no Docker daemon required), and the NixOS ZFS client module — is managed reproducibly via **Nix Flakes** and **OpenTofu**.

## Architecture & Security Guarantees

- **Zero Initramfs Bloat:** Clients strictly use stock `clevis-pin-tang` (`curl` + `jose` + CA certs). No custom Go binaries, WireGuard/Rosenpass daemons, or custom Clevis pins in early boot.
- **Post-Quantum Hedged Transport:** Mitigates harvest-now-decrypt-later attacks against Tang `/rec` ECMR exchanges without changing the initramfs client:
  - **Option A (Cloud Run — Default, ~€0.00/mo):** Google Front End (GFE) terminates external TLS 1.3 with `X25519MLKEM768` at the edge and forwards to the static Go container over ALTS/PSP.
  - **Option B (`e2-micro` VM — End-to-End Socket Ownership):** Go 1.24+ `crypto/tls` terminates TLS 1.3 directly with `tls.Config.CurvePreferences = nil`, negotiating `X25519MLKEM768` by default.
- **Path-Secret Access Control:** Wraps `tang.go` with constant-time segment verification + `http.StripPrefix("/<TANG_SECRET_PREFIX>", ...)` so unauthenticated scanners hitting `/` or `/adv` receive `404 Not Found`. The secret prefix is never logged.
- **No Secrets in OpenTofu State:** OpenTofu creates only the Secret Manager secret containers and IAM bindings; initial Tang JWK key material and `TANG_SECRET_PREFIX` are seeded out-of-band via `nix run .#seed-secrets`.
- **Structured Audit Logging:** Emits JSON logs via `log/slog` (natively parsed by GCP Cloud Logging) for `/adv` and `/rec` recovery events, including key thumbprint, client IP, latency, and (in native TLS mode) negotiated `tls_version` and `tls_curve`.

---

## Project Layout

- `flake.nix` — Nix packages (`tang-server`, `docker-image`), apps (`tofu`, `deploy`, `push-image`, `seed-secrets`, `keygen`, `verify`), `devShells`, and `nixosModules.zfs-clevis-tang`
- `cmd/tang-server/main.go` — Server & `--keygen` CLI entrypoint
- `internal/keys/` — `ES512` + `ECMR` JWK generation and loading (`TANG_KEYS_JSON`, `TANG_KEYS_FILE`, or `TANG_KEY_DIR`)
- `internal/server/` — Constant-time `http.StripPrefix` gating, `RequestURI` sync adapter for `anatol/tang.go`, `slog` event logging, and `X25519MLKEM768` TLS 1.3 config
- `infra/` — OpenTofu configuration for GCP Cloud Run, Artifact Registry, Secret Manager, and least-privilege IAM (billing account `0116B5-78515E-C55893`)
- `deploy/systemd/` — Hardened `systemd` unit and env template for direct TLS on an `e2-micro` VM (Option B)
- `nix/modules/zfs-clevis-tang.nix` — NixOS module (`boot.initrd.zerotang`) for ZFS native encryption clients
- `nix/examples/host.nix` — Complete example NixOS host config

---

## Pure-Nix Build, Container Image & Flake Apps

All builds, OCI container assembly, and OpenTofu commands use exact pinned nixpkgs toolchains (zero Docker daemon needed):

```bash
# Build static zero-CGO Go binary (runs unit + TLS 1.3 X25519MLKEM768 tests during build)
nix build .#tang-server

# Build minimal nonroot OCI container image (static tang-server binary + UID/GID 65532 only)
nix build .#docker-image

# Generate a fresh ES512 + ECMR JWK Set JSON to stdout
nix run .#keygen

# Run nixpkgs-bundled OpenTofu (includes hashicorp/google provider, defaults to -chdir=infra)
nix run .#tofu -- init
nix run .#tofu -- validate
nix run .#tofu -- plan
```

### Flake Outputs Summary

| Output | Type | Description |
|---|---|---|
| `.#tang-server` (`.#default`) | package / app | Static `CGO_ENABLED=0` Go binary built with `buildGoModule` |
| `.#docker-image` (`.#container`) | package (Linux) | Reproducible nonroot OCI tarball built via `dockerTools.buildLayeredImage` |
| `.#tofu` | app | `opentofu.withPlugins (p: [ p.hashicorp_google ])` defaulting to `-chdir=infra` |
| `.#keygen` | app | Outputs a fresh `ES512` + `ECMR` JWK Set JSON to stdout |
| `.#seed-secrets` | app | Seeds `tang-keys` and `tang-secret-prefix` in Secret Manager if missing (kept out of state) |
| `.#push-image` | app (Linux) | Pushes Nix-built `.#docker-image` to GCP Artifact Registry via `skopeo` (no Docker daemon) |
| `.#deploy` | app (Linux) | End-to-end idempotent OpenTofu bootstrap → seed secrets → push Nix OCI digest → Cloud Run deploy |
| `.#verify` | app | Verifies `404` on `/` and `/adv` + TLS 1.3 `X25519MLKEM768` on `/<SECRET_PREFIX>/adv` |
| `nixosModules.zfs-clevis-tang` | NixOS module | Unattended ZFS native encryption unlocking with stock `clevis-pin-tang` |

---

## Option A: Deploy to GCP Cloud Run via Nix + OpenTofu (Primary — ~€0.00/mo)

1. Authenticate with GCP (`gcloud auth login` and `gcloud auth application-default login`).
2. Configure `infra/terraform.tfvars` (gitignored):

```bash
cp infra/terraform.tfvars.example infra/terraform.tfvars
# Edit infra/terraform.tfvars with your project_id (billing_account defaults to 0116B5-78515E-C55893)
```

3. Run the full reproducible deployment via Nix:

```bash
nix run .#deploy
```

`nix run .#deploy` executes four idempotent steps using pinned nixpkgs packages:
1. `nix run .#tofu -- init -upgrade=false` (uses nixpkgs-bundled `hashicorp/google` provider)
2. `nix run .#tofu -- apply -var="deploy_service=false"` (enables GCP APIs, creates Artifact Registry repo, Secret Manager secret containers, and least-privilege runtime service account)
3. `nix run .#seed-secrets` (generates `ES512` + `ECMR` keys and 256-bit random `TANG_SECRET_PREFIX` into Secret Manager if not already populated — never stored in `.tfstate`)
4. `nix run .#push-image` + `nix run .#tofu -- apply -var="deploy_service=true" -var="image=<repo>@sha256:..."` (pushes the Nix-built OCI image via `skopeo` and deploys the exact immutable digest to Cloud Run with `min_instances = 0`, `max_instances = 1`, `memory = 128Mi`)

Or run any step manually:

```bash
nix run .#tofu -- init
nix run .#tofu -- apply -var="deploy_service=false"
nix run .#seed-secrets
IMAGE_REF="$(nix run .#push-image)"
nix run .#tofu -- apply -var="deploy_service=true" -var="image=${IMAGE_REF}"
```

---

## Option B: Deploy on `e2-micro` VM (Direct End-to-End TLS 1.3)

Use this option if you want Go's `crypto/tls` to own the `X25519MLKEM768` TLS socket directly without GFE edge termination:

```bash
# Build static binary via Nix
nix build .#tang-server

# On the e2-micro VM:
sudo install -m 0755 result/bin/tang-server /usr/local/bin/tang-server
sudo install -d -m 0700 /var/lib/zerotang /etc/zerotang
sudo /usr/local/bin/tang-server --keygen --keygen-format=dir --key-dir=/var/lib/zerotang
sudo cp deploy/systemd/zerotang.env.example /etc/zerotang/env
sudo chmod 0600 /etc/zerotang/env
# Edit /etc/zerotang/env with your TLS_CERT_FILE, TLS_KEY_FILE, and TANG_SECRET_PREFIX
sudo cp deploy/systemd/zerotang.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now zerotang
```

---

## Configuration Reference (`tang-server`)

| Env Var | Flag | Default | Description |
|---|---|---|---|
| `TANG_KEYS_JSON` | — | — | JWK Set JSON payload (GCP Secret Manager env injection; highest precedence) |
| `TANG_KEYS_FILE` | `--keys-file` | — | Path to a JSON JWK Set file (e.g. mounted Secret Manager volume) |
| `TANG_KEY_DIR` | `--key-dir` | `/var/db/tang` | Directory of `*.jwk` files (dot-prefixed files are non-advertised rotated keys) |
| `TANG_SECRET_PREFIX` | `--secret-prefix` | *(empty)* | Secret URL prefix gating `/adv` and `/rec` (returns `404` without prefix) |
| `PORT` / `LISTEN_ADDR` | `--listen` | `:8080` | Bind address (`PORT` is automatically set by Cloud Run) |
| `TLS_CERT_FILE` | `--tls-cert` | *(unset)* | PEM cert path; enables native `ListenAndServeTLS` mode when set with `TLS_KEY_FILE` |
| `TLS_KEY_FILE` | `--tls-key` | *(unset)* | PEM private key path for native `ListenAndServeTLS` mode |
| `TLS_MIN_VERSION` | `--tls-min-version` | `1.3` | Minimum TLS version in native TLS mode (`1.3` recommended for `X25519MLKEM768`) |

---

## Verification: Scanner Gating & TLS 1.3 `X25519MLKEM768`

Run via flake app:

```bash
nix run .#verify
```

Or run directly with `curl` / `openssl`:

```bash
# 1. Confirm unauthenticated root & /adv return 404
curl -s -o /dev/null -w "GET /     -> %{http_code}\n" "<SERVICE_URL>/"
curl -s -o /dev/null -w "GET /adv  -> %{http_code}\n" "<SERVICE_URL>/adv"

# 2. Confirm TLS 1.3 + X25519MLKEM768 negotiation and valid JWS advertisement
#    Look for:
#      * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / ...
curl -v --tlsv1.3 --curves X25519MLKEM768 "<SERVICE_URL>/<SECRET_PATH>/adv"

# 3. Alternative check using OpenSSL 3.5+ s_client directly
HOST="${SERVICE_URL#https://}"
echo | openssl s_client -connect "${HOST}:443" -servername "${HOST}" -tls1_3 -groups X25519MLKEM768 2>/dev/null \
  | grep -E "Protocol|Cipher|Server Temp Key|Peer Temp Key|Negotiated TLS1.3 group"
```

---

## Client Binding & NixOS + ZFS Native Encryption Module

### 1. NixOS + ZFS Native Encryption (Recommended)

Add this repo as a flake input and import `zerotang.nixosModules.zfs-clevis-tang` (see [`nix/examples/host.nix`](nix/examples/host.nix)):

```nix
{
  inputs.zerotang.url = "github:your-org/zerotang"; # or path:/path/to/zerotang

  outputs = { nixpkgs, zerotang, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        zerotang.nixosModules.zfs-clevis-tang
        {
          # Note: On NixOS <= 25.11, also set `boot.initrd.systemd.enable = true;`.
          boot.initrd.zerotang = {
            enable = true;
            # IMPORTANT: Quoted path outside /nix/store (mode 0400, root-owned)
            datasets."rpool/enc".secretFile = "/etc/zerotang/rpool-enc.jwe";
            network = {
              enable = true;
              autoDhcp = true;
              kernelModules = [ "virtio_net" ]; # Replace with your NIC driver
            };
          };
        }
      ];
    };
  };
}
```

What `boot.initrd.zerotang` configures (strictly stock `clevis-pin-tang`, zero custom initramfs binaries):
- Enables NixOS `boot.initrd.clevis` (`useTang = true`) and `boot.initrd.supportedFilesystems.zfs = true`.
- Bundles `pkgs.cacert` (plus optional `extraCACertificates`) into stage-1 initrd and exports `CURL_CA_BUNDLE` / `SSL_CERT_FILE` on `zfs-import-<pool>.service`.
- Adds glibc `libnss_dns.so.2` + `/etc/nsswitch.conf` and enables `systemd-networkd` + `systemd-resolved` in initrd so `curl` can resolve `*.run.app` or custom HTTPS hostnames in stage 1.
- Writes `/etc/clevis/.curlrc` (`tlsv1.3`, connect/max timeouts, and retries to absorb Cloud Run cold starts and early-boot DHCP/DNS settling).
- Orders `zfs-import-<pool>.service` after `initrd-nixos-copy-secrets.service`, `nss-lookup.target`, and `systemd-resolved.service`.
- Asserts that `secretFile` is NOT a Nix path literal or inside `/nix/store` (so the JWE's cleartext Tang URL prefix is not exposed to local unprivileged users).
- Automatically falls back to interactive ZFS passphrase entry if the Tang server is unreachable.

#### Bind a ZFS Native Encryption Dataset

For a **passphrase-encrypted** dataset (`keyformat=passphrase`, `keylocation=prompt`):

```bash
sudo install -d -m 0700 /etc/zerotang

# Bind passphrase without leaving it in shell history
read -rs -p "ZFS dataset passphrase: " ZFS_PASS && echo
printf '%s' "$ZFS_PASS" \
  | clevis encrypt tang '{"url":"https://<SERVICE_HOST>/<SECRET_PATH>"}' \
  | sudo tee /etc/zerotang/rpool-enc.jwe >/dev/null
unset ZFS_PASS
sudo chmod 0400 /etc/zerotang/rpool-enc.jwe

# Verify recovery works before rebooting
sudo clevis decrypt < /etc/zerotang/rpool-enc.jwe >/dev/null && echo "Tang recovery verified"

# Rebuild NixOS (appends /etc/zerotang/rpool-enc.jwe into initrd outside /nix/store)
sudo nixos-rebuild switch
```

For a **raw 32-byte key** dataset (`keyformat=raw`):

```bash
# Ensure no trailing newline is added to raw binary keys!
sudo clevis encrypt tang '{"url":"https://<SERVICE_HOST>/<SECRET_PATH>"}' \
  < /root/zfs-raw.key \
  | sudo tee /etc/zerotang/rpool-enc.jwe >/dev/null
sudo chmod 0400 /etc/zerotang/rpool-enc.jwe
```

> **Tip:** To avoid TOFU prompts when binding non-interactively, pass the server's signing SHA-256 thumbprint (`thp`, printed by `nix run .#keygen`):
> ```bash
> clevis encrypt tang '{"url":"https://<SERVICE_HOST>/<SECRET_PATH>","thp":"<SIGN_SHA256_THP>"}'
> ```

---

### 2. LUKS Volume Binding (Standard `clevis luks bind`)

For LUKS2 volumes using stock `clevis-pin-tang`:

```bash
sudo clevis luks bind -d /dev/nvme0n1p2 tang '{"url":"https://<SERVICE_HOST>/<SECRET_PATH>"}'

# Non-interactive with pinned SHA-256 signing thumbprint:
sudo clevis luks bind -y -d /dev/nvme0n1p2 tang '{"url":"https://<SERVICE_HOST>/<SECRET_PATH>","thp":"<SIGN_SHA256_THP>"}'
```

---

## Key Rotation (Zero Downtime in GCP Secret Manager)

`TANG_KEYS_JSON` supports an optional `"unadvertised_keys"` array alongside `"keys"`:

```json
{
  "keys": [ /* new ES512 + ECMR pair (advertised in /adv) */ ],
  "unadvertised_keys": [ /* previous ES512 + ECMR pair (still recovers /rec/<old-thp>) */ ]
}
```

1. Move the existing `"keys"` entries into `"unadvertised_keys"`.
2. Generate a new pair with `nix run .#keygen` and place its `"keys"` array into `"keys"`.
3. Add a new version to the `tang-keys` secret in GCP Secret Manager (the next Cloud Run cold start picks up `:latest`, or re-run `nix run .#deploy`).
4. Re-bind existing clients to the new keys, then remove `"unadvertised_keys"` in a subsequent secret version.
