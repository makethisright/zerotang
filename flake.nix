{
  description = "ZeroTang: Pure-Go Tang server with PQC TLS 1.3 (X25519MLKEM768), OpenTofu GCP deployment, and NixOS ZFS Clevis module";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      mkOutputsForSystem =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          lib = pkgs.lib;
          isLinux = pkgs.stdenv.hostPlatform.isLinux;

          goSrc = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./go.mod
              ./go.sum
              ./cmd
              ./internal
            ];
          };

          tang-server = pkgs.buildGoModule {
            pname = "tang-server";
            version = "0.1.0";
            src = goSrc;
            subPackages = [ "cmd/tang-server" ];
            vendorHash = "sha256-8E2zgF8pTeQGRXRe/u8btLDi49+XYZwsTrJkOOD1KRc=";

            env.CGO_ENABLED = 0;
            ldflags = [
              "-s"
              "-w"
            ];

            postCheck = ''
              go test -v ./internal/...
            '';

            meta = {
              description = "Pure-Go Tang server with secret-path gating and TLS 1.3 X25519MLKEM768";
              mainProgram = "tang-server";
            };
          };

          nonrootEtc = pkgs.runCommand "zerotang-nonroot-etc" { } ''
            mkdir -p $out/etc
            cat > $out/etc/passwd <<'EOF'
            nonroot:x:65532:65532:nonroot:/nonexistent:/sbin/nologin
            EOF
            cat > $out/etc/group <<'EOF'
            nonroot:x:65532:
            EOF
          '';

          docker-image = pkgs.dockerTools.buildLayeredImage {
            name = "zerotang";
            tag = "latest";
            contents = [ nonrootEtc ];
            config = {
              Entrypoint = [ "${tang-server}/bin/tang-server" ];
              User = "65532:65532";
              ExposedPorts = {
                "8080/tcp" = { };
              };
            };
          };

          # OpenTofu bundled with exact nixpkgs-matched hashicorp/google provider.
          tofuPkg = pkgs.opentofu.withPlugins (p: [
            p.hashicorp_google
          ]);

          tofuApp = pkgs.writeShellApplication {
            name = "zerotang-tofu";
            runtimeInputs = [ tofuPkg ];
            text = ''
              has_chdir=0
              for arg in "$@"; do
                case "$arg" in
                  -chdir=*) has_chdir=1 ;;
                esac
              done

              if [[ "$has_chdir" -eq 0 && -d "./infra" ]]; then
                exec tofu -chdir=infra "$@"
              else
                exec tofu "$@"
              fi
            '';
          };

          keygenApp = pkgs.writeShellApplication {
            name = "zerotang-keygen";
            runtimeInputs = [ tang-server ];
            text = ''
              exec tang-server --keygen --keygen-format=json "$@"
            '';
          };

          seedSecretsApp = pkgs.writeShellApplication {
            name = "zerotang-seed-secrets";
            runtimeInputs = [
              tang-server
              tofuPkg
              pkgs.google-cloud-sdk
              pkgs.openssl
            ];
            text = ''
              PROJECT_ID="''${TF_VAR_project_id:-$(tofu -chdir=infra output -raw project_id 2>/dev/null || true)}"
              if [[ -z "$PROJECT_ID" ]]; then
                echo "error: set TF_VAR_project_id or run 'nix run .#tofu -- apply' first" >&2
                exit 1
              fi

              KEYS_SECRET="''${KEY_SECRET_NAME:-$(tofu -chdir=infra output -raw tang_keys_secret_id 2>/dev/null || echo tang-keys)}"
              PREFIX_SECRET="''${PREFIX_SECRET_NAME:-$(tofu -chdir=infra output -raw tang_secret_prefix_secret_id 2>/dev/null || echo tang-secret-prefix)}"

              if ! gcloud secrets versions access latest --secret="$KEYS_SECRET" --project="$PROJECT_ID" >/dev/null 2>&1; then
                echo "==> Generating fresh ES512 + ECMR Tang keyset and uploading to Secret Manager ($KEYS_SECRET)..."
                tang-server --keygen --keygen-format=json \
                  | gcloud secrets versions add "$KEYS_SECRET" --data-file=- --project="$PROJECT_ID"
              else
                echo "==> Secret '$KEYS_SECRET' already has a version; keeping existing Tang keys."
              fi

              if ! gcloud secrets versions access latest --secret="$PREFIX_SECRET" --project="$PROJECT_ID" >/dev/null 2>&1; then
                echo "==> Generating 256-bit random URL-safe secret prefix and uploading to Secret Manager ($PREFIX_SECRET)..."
                openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' \
                  | gcloud secrets versions add "$PREFIX_SECRET" --data-file=- --project="$PROJECT_ID"
              else
                echo "==> Secret '$PREFIX_SECRET' already has a version; keeping existing secret prefix."
              fi
            '';
          };

          pushImageApp = pkgs.writeShellApplication {
            name = "zerotang-push-image";
            runtimeInputs = [
              tofuPkg
              pkgs.skopeo
              pkgs.google-cloud-sdk
            ];
            text = ''
              IMAGE_BASE="''${1:-$(tofu -chdir=infra output -raw artifact_registry_image_base 2>/dev/null || true)}"
              if [[ -z "$IMAGE_BASE" ]]; then
                echo "error: pass Artifact Registry image base as arg 1, or apply OpenTofu bootstrap first" >&2
                exit 1
              fi

              TOKEN="$(gcloud auth print-access-token)"
              DIGEST_FILE="$(mktemp)"
              trap 'rm -f "$DIGEST_FILE"' EXIT

              echo "==> Pushing Nix-built OCI image (${docker-image}) to ''${IMAGE_BASE}:latest..." >&2
              skopeo copy \
                --insecure-policy \
                --digestfile="$DIGEST_FILE" \
                --dest-creds="oauth2accesstoken:''${TOKEN}" \
                "docker-archive:${docker-image}" \
                "docker://''${IMAGE_BASE}:latest" >&2

              DIGEST="$(cat "$DIGEST_FILE")"
              echo "''${IMAGE_BASE}@''${DIGEST}"
            '';
          };

          deployApp = pkgs.writeShellApplication {
            name = "zerotang-deploy";
            runtimeInputs = [
              tofuPkg
              seedSecretsApp
              pushImageApp
            ];
            text = ''
              echo "==> [1/4] Initializing OpenTofu (nixpkgs providers)..."
              tofu -chdir=infra init -upgrade=false

              echo "==> [2/4] Bootstrapping GCP APIs, Artifact Registry, Secret Manager, and IAM..."
              tofu -chdir=infra apply -var="deploy_service=false" "$@"

              echo "==> [3/4] Seeding Secret Manager secrets out-of-band (kept out of OpenTofu state)..."
              zerotang-seed-secrets

              echo "==> [4/4] Pushing Nix-built OCI image and deploying immutable digest to Cloud Run..."
              IMAGE_REF="$(zerotang-push-image)"
              echo "    Image digest: $IMAGE_REF"
              tofu -chdir=infra apply -var="deploy_service=true" -var="image=$IMAGE_REF" "$@"

              SERVICE_URL="$(tofu -chdir=infra output -raw service_url)"
              echo ""
              echo "Deployment complete: $SERVICE_URL"
              echo "Verify with: nix run .#verify"
            '';
          };

          verifyApp = pkgs.writeShellApplication {
            name = "zerotang-verify";
            runtimeInputs = [
              tofuPkg
              pkgs.google-cloud-sdk
              pkgs.curl
            ];
            text = ''
              PROJECT_ID="$(tofu -chdir=infra output -raw project_id)"
              SERVICE_URL="$(tofu -chdir=infra output -raw service_url)"
              PREFIX_SECRET="$(tofu -chdir=infra output -raw tang_secret_prefix_secret_id)"

              if [[ -z "$SERVICE_URL" || "$SERVICE_URL" == "null" ]]; then
                echo "error: service_url output is empty; deploy Cloud Run first" >&2
                exit 1
              fi

              SECRET_PREFIX="$(gcloud secrets versions access latest --secret="$PREFIX_SECRET" --project="$PROJECT_ID")"

              CODE_ROOT="$(curl -s -o /dev/null -w '%{http_code}' "$SERVICE_URL/")"
              CODE_ADV="$(curl -s -o /dev/null -w '%{http_code}' "$SERVICE_URL/adv")"
              echo "Unauthenticated GET /    -> $CODE_ROOT (expected 404)"
              echo "Unauthenticated GET /adv -> $CODE_ADV (expected 404)"
              [[ "$CODE_ROOT" == "404" && "$CODE_ADV" == "404" ]]

              echo ""
              echo "==> Verifying TLS 1.3 + X25519MLKEM768 & Tang /adv response..."
              curl -v --tlsv1.3 --curves X25519MLKEM768 "$SERVICE_URL/$SECRET_PREFIX/adv"
            '';
          };
        in
        {
          packages =
            {
              inherit tang-server;
              default = tang-server;
            }
            // lib.optionalAttrs isLinux {
              inherit docker-image;
              container = docker-image;
            };

          apps =
            {
              default = {
                type = "app";
                program = lib.getExe tang-server;
              };
              tang-server = {
                type = "app";
                program = lib.getExe tang-server;
              };
              keygen = {
                type = "app";
                program = lib.getExe keygenApp;
              };
              tofu = {
                type = "app";
                program = lib.getExe tofuApp;
              };
              seed-secrets = {
                type = "app";
                program = lib.getExe seedSecretsApp;
              };
              verify = {
                type = "app";
                program = lib.getExe verifyApp;
              };
            }
            // lib.optionalAttrs isLinux {
              push-image = {
                type = "app";
                program = lib.getExe pushImageApp;
              };
              deploy = {
                type = "app";
                program = lib.getExe deployApp;
              };
            };

          devShells.default = pkgs.mkShell {
            packages = [
              pkgs.go
              tofuPkg
              pkgs.skopeo
              pkgs.google-cloud-sdk
              pkgs.curl
              pkgs.openssl
              pkgs.jose
            ]
            ++ lib.optionals isLinux [
              pkgs.clevis
            ];
          };
        };

      perSystem = forAllSystems mkOutputsForSystem;
    in
    {
      nixosModules = {
        zfs-clevis-tang = import ./nix/modules/zfs-clevis-tang.nix;
        default = self.nixosModules.zfs-clevis-tang;
      };

      packages = forAllSystems (system: perSystem.${system}.packages);
      apps = forAllSystems (system: perSystem.${system}.apps);
      devShells = forAllSystems (system: perSystem.${system}.devShells);
    };
}
