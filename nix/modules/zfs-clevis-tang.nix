# NixOS module for unattended ZFS native encryption unlocking via stock clevis-pin-tang
# over hybrid post-quantum TLS 1.3 (X25519MLKEM768).
#
# Architectural guarantee:
#   - Zero initramfs bloat: uses ONLY stock NixOS boot.initrd.clevis (clevis-pin-tang,
#     curl, jose, CA bundle, glibc DNS resolver) — no custom Go binaries, no WireGuard/
#     Rosenpass daemons, and no custom Clevis pins in stage-1 initrd.
#   - Automatically falls back to interactive ZFS passphrase entry if Tang is unreachable.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.boot.initrd.zerotang;

  datasetToPool = ds: lib.elemAt (lib.splitString "/" ds) 0;
  pools = lib.unique (map datasetToPool (lib.attrNames cfg.datasets));

  caBundle =
    if cfg.extraCACertificates == [ ] then
      "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
    else
      pkgs.runCommand "zerotang-ca-bundle.crt" { } ''
        cat ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt > $out
        ${lib.concatMapStringsSep "\n" (cert: ''
          printf '\n' >> $out
          cat ${lib.escapeShellArg (toString cert)} >> $out
        '') cfg.extraCACertificates}
      '';

  curlrcLines =
    lib.optional cfg.curl.tls13Only "tlsv1.3"
    ++ lib.optional (cfg.curl.curves != null) "curves = ${cfg.curl.curves}"
    ++ [
      "connect-timeout = ${toString cfg.curl.connectTimeout}"
      "max-time = ${toString cfg.curl.maxTime}"
      "retry = ${toString cfg.curl.retries}"
      "retry-delay = ${toString cfg.curl.retryDelay}"
    ]
    ++ lib.optional cfg.curl.retryAllErrors "retry-all-errors";

  curlrcText = lib.concatStringsSep "\n" curlrcLines + "\n";

  storeSecretDatasets = lib.attrNames (
    lib.filterAttrs (
      _: ds:
      builtins.isPath ds.secretFile
      || lib.hasPrefix builtins.storeDir (toString ds.secretFile)
    ) cfg.datasets
  );
in
{
  options.boot.initrd.zerotang = {
    enable = lib.mkEnableOption "unattended ZFS native encryption unlocking via ZeroTang (stock clevis-pin-tang over HTTPS TLS 1.3)";

    datasets = lib.mkOption {
      default = { };
      description = ''
        ZFS encryption-root datasets to unlock in stage-1 initrd using Clevis Tang JWE files.
        Attribute names must match the ZFS dataset name (for example `"rpool"` or `"rpool/enc"`).
      '';
      example = lib.literalExpression ''
        {
          "rpool/enc".secretFile = "/etc/zerotang/rpool-enc.jwe";
        }
      '';
      type = lib.types.attrsOf (
        lib.types.submodule {
          options.secretFile = lib.mkOption {
            type = lib.types.path;
            description = ''
              Absolute path to the Clevis Tang JWE file for this ZFS dataset.

              SECURITY: Pass a quoted runtime path outside `/nix/store` (for example
              `"/etc/zerotang/rpool.jwe"` with mode `0400` owned by root). Passing an
              unquoted Nix path literal like `./rpool.jwe` copies the JWE — including the
              secret Tang URL prefix in its cleartext header — into the world-readable
              Nix store.
            '';
          };
        }
      );
    };

    allowNixStoreSecrets = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Allow `secretFile` paths inside `/nix/store`. Keep `false` (default) when using
        ZeroTang's `TANG_SECRET_PREFIX` path gating so the JWE header is not exposed to
        local unprivileged users via the Nix store.
      '';
    };

    extraCACertificates = lib.mkOption {
      type = lib.types.listOf lib.types.path;
      default = [ ];
      description = ''
        Additional PEM CA certificates to append to `pkgs.cacert` in stage-1 initrd.
        Not required for Cloud Run (Google Trust Services) or Let's Encrypt; useful for
        Option B deployments using a private PKI.
      '';
    };

    installClientTools = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Install `clevis` and `jose` into `environment.systemPackages` for binding and
        re-keying ZFS datasets from the running system.
      '';
    };

    curl = {
      tls13Only = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Require TLS 1.3 (`--tlsv1.3`) in initrd `curl` to prevent protocol downgrade
          and preserve hybrid post-quantum `X25519MLKEM768` negotiation.
        '';
      };

      curves = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "X25519MLKEM768";
        description = ''
          Optional OpenSSL TLS key-exchange group list passed to `curl`'s `curves` option.
          Leave `null` (default) to let OpenSSL 3.5+ negotiate `X25519MLKEM768` by default,
          or set to `"X25519MLKEM768"` to strictly require hybrid post-quantum key exchange.
        '';
      };

      connectTimeout = lib.mkOption {
        type = lib.types.ints.positive;
        default = 10;
        description = "Per-attempt TCP/TLS connect timeout in seconds for initrd Tang requests.";
      };

      maxTime = lib.mkOption {
        type = lib.types.ints.positive;
        default = 20;
        description = "Per-attempt total timeout in seconds for initrd Tang requests.";
      };

      retries = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 5;
        description = ''
          Number of retries for initrd Tang HTTP requests. Helps absorb Cloud Run
          scale-to-zero cold starts and early-boot DHCP/DNS settling.
        '';
      };

      retryDelay = lib.mkOption {
        type = lib.types.ints.positive;
        default = 2;
        description = "Delay in seconds between initrd Tang retry attempts.";
      };

      retryAllErrors = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Retry transient DNS, TLS, and HTTP errors during early boot.";
      };
    };

    network = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Enable systemd-networkd + systemd-resolved in stage-1 initrd so `clevis-pin-tang`
          can resolve and reach the HTTPS Tang server before mounting root.
        '';
      };

      autoDhcp = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Automatically configure DHCPv4/DHCPv6 in initrd for interfaces matching
          `dhcpInterfaces`. Set to `false` if you define custom static or VLAN
          `boot.initrd.systemd.network.networks` units directly.
        '';
      };

      dhcpInterfaces = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "en*"
          "eth*"
        ];
        description = "Interface name patterns matched by the default initrd DHCP unit.";
      };

      flushBeforeStage2 = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Flush initrd network interface configuration before handing off to stage 2.";
      };

      kernelModules = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [
          "igc"
          "r8169"
          "virtio_net"
        ];
        description = "NIC kernel modules to include in `boot.initrd.availableKernelModules`.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.datasets != { };
        message = "boot.initrd.zerotang.enable is true, but boot.initrd.zerotang.datasets is empty.";
      }
      {
        assertion = cfg.allowNixStoreSecrets || storeSecretDatasets == [ ];
        message = ''
          boot.initrd.zerotang.datasets (${lib.concatStringsSep ", " storeSecretDatasets}) uses a secretFile inside ${builtins.storeDir}.
          Clevis Tang JWE files store the Tang URL (including TANG_SECRET_PREFIX) in a cleartext header.
          Store the JWE outside the Nix store with mode 0400 (for example, secretFile = "/etc/zerotang/rpool.jwe")
          or set boot.initrd.zerotang.allowNixStoreSecrets = true to override.
        '';
      }
    ];

    warnings = lib.optional (!config.boot.loader.supportsInitrdSecrets) ''
      boot.loader.supportsInitrdSecrets is false; NixOS will embed boot.initrd.secrets directly
      into the initrd image in the Nix store instead of appending them at install time.
    '';

    boot.initrd = {
      supportedFilesystems.zfs = true;

      availableKernelModules = cfg.network.kernelModules;

      network = lib.mkIf cfg.network.enable {
        enable = lib.mkDefault true;
        flushBeforeStage2 = lib.mkDefault cfg.network.flushBeforeStage2;
      };

      services.resolved.enable = lib.mkIf cfg.network.enable (lib.mkDefault true);

      clevis = {
        enable = true;
        useTang = true;
        devices = lib.mapAttrs (_: ds: {
          inherit (ds) secretFile;
        }) cfg.datasets;
      };

      systemd = {
        network = lib.mkIf cfg.network.enable {
          enable = lib.mkDefault true;
          networks = lib.mkIf cfg.network.autoDhcp {
            "10-zerotang-dhcp" = {
              matchConfig.Name = lib.concatStringsSep " " cfg.network.dhcpInterfaces;
              networkConfig.DHCP = "yes";
              linkConfig.RequiredForOnline = "routable";
            };
          };
        };

        # Stage-1 HTTPS trust store, curl TLS 1.3/retry policy, and glibc DNS resolution.
        contents = {
          "/etc/ssl/certs/ca-certificates.crt".source = caBundle;
          "/etc/ssl/certs/ca-bundle.crt".source = caBundle;
          "/etc/clevis/.curlrc".text = curlrcText;
          "/etc/nsswitch.conf".text = lib.mkDefault "hosts: files dns\n";
        };

        # NixOS systemd initrd only ships libnss_files.so.2 by default; add libnss_dns.so.2
        # so curl can resolve external HTTPS Tang hostnames (e.g., *.run.app) in stage 1.
        storePaths =
          [ caBundle ]
          ++ lib.optional (pkgs.stdenv.hostPlatform.libc == "glibc") "${pkgs.glibc}/lib/libnss_dns.so.2";

        # Wire CA bundle, curlrc, and explicit service ordering on every ZFS pool import
        # unit so secrets and DNS are guaranteed ready before `clevis decrypt` runs.
        services = lib.genAttrs (map (pool: "zfs-import-${pool}") pools) (_: {
          after =
            [
              "initrd-nixos-copy-secrets.service"
              "nss-lookup.target"
            ]
            ++ lib.optional config.boot.initrd.services.resolved.enable "systemd-resolved.service";
          wants =
            [
              "initrd-nixos-copy-secrets.service"
              "nss-lookup.target"
            ]
            ++ lib.optional config.boot.initrd.services.resolved.enable "systemd-resolved.service";
          environment = {
            CURL_CA_BUNDLE = "/etc/ssl/certs/ca-bundle.crt";
            SSL_CERT_FILE = "/etc/ssl/certs/ca-bundle.crt";
            CURL_HOME = "/etc/clevis";
          };
        });
      };
    };

    environment.systemPackages = lib.mkIf cfg.installClientTools [
      pkgs.clevis
      pkgs.jose
    ];
  };
}
