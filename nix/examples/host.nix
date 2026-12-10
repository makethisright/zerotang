# Example NixOS client host configuration using ZeroTang for ZFS native encryption.
#
# Prerequisites on the target NixOS machine:
#   1. Create the ZFS encrypted dataset (passphrase or raw key):
#        zfs create -o encryption=aes-256-gcm -o keyformat=passphrase -o keylocation=prompt rpool/enc
#   2. Bind the ZFS key to your ZeroTang server and save outside /nix/store (0400 root):
#        sudo install -d -m 0700 /etc/zerotang
#        read -rs -p "ZFS passphrase: " ZFS_PASS && echo
#        printf '%s' "$ZFS_PASS" \
#          | clevis encrypt tang '{"url":"https://zerotang-xxxxx-ew.a.run.app/<SECRET_PREFIX>"}' \
#          | sudo tee /etc/zerotang/rpool-enc.jwe >/dev/null
#        unset ZFS_PASS
#        sudo chmod 0400 /etc/zerotang/rpool-enc.jwe
#   3. Verify decryption before rebooting:
#        sudo clevis decrypt < /etc/zerotang/rpool-enc.jwe >/dev/null && echo "OK"
#   4. Rebuild NixOS (`sudo nixos-rebuild switch`).
{
  inputs,
  ...
}:
{
  imports = [
    inputs.zerotang.nixosModules.zfs-clevis-tang
  ];

  # Standard NixOS ZFS + systemd-boot setup (systemd-boot supports append-initrd-secrets).
  # Note: On NixOS <= 25.11, also set `boot.initrd.systemd.enable = true;`.
  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;
  boot.supportedFilesystems = [ "zfs" ];
  networking.hostId = "8425e349"; # Replace with your unique 8-hex-char hostId

  fileSystems."/" = {
    device = "rpool/enc/root";
    fsType = "zfs";
  };

  fileSystems."/nix" = {
    device = "rpool/enc/nix";
    fsType = "zfs";
  };

  boot.initrd.zerotang = {
    enable = true;

    # Quoted runtime path outside /nix/store so the JWE (and its secret URL prefix)
    # is appended directly to initrd at switch time instead of copied to /nix/store.
    datasets."rpool/enc".secretFile = "/etc/zerotang/rpool-enc.jwe";

    network = {
      enable = true;
      autoDhcp = true;
      # Add your NIC driver from `lspci -k` (e.g., igc, r8169, e1000e, virtio_net):
      kernelModules = [ "virtio_net" ];
    };

    curl = {
      tls13Only = true;
      # Optional: uncomment to strictly require X25519MLKEM768 (fails closed if not negotiated).
      # curves = "X25519MLKEM768";
      retries = 5;
      retryDelay = 2;
    };
  };
}
