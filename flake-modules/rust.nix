# The Rust workspace in rust/: packages, rustfmt and clippy.
{
  perSystem =
    { config, pkgs, ... }:
    {
      packages.vex-to-dtrack = pkgs.rustPlatform.buildRustPackage {
        pname = "vex-to-dtrack";
        version = "0.1.0";

        src = ../rust;
        cargoLock.lockFile = ../rust/Cargo.lock;

        # nixpkgs makes aws-lc-sys (used by reqwest for TLS) link against the system AWS-LC.
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = [ pkgs.aws-lc ];

        cargoBuildFlags = [
          "--package"
          "vex-to-dtrack"
        ];
        cargoTestFlags = [
          "--package"
          "vex-to-dtrack"
        ];

        meta.mainProgram = "vex-to-dtrack";
      };

      # Clippy needs the crate dependencies, which the pre-commit check can't fetch. Reuse
      # the vendored dependencies of a package instead.
      checks.clippy = config.packages.vex-to-dtrack.overrideAttrs (old: {
        pname = "rust-clippy";
        nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
        buildPhase = ''
          runHook preBuild
          cargo clippy --workspace --all-targets --offline -- -D warnings
          runHook postBuild
        '';
        doCheck = false;
        installPhase = "touch $out";
      });

      pre-commit.settings = {
        settings.rust.cargoManifestPath = "rust/Cargo.toml";
        hooks.rustfmt.enable = true;
      };
    };
}
