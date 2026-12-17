# A bare `nix run` should not pick a tool. Tell users to name one instead.
{
  perSystem =
    {
      config,
      lib,
      pkgs,
      ...
    }:
    {
      apps.default = {
        type = "app";
        program = lib.getExe (
          pkgs.writeShellScriptBin "choose-a-tool" ''
            echo "This repository has several tools. Run one of them by name:" >&2
            ${lib.concatMapStringsSep "\n" (name: "echo '  nix run github:cyberus-linux/tools#${name}' >&2") (
              lib.attrNames config.packages
            )}
            exit 1
          ''
        );
        meta.description = "Explain how to run a specific tool";
      };
    };
}
