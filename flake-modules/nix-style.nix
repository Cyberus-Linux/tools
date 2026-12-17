# Nix style checks, exposed as `checks.<system>.pre-commit`.
{ inputs, ... }:
{
  imports = [
    inputs.git-hooks.flakeModule
  ];

  perSystem = {
    pre-commit.settings.hooks = {
      nixfmt.enable = true;
      deadnix.enable = true;
      statix.enable = true;
    };
  };
}
