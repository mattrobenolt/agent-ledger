self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.colophon;
  tomlFormat = pkgs.formats.toml { };
in
{
  options.programs.colophon = {
    enable = lib.mkEnableOption "Colophon cryptographic provenance CLI";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.colophon;
      defaultText = lib.literalExpression "colophon.packages.\${pkgs.stdenv.hostPlatform.system}.colophon";
      description = "The colophon package to install.";
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      example = lib.literalExpression ''
        {
          public_meta = true;
          seal = true;
        }
      '';
      description = "Settings written to $XDG_CONFIG_HOME/colophon/config.toml.";
    };

    recipients = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "age1pq1..." ];
      description = "Public age or SSH recipient keys written to $XDG_CONFIG_HOME/colophon/recipients.";
    };

    shims = {
      enable = lib.mkEnableOption "Colophon git and gh shims";

      dir = lib.mkOption {
        type = lib.types.str;
        default = ".pi/agent/bin";
        description = "Directory relative to $HOME where git and gh shims are symlinked.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [ cfg.package ];

    xdg.configFile."colophon/config.toml" = lib.mkIf (cfg.settings != { }) {
      source = tomlFormat.generate "colophon-config.toml" cfg.settings;
    };

    xdg.configFile."colophon/recipients" = lib.mkIf (cfg.recipients != [ ]) {
      text = lib.concatStringsSep "\n" cfg.recipients + "\n";
    };

    home.file = lib.mkIf cfg.shims.enable {
      "${cfg.shims.dir}/git".source = "${cfg.package}/share/colophon/shims/git";
      "${cfg.shims.dir}/gh".source = "${cfg.package}/share/colophon/shims/gh";
    };
  };
}
