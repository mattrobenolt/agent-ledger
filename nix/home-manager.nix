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

    shims.enable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Symlink git and gh shims into $XDG_DATA_HOME/colophon/shims for agent integrations.";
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

    xdg.dataFile = lib.mkIf cfg.shims.enable {
      "colophon/shims/git".source = "${cfg.package}/share/colophon/shims/git";
      "colophon/shims/gh".source = "${cfg.package}/share/colophon/shims/gh";
    };
  };
}
