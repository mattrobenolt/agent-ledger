{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    mattware = {
      url = "github:mattrobenolt/nixpkgs";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{
      self,
      flake-parts,
      nixpkgs,
      mattware,
      ...
    }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      flake.overlays.default = final: _prev: {
        colophon = self.packages.${final.stdenv.hostPlatform.system}.colophon;
      };

      flake.homeManagerModules = {
        colophon = import ./nix/home-manager.nix self;
        default = self.homeManagerModules.colophon;
      };

      perSystem =
        { system, ... }:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ mattware.overlays.default ];
          };
          colophon = pkgs.callPackage ./nix/package.nix { };
        in
        {
          formatter = pkgs.nixfmt-tree;

          packages = {
            inherit colophon;
            default = colophon;
          };

          apps.default = {
            type = "app";
            program = "${colophon}/bin/colo";
          };

          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              actionlint
              fd
              just
              nodejs
              openssh
              oxfmt
              oxlint
              pinact
              python314
              ruff
              shellcheck
              shfmt
              sqlite
              ty
              uv
              wrangler
              zizmor
            ];

            env = {
              UV_PYTHON = "${pkgs.python314}/bin/python3";
              UV_PYTHON_DOWNLOADS = "never";
            };
          };
        };
    };
}
