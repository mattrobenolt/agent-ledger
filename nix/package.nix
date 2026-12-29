{
  lib,
  age,
  openssh,
  python314Packages,
}:

python314Packages.buildPythonApplication {
  pname = "colophon";
  version = "0.1.0";
  pyproject = true;

  src = lib.cleanSourceWith {
    src = ../cli;
    filter =
      path: _type:
      let
        rel = lib.removePrefix (toString ../cli + "/") (toString path);
      in
      rel == "pyproject.toml" || rel == "README.md" || rel == "src" || lib.hasPrefix "src/" rel;
  };

  build-system = [
    python314Packages.uv-build
  ];

  dependencies = [
    python314Packages.click
    python314Packages.pydantic
    python314Packages.rich
  ];

  # pyrage is not in nixpkgs yet; wrap `age` + `openssh` into PATH instead.
  pythonRemoveDeps = [
    "pyrage"
  ];

  makeWrapperArgs = [
    "--prefix"
    "PATH"
    ":"
    (lib.makeBinPath [
      age
      openssh
    ])
  ];

  postInstall = ''
    $out/bin/colo install --bin-dir "$out/share/colophon/shims"
  '';

  doCheck = false;

  meta = {
    description = "Cryptographic provenance for AI-authored work (DSSE + in-toto v1)";
    homepage = "https://github.com/mattrobenolt/colophon";
    mainProgram = "colo";
  };
}
