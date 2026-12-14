{
  description = "Share a local directory with remote peers in userspace";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forEachSystem = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forEachSystem (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "lofuse";
            version = (nixpkgs.lib.importTOML ./Cargo.toml).package.version;
            src = self;
            cargoLock.lockFile = ./Cargo.lock;
            nativeBuildInputs = [ pkgs.installShellFiles ];
            postInstall = "installManPage man/lofuse.1";
            meta = {
              description = "Share a local directory with remote peers in userspace";
              homepage = "https://github.com/bacv/lofuse";
              license = nixpkgs.lib.licenses.mit;
              mainProgram = "lofuse";
            };
          };
        }
      );
    };
}
