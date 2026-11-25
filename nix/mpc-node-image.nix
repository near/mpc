{
  lib,
  dockerTools,
  mpc-node,
  bashInteractive,
  coreutils,
  gnused,
  python3Minimal,
}:

dockerTools.buildLayeredImage {
  name = "mpc-node";
  compressor = "none";

  contents = [
    mpc-node
    bashInteractive
    coreutils
    gnused
    python3Minimal
    dockerTools.caCertificates
    dockerTools.fakeNss
  ];

  extraCommands = ''
    mkdir -p app root
    # TODO(#2334): the image's default entrypoint runs the legacy CLI subcommand,
    # which writes its allowed image hashes to this hard-coded directory, and a Nix
    # image has none unless created here (the launcher configures its own path);
    # revisit once that subcommand is removed
    mkdir -m 1777 tmp
    ln -s ${lib.getExe mpc-node} app/mpc-node
    install -m 755 ${../deployment/start.sh} app/start.sh
    install -m 644 ${../deployment/localnet/genesis.json} app/localnet-genesis.json
    # A new data volume takes its permissions from this directory, and in a TEE the node does
    # not run as root
    mkdir -m 1777 data
  '';

  config = {
    Cmd = [ "/app/start.sh" ];
    WorkingDir = "/app";
    Env = [
      "PATH=/bin"
      "HOME=/root"
      "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
    ];
  };
}
