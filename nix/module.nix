# NixOS module for ASH. `flake.nix` passes the flake as `self`.
#
#   programs.ash.enable = true;          # the client and admin tool (`ash`)
#   services.ash.server = {              # authd, ashd, ash-priv (and ash-notify)
#     enable = true;
#     serverNames = [ "shell.example.com" ];
#   };
#
# The units are what `<daemon> install` would write, declared instead: nothing
# here needs `install` (it writes to /etc/systemd, which NixOS owns).
self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    mkMerge
    types
    ;
  cfg = config.services.ash.server;
  client = config.programs.ash;
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};

  bin = "${cfg.package}/bin";
  toml = pkgs.formats.toml { };

  ashdConfig = toml.generate "ashd-config.toml" {
    session_server = {
      bind_address = cfg.ashd.bindAddress;
      port = cfg.ashd.port;
      max_connections = cfg.ashd.maxConnections;
      tls_cert_path = "/etc/ash/server.crt";
      tls_key_path = "/etc/ash/server.key";
      ca_cert_path = "/etc/ash/root.crt";
    };
    backends = {
      authd_socket = "/run/ash-auth/authd.sock";
      priv_socket = "/run/ash-priv/priv.sock";
    };
    logging = {
      level = "info";
      audit_log = "/var/log/ash/audit.jsonl";
    };
  };

  notifyConfig = toml.generate "ash-notify-config.toml" cfg.notify.settings;

  hardening = {
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectControlGroups = true;
    RestrictNamespaces = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    RestrictAddressFamilies = [
      "AF_INET"
      "AF_INET6"
      "AF_UNIX"
    ];
    SystemCallFilter = [
      "@system-service"
      "~@privileged @resources"
    ];
    SystemCallErrorNumber = "EPERM";
    CapabilityBoundingSet = "";
    UMask = "0077";
  };

  auditKey = name: "/etc/credstore/${name}.audit-key";
  keyNames = [
    "ash-authd"
    "ashd"
    "ash-priv"
  ]
  ++ lib.optional cfg.notify.enable "ash-notify";
in
{
  options.programs.ash = {
    enable = mkEnableOption "the ASH client and admin tool (`ash enrol`, `ash connect`, `ash admin`)";
    package = mkOption {
      type = types.package;
      default = packages.ash;
      defaultText = lib.literalExpression "ash.packages.\${system}.ash";
      description = "The package that provides `ash`.";
    };
  };

  options.services.ash.server = {
    enable = mkEnableOption "the ASH server (authd, ashd and ash-priv)";

    package = mkOption {
      type = types.package;
      default = packages.ash-server;
      defaultText = lib.literalExpression "ash.packages.\${system}.ash-server";
      description = "The package that provides `ash-authd`, `ashd`, `ash-priv` and `ash-notify`.";
    };

    serverNames = mkOption {
      type = types.nonEmptyListOf types.str;
      example = [ "shell.example.com" ];
      description = ''
        DNS names or IP addresses clients reach this server by. They go into
        the TLS certificates; the first start creates the CAs, the
        certificates and the first administrator from them.
      '';
    };

    adminHandle = mkOption {
      type = types.str;
      default = "admin";
      description = "Handle of the first administrator, created on first start.";
    };

    authd = {
      listen = mkOption {
        type = types.str;
        default = "0.0.0.0:2223";
        description = "Where authd takes enrolment and administration over TLS.";
      };
      publicAddress = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "auth.example.com:2223";
        description = "`host:port` clients reach authd at. Needed to deliver invites.";
      };
    };

    ashd = {
      bindAddress = mkOption {
        type = types.str;
        default = "0.0.0.0";
      };
      port = mkOption {
        type = types.port;
        default = 2222;
      };
      maxConnections = mkOption {
        type = types.ints.positive;
        default = 100;
      };
      publicAddress = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "shell.example.com:2222";
        description = "`host:port` clients reach ashd at, for the invites.";
      };
    };

    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = "Open the ports of authd (2223) and ashd (2222).";
    };

    roles = mkOption {
      type = types.attrsOf (types.either types.path types.lines);
      default = { };
      example = lib.literalExpression ''{ read-only = ./read-only.toml; }'';
      description = ''
        Role definitions, written to `/etc/ash/roles/<name>.toml` (a path, or
        the text). Roles can also be added with `ash admin role-add`.
      '';
    };

    notify = {
      enable = mkEnableOption "ash-notify, which delivers invites (ntfy, Slack, Discord, email)";
      settings = mkOption {
        type = toml.type;
        default = { };
        example = {
          ntfy.server = "https://ntfy.example.org";
        };
        description = ''
          Contents of `/etc/ash-notify/config.toml`. A provider is on by
          having a table. Secrets are credential names, never values: add the
          files with `systemd.services.ash-notify.serviceConfig.LoadCredential`.
        '';
      };
    };
  };

  config = mkMerge [
    (mkIf client.enable {
      environment.systemPackages = [ client.package ];
    })

    (mkIf cfg.enable {
      assertions = [
        {
          assertion = pkgs.stdenv.hostPlatform.isLinux;
          message = "The ASH server runs on Linux only.";
        }
      ];

      environment.systemPackages = [ cfg.package ];

      users.groups = {
        ash = { };
        ash-auth = { };
      }
      // lib.optionalAttrs cfg.notify.enable { ash-notify = { }; };
      users.users = {
        ash = {
          isSystemUser = true;
          group = "ash";
        };
        ash-auth = {
          isSystemUser = true;
          group = "ash-auth";
        };
      }
      // lib.optionalAttrs cfg.notify.enable {
        ash-notify = {
          isSystemUser = true;
          group = "ash-notify";
        };
      };

      networking.firewall.allowedTCPPorts = mkIf cfg.openFirewall [
        cfg.ashd.port
        (lib.toInt (lib.last (lib.splitString ":" cfg.authd.listen)))
      ];

      environment.etc = {
        "ash/config.toml".source = ashdConfig;
      }
      // lib.mapAttrs' (
        name: role:
        lib.nameValuePair "ash/roles/${name}.toml" (
          if lib.isPath role || lib.isDerivation role then { source = role; } else { text = role; }
        )
      ) cfg.roles
      // lib.optionalAttrs cfg.notify.enable {
        "ash-notify/config.toml".source = notifyConfig;
      };

      systemd.tmpfiles.rules = [
        # where ash-priv keeps role definitions (`ash admin role-add` writes here)
        "d /etc/ash/roles 0755 root root -"
      ];

      systemd.services = {
        # The audit logs are hash chains keyed per daemon. The key is root's,
        # the daemon gets a copy (`LoadCredential`), and an existing key is
        # never replaced: losing it loses the ability to verify the log.
        ash-audit-keys = {
          description = "ASH audit log keys";
          wantedBy = [ "multi-user.target" ];
          before = map (name: "${name}.service") keyNames;
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = ''
            umask 077
            mkdir -p /etc/credstore
            for name in ${lib.concatStringsSep " " keyNames}; do
              key=/etc/credstore/$name.audit-key
              if [ ! -e "$key" ]; then
                head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$key"
                chmod 0400 "$key"
              fi
            done
          '';
        };

        ash-authd = {
          description = "ASH Auth Daemon";
          documentation = [ "https://github.com/nyanzebra/ash" ];
          wantedBy = [ "multi-user.target" ];
          after = [
            "network.target"
            "ash-audit-keys.service"
          ];
          requires = [ "ash-audit-keys.service" ];
          wants = lib.optional cfg.notify.enable "ash-notify.service";
          serviceConfig = hardening // {
            ExecStartPre = pkgs.writeShellScript "ash-authd-bootstrap" ''
              # First start: the CAs, the TLS certificate and the first admin
              # (credentials in /etc/ash-auth/admin, copy them to the admin machine).
              if [ ! -e /var/lib/ash-auth/state.redb ]; then
                ${bin}/ash-authd bootstrap \
                  ${lib.concatMapStringsSep " " (n: "--server-name ${lib.escapeShellArg n}") cfg.serverNames} \
                  --admin-handle ${lib.escapeShellArg cfg.adminHandle}
              fi
            '';
            ExecStart = lib.concatStringsSep " " (
              [
                "${bin}/ash-authd"
                "start"
                "--listen"
                cfg.authd.listen
              ]
              ++ lib.optionals (cfg.authd.publicAddress != null) [
                "--public-authd"
                cfg.authd.publicAddress
              ]
              ++ lib.optionals (cfg.ashd.publicAddress != null) [
                "--public-ashd"
                cfg.ashd.publicAddress
              ]
            );
            User = "ash-auth";
            Group = "ash-auth";
            LoadCredential = "audit-key:${auditKey "ash-authd"}";
            RuntimeDirectory = "ash-auth";
            RuntimeDirectoryMode = "0750";
            StateDirectory = "ash-auth";
            StateDirectoryMode = "0700";
            ConfigurationDirectory = "ash-auth";
            ConfigurationDirectoryMode = "0755";
            ReadWritePaths = [ "/etc/ash-auth" ];
            LogsDirectory = "ash-auth";
            LogsDirectoryMode = "0750";
            Restart = "on-failure";
            RestartSec = "5s";
            LimitNOFILE = 65536;
            TasksMax = 512;
          };
        };

        ash-priv = {
          description = "ASH privileged helper";
          documentation = [ "https://github.com/nyanzebra/ash" ];
          wantedBy = [ "multi-user.target" ];
          after = [
            "network.target"
            "ash-audit-keys.service"
          ];
          requires = [ "ash-audit-keys.service" ];
          # useradd, setfacl and friends
          path = [
            pkgs.shadow
            pkgs.acl
          ];
          # The one unit that runs as root; see `auth/daemon.toml`'s siblings
          # (`ash-priv/daemon.toml`) for why it has no seccomp filter.
          serviceConfig = {
            # The shells' homes live apart from ashd's state: /var/lib/ash is
            # ashd's, mode 0750, and a session user could not reach its home.
            ExecStart = "${bin}/ash-priv start --home-base /var/lib/ash-homes";
            User = "root";
            LoadCredential = "audit-key:${auditKey "ash-priv"}";
            RuntimeDirectory = "ash-priv";
            RuntimeDirectoryMode = "0755";
            StateDirectory = "ash-homes";
            StateDirectoryMode = "0755";
            LogsDirectory = "ash-priv";
            LogsDirectoryMode = "0750";
            Restart = "on-failure";
            RestartSec = "5s";
            KillMode = "control-group";
            CapabilityBoundingSet = [
              "CAP_SYS_ADMIN"
              "CAP_BPF"
              "CAP_PERFMON"
              "CAP_SYS_RESOURCE"
              "CAP_SETUID"
              "CAP_SETGID"
              "CAP_SETPCAP"
              "CAP_CHOWN"
              "CAP_FOWNER"
              "CAP_DAC_OVERRIDE"
              "CAP_KILL"
              "CAP_AUDIT_WRITE"
            ];
            NoNewPrivileges = false;
            ProtectHome = true;
            PrivateTmp = true;
            ProtectKernelModules = true;
            ProtectKernelLogs = true;
            LockPersonality = true;
            LimitNOFILE = 65536;
            TasksMax = "infinity";
            Delegate = true;
          };
        };

        ashd = {
          description = "ASH session server";
          documentation = [ "https://github.com/nyanzebra/ash" ];
          wantedBy = [ "multi-user.target" ];
          after = [
            "network.target"
            "ash-priv.service"
            "ash-authd.service"
            "ash-audit-keys.service"
          ];
          wants = [
            "ash-priv.service"
            "ash-authd.service"
          ];
          requires = [ "ash-audit-keys.service" ];
          serviceConfig = hardening // {
            # `+`: as root, outside the sandbox, to chown the files to `ash`.
            # authd has bootstrapped by now (its unit is `Type=simple`).
            ExecStartPre = "+${pkgs.writeShellScript "ashd-server-cert" ''
              if [ ! -e /etc/ash/server.crt ]; then
                ${bin}/ash-authd issue-server-cert \
                  ${lib.concatMapStringsSep " " (n: "--server-name ${lib.escapeShellArg n}") cfg.serverNames} \
                  --owner ash
              fi
            ''}";
            ExecStart = "${bin}/ashd start --config /etc/ash/config.toml";
            User = "ash";
            Group = "ash";
            LoadCredential = "audit-key:${auditKey "ashd"}";
            SupplementaryGroups = [ "ash-auth" ];
            RuntimeDirectory = "ash";
            RuntimeDirectoryMode = "0755";
            StateDirectory = "ash";
            StateDirectoryMode = "0750";
            ReadWritePaths = [ "/etc/ash" ];
            LogsDirectory = "ash";
            LogsDirectoryMode = "0750";
            Restart = "on-failure";
            RestartSec = "5s";
            LimitNOFILE = 65536;
            TasksMax = 4096;
          };
        };
      }
      // lib.optionalAttrs cfg.notify.enable {
        ash-notify = {
          description = "ASH notifier";
          documentation = [ "https://github.com/nyanzebra/ash" ];
          wantedBy = [ "multi-user.target" ];
          after = [
            "network-online.target"
            "ash-audit-keys.service"
          ];
          wants = [ "network-online.target" ];
          requires = [ "ash-audit-keys.service" ];
          serviceConfig = hardening // {
            # It chowns its socket to authd's group, and `~@privileged` would
            # block chown(2). With no capabilities the rest is refused anyway.
            SystemCallFilter = [
              "@system-service"
              "~@resources"
            ];
            ExecStart = "${bin}/ash-notify start";
            User = "ash-notify";
            Group = "ash-notify";
            SupplementaryGroups = [ "ash-auth" ];
            LoadCredential = [ "audit-key:${auditKey "ash-notify"}" ];
            RuntimeDirectory = "ash-notify";
            RuntimeDirectoryMode = "0755";
            LogsDirectory = "ash-notify";
            LogsDirectoryMode = "0750";
            Restart = "on-failure";
            RestartSec = "5s";
            LimitNOFILE = 4096;
            TasksMax = 128;
          };
        };
      };
    })
  ];
}
