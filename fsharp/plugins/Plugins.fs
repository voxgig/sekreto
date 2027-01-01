namespace Voxgig.Sekreto.Plugins

open Voxgig.Plugin

/// Every plugin at once.
module Plugins =

    /// For a chain that is only known when the program runs. Another program
    /// names the plugins it uses.
    let all: Definition list =
        [ Hashicorp.plugin
          Boru.plugin
          Aws.awssecrets
          Aws.awsparams
          Gcpsecrets.plugin
          Azuresecrets.plugin
          Onepassword.plugin
          Doppler.plugin
          Infisical.plugin
          Secretspec.plugin
          MiniVault.plugin ]
