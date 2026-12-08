# @summary Sets up sshd_config and adds an iptables rule if iptables is being used.
#
# ``sshd`` configuration variables can be set using Augeas outside of this
# class with no adverse effects.
#
# Where settings are written:
#
# * EL8: ``/etc/ssh/sshd_config``.
# * EL9+: ``/etc/ssh/sshd_config.d/00-simp.conf`` (root:root 0600), created
#   only once a setting is written to it.  The vendor ``sshd_config``
#   ``Include``s ``sshd_config.d/*.conf`` at the top of the file and sshd uses
#   the first value it reads, so every drop-in (``50-redhat.conf``,
#   ``25-permitrootlogin.conf``, Anaconda's ``01-permitrootlogin.conf``)
#   overrides what is written to ``sshd_config``.  ``00-simp.conf`` sorts
#   before all of them.
# * Also on EL9+, two groups stay in ``/etc/ssh/sshd_config``:
#   * Keywords sshd accumulates across files: ``AcceptEnv``,
#     ``AllowGroups``, ``AllowUsers``, ``DenyGroups``, ``DenyUsers``,
#     ``ListenAddress`` and ``Port``.  No vendor drop-in sets them, so they
#     take effect there.
#   * ``Ciphers``, ``MACs`` and ``KexAlgorithms``, which stay under the
#     system crypto policy's vendor drop-in.  To change which algorithms sshd
#     offers on EL9+, create a crypto sub-policy rather than setting these
#     parameters.
#
# ``/etc/ssh/sshd_config`` itself is not edited to make way for the drop-in:
# lines earlier releases wrote there stay in place and are overridden by
# ``00-simp.conf``.  ``$custom_entries`` and ``Subsystem`` are still written
# to ``sshd_config``; use ``$sshd_config_entries`` with ``target`` to place an
# entry elsewhere.
#
#### SSH Parameters ####
#
# @param acceptenv
#   Specifies what environment variables sent by the client will be copied into
#   the sessions environment.
#
# @param allowgroups
#   A list of group name patterns. If specified, login is allowed only for
#   users whose primary or supplementary group list matches one of the
#   patterns.
#
# @param allowusers
#   A list of user name patterns. If specified, login is allowed only for users
#   whose name matches one of the patterns.
#
# @param manage_authorizedkeysfile
#   This will allow users to opt out of puppet managing their ssh authorized 
#   keys file. If set to false, authorizedkeysfile will be ignored.
#
# @param authorizedkeysfile
#   This is set to a non-standard location to provide for increased control
#   over who can log in as a given user.
#
# @param authorizedkeyscommand
#   Specifies a program to be used for lookup of the user's public keys.
#
# @param authorizedkeyscommanduser
#   Specifies the user under whose account the AuthorizedKeysCommand is run.
#
# @param banner
#   The contents of the specified file are sent to the remote user before
#   authentication is allowed.
#
# @param challengeresponseauthentication
#   Specifies whether challenge-response authentication is allowed.
#
#   * Enabling `$oath` forces this on.  On EL9+ that is done by
#     ``00-simp-kbdinteractive.conf``, which sorts before ``00-simp.conf`` and
#     is removed when OATH is disabled, so ``00-simp.conf`` only ever holds
#     the value set here.
#
# @param ciphers
#   Specifies the ciphers allowed for protocol version 2.  When unset, no
#   `Ciphers` line is managed.  The `simp:defaults` profile supplies a strong,
#   FIPS-aware set.
#
#   * On EL9+ the line is written to ``/etc/ssh/sshd_config``, where the
#     system crypto policy's vendor drop-in overrides it.  To choose which
#     algorithms sshd uses there, create a crypto sub-policy instead.
#
# @param clientalivecountmax
#   @see man page for sshd_config
#
# @param clientaliveinterval
#   @see man page for sshd_config
#
# @param compression
#   Specifies whether compression is allowed, or delayed until the user has
#   authenticated successfully.
#
# @param denygroups
#   A list of group name patterns.  If specified, login is disallowed for users
#   whose primary or supplementary group list matches one of the patterns.
#
# @param denyusers
#   A list of user name patterns.  If specified, login is disallowed for users
#   whose name matches one of the patterns.
#
# @param gssapiauthentication
#   Specifies whether user authentication based on GSSAPI is allowed.
#
#   * When unset, no `GSSAPIAuthentication` entry is managed.  This module no
#     longer auto-enables GSSAPI on IPA-joined hosts, and the `simp:defaults`
#     profile deliberately leaves this unmanaged so enabling it cannot break
#     Kerberos SSO — IPA sites should set this to `true` explicitly.
#
# @param hostbasedauthentication
#   @see man page for sshd_config
#
# @param ignorerhosts
#   @see man page for sshd_config
#
# @param ignoreuserknownhosts
#   @see man page for sshd_config
#
# @param kerberosauthentication
#   @see man page for sshd_config
#
# @param kex_algorithms
#   Specifies the key exchange algorithms accepted.  When unset, no
#   `KexAlgorithms` line is managed.  The `simp:defaults` profile supplies a
#   FIPS-aware set.
#
#   * On EL9+ the line is written to ``/etc/ssh/sshd_config``, where the
#     system crypto policy's vendor drop-in overrides it.  To choose which
#     algorithms sshd uses there, create a crypto sub-policy instead.
#
# @param listenaddress
#   Specifies the local addresses sshd should listen on.
#
# @param logingracetime
#   The max number of seconds the server will wait for a successful login
#   before disconnecting. If the value is 0, there is no limit.
#
# @param ssh_loglevel
#   Specifies the verbosity level that is used when logging messages from sshd.
#
# @param macs
#   Specifies the available MAC algorithms. When unset, no `MACs` line is
#   managed.  The `simp:defaults` profile supplies a strong, FIPS-aware set.
#
#   * On EL9+ the line is written to ``/etc/ssh/sshd_config``, where the
#     system crypto policy's vendor drop-in overrides it.  To choose which
#     algorithms sshd uses there, create a crypto sub-policy instead.
#
# @param maxauthtries
#   Specifies the maximum number of authentication attempts permitted per
#   connection.
#
# @param passwordauthentication
#   Specifies whether password authentication is allowed on the sshd server.
#
#   * When unset, no `PasswordAuthentication` entry is managed — unless
#     `$oath` is set: enabling OATH forces this to `no`, and *explicitly*
#     setting `oath: false` forces it back on (defaulting to `yes`) so that
#     switching to and from OATH cannot lock you out of your system.
#
# @param permitemptypasswords
#   When password authentication is allowed, it specifies whether the server
#   allows login to accounts with empty password strings.
#
# @param permitrootlogin
#   Specifies whether root can log in using SSH.
#
# @param permituserenvironment
#   @see man page for sshd_config
#
# @param port
#   Specifies the port number SSHD listens on.
#
# @param printlastlog
#   Specifies whether SSHD should print the date and time of the last user
#   login when a user logs in interactively.
#
# @param protocol
#   @see man page for sshd_config
#
# @param rhostsrsaauthentication
#   This sshd option has been completely removed in openssh 7.4 and
#   will cause an error message to be logged, when present.  On systems
#   using openssh 7.4 or later, only set this value if you need
#   `RhostsRSAAuthentication` to be in the sshd configuration file to
#   satisfy an outdated, STIG check.
#
# @param strictmodes
#   @see man page for sshd_config
#
# @param subsystem
#   Configures an external subsystem for file transfers.
#
# @param syslogfacility
#   Gives the facility code that is used when logging messages.
#
# @param usepam
#   Enables the Pluggable Authentication Module interface.
#
# @param manage_pam_sshd
#   Flag indicating whether or not to manage the pam stack for sshd. This is
#   required for the oath option to work properly.
#
#   * Managed independently of `$usepam`, which only controls the `UsePAM`
#     entry in `sshd_config`.
#
# @param oath
#   **EXPERIMENTAL FEATURE**
#   Configures ssh to use pam_oath TOTP in the sshd pam stack.
#   Also configures sshd_config to use required settings.
#
#   * When unset, OATH is not configured and nothing is forced.  Set `true`
#     to enable (forces `UsePAM` and `ChallengeResponseAuthentication` on and
#     `PasswordAuthentication` off); set `false` explicitly when disabling a
#     previously enabled OATH setup so password authentication is restored
#     (see `$passwordauthentication`).
#
# @param oath_window
#   Sets the TOTP window (Defined in RFC 6238 section 5.2)
#
# @param useprivilegeseparation
#   Specifies whether sshd separates privileges by creating an unprivileged
#   child process to deal with incoming network traffic.
#
#   This option has no effect on OpenSSH >= 7.5.0 due to being deprecated.
#
# @param x11forwarding
#   Specifies whether X11 forwarding is permitted.
#
#### Custom Parameters ####
#
# @param custom_entries
#   A Hash of key/value pairs that will be added as ``sshd_config`` resources
#   without any validation.
#
#   * NOTE: Due to complexity, ``Match`` entries are not supported and will
#     need to be added using ``sshd_config_match`` resources as described in
#     ``augeasproviders_ssh``
#
#   @example Set AuthorizedPrincipalsCommand
#     ---
#     ssh::server::conf::custom_entries:
#       AuthorizedPrincipalsCommand: '/usr/local/bin/my_auth_command'
#
# @param sshd_config_entries
#   A Hash of additional ``sshd_config`` entries, each declared as an
#   ``ssh::server::sshd_config_entry``.  Each key is a resource title and each
#   value is a hash of parameters for that defined type (``ensure``, ``key``,
#   ``value``, ``condition``, ``target``, ``array_append``, ``comment``, plus
#   any metaparameters such as ``require``).  Values are not validated against
#   what ``sshd`` accepts.
#
#   Unlike ``$custom_entries`` (bare keyword/value pairs in the default
#   ``/etc/ssh/sshd_config``), this exposes the full type through Hiera — most
#   notably ``target``, which manages a keyword inside a drop-in file.  The
#   class's own parameters already go to ``00-simp.conf`` on EL9+ (see the
#   class description), so this is for keywords the class has no parameter
#   for, or for editing a vendor drop-in such as
#   ``/etc/ssh/sshd_config.d/50-redhat.conf`` directly.
#
#   * Give each entry a title distinct from any module-managed keyword (module
#     entries use the bare keyword as the title) and set ``key`` explicitly.
#   * Do not target ``00-simp.conf``, which the class owns; use a drop-in of
#     your own.  An entry there that sets a value takes precedence over the
#     class for its keyword, and an ``ensure: absent`` entry there yields to
#     the class's value (see ``ssh::server::sshd_config_entry``).
#   * Each entry requires ``Package['openssh-server']`` in addition to any
#     ``require`` the entry provides.
#   * When service management is enabled, changes notify the sshd service;
#     with an unmanaged service nothing is restarted.
#
#   @example Override the vendor drop-in on EL9+
#     ---
#     ssh::server::conf::sshd_config_entries:
#       '50-redhat X11Forwarding':
#         key: 'X11Forwarding'
#         value: 'no'
#         target: '/etc/ssh/sshd_config.d/50-redhat.conf'
#
# @param remove_entries
#   List of configuration parameters that will be removed.
#
#   * Removed from ``/etc/ssh/sshd_config`` and, on EL9+ for keywords the
#     class writes there, from ``/etc/ssh/sshd_config.d/00-simp.conf``.
#
#   * NOTE: Due to complexity, ``Match`` entries are not supported and will
#     need to be removed using ``sshd_config_match`` resources as described in
#     ``augeasproviders_ssh``
#
# @param remove_subsystems
#   List of subsystems that will be removed.
#
#### SIMP Parameters ####
#
# @param app_pki_external_source
#   * If pki = 'simp' or true, this is the directory from which certs will be
#     copied, via pki::copy.  Defaults to /etc/pki/simp/x509.
#
#   * If pki = false, this variable has no effect.
#
# @param app_pki_key
#   Path and name of the private SSL key file. This key file is used to generate
#   the system SSH certificates for consistency.
#
# @param firewall
#   If true, use the SIMP iptables class.
#
# @param haveged
#   Deprecated; use `rngd` instead. If true, include the haveged module to
#   assist with entropy generation. `simp/haveged` is an optional dependency
#   and must be installed separately. This parameter will be removed in the
#   next major release.
#
# @param rngd
#   If true, include the `rngd` class to assist with entropy generation.
#   `simp/rngd` is an optional dependency and must be installed separately.
#   By default `rngd` only installs `rng-tools`; set `rngd::service_ensure`
#   and `rngd::service_enable` to manage the service.
#
# @param ldap  If true, enable LDAP support on the system. If
#   authorizedkeyscommand is empty, this will set the authorizedkeyscommand to
#   ssh-ldap-wrapper so that SSH public keys can be stored directly in LDAP.
#
# @param pki
#   * If 'simp', include SIMP's pki module and use pki::copy to manage
#     application certs in /etc/pki/simp_apps/sshd/x509
#   * If true, do *not* include SIMP's pki module, but still use pki::copy
#     to manage certs in /etc/pki/simp_apps/sshd/x509
#   * If false, do not include SIMP's pki module and do not use pki::copy
#     to manage certs.  You will need to appropriately assign a subset of:
#     * app_pki_dir
#     * app_pki_key
#     * app_pki_cert
#     * app_pki_ca
#     * app_pki_ca_dir
#
# @param sssd
#   If true, use sssd
#
# @param ensure_sssd_packages
#   A list of SSSD-related packages to ensure are installed on the system.
#
#   * Set to `false` to prevent package management.
#
# @param trusted_nets  The networks to allow to connect to SSH.
#
# @author https://github.com/simp/pupmod-simp-ssh/graphs/contributors
#
class ssh::server::conf (
#### SSH Parameters ####
  Optional[Array[String]]                                $acceptenv                       = undef,
  Optional[Array[String]]                                $allowgroups                     = undef,
  Optional[Array[String]]                                $allowusers                      = undef,
  Boolean                                                $manage_authorizedkeysfile       = true,
  Optional[String]                                       $authorizedkeysfile              = undef,
  Optional[Stdlib::Absolutepath]                         $authorizedkeyscommand           = undef,
  String                                                 $authorizedkeyscommanduser       = 'nobody',
  Optional[Stdlib::Absolutepath]                         $banner                          = undef,
  Optional[Boolean]                                      $challengeresponseauthentication = undef,
  Optional[Array[String]]                                $ciphers                         = undef,
  Optional[Integer]                                      $clientalivecountmax             = undef,
  Optional[Integer]                                      $clientaliveinterval             = undef,
  Optional[Variant[Boolean,Enum['delayed']]]             $compression                     = undef,
  Optional[Array[String]]                                $denygroups                      = undef,
  Optional[Array[String]]                                $denyusers                       = undef,
  Optional[Boolean]                                      $gssapiauthentication            = undef,
  Optional[Boolean]                                      $hostbasedauthentication         = undef,
  Optional[Boolean]                                      $ignorerhosts                    = undef,
  Optional[Boolean]                                      $ignoreuserknownhosts            = undef,
  Optional[Boolean]                                      $kerberosauthentication          = undef,
  Optional[Array[String]]                                $kex_algorithms                  = undef,
  Optional[Variant[Simplib::Host, Array[Simplib::Host]]] $listenaddress                   = undef,
  Optional[Integer[0]]                                   $logingracetime                  = undef,
  Optional[Ssh::Loglevel]                                $ssh_loglevel                    = undef,
  Optional[Array[String]]                                $macs                            = undef,
  Optional[Integer[1]]                                   $maxauthtries                    = undef,
  Optional[Boolean]                                      $usepam                          = undef,
  Optional[Boolean]                                      $passwordauthentication          = undef,
  Optional[Boolean]                                      $permitemptypasswords            = undef,
  Optional[Ssh::PermitRootLogin]                         $permitrootlogin                 = undef,
  Optional[Boolean]                                      $permituserenvironment           = undef,
  Optional[Variant[Array[Simplib::Port],Simplib::Port]]  $port                            = undef,
  Optional[Boolean]                                      $printlastlog                    = undef,
  Optional[Array[Integer[1,2]]]                          $protocol                        = undef,
  Optional[Boolean]                                      $rhostsrsaauthentication         = undef,
  Optional[Boolean]                                      $strictmodes                     = undef,
  Optional[String]                                       $subsystem                       = undef,
  Optional[Ssh::Syslogfacility]                          $syslogfacility                  = undef,
  Optional[Variant[Boolean,Enum['sandbox']]]             $useprivilegeseparation          = undef,
  Optional[Boolean]                                      $x11forwarding                   = undef,
  Optional[Hash[String[1],NotUndef]]                     $custom_entries                  = undef,
  Hash[String[1],Hash[String[1],NotUndef]]               $sshd_config_entries             = {},
  Optional[Array[String[1]]]                             $remove_entries                  = undef,
  Optional[Array[String[1]]]                             $remove_subsystems               = undef,

#### SIMP parameters ####
  String                                                 $app_pki_external_source         = '/etc/pki/simp/x509',
  Stdlib::Absolutepath                                   $app_pki_key                     = "/etc/pki/simp_apps/sshd/x509/private/${facts['networking']['fqdn']}.pem",
  Boolean                                                $firewall                        = false,
  Boolean                                                $haveged                         = false,
  Boolean                                                $rngd                            = false,
  Boolean                                                $ldap                            = false,
  Optional[Boolean]                                      $oath                            = undef,
  Boolean                                                $manage_pam_sshd                 = pick($oath, false),
  Integer[0]                                             $oath_window                     = 1,
  Variant[Enum['simp'],Boolean]                          $pki                             = false,
  Boolean                                                $sssd                            = false,
  Variant[Boolean,Array[String[1]]]                      $ensure_sssd_packages            = ['sssd-common'],
  Simplib::Netlist                                       $trusted_nets                    = ['ALL']
) {
  assert_private()

  # `sshd` service management is opt-in (see ssh::server).  The chroot/perms
  # scaffolding is only declared when the service is managed; `getvar` reads the
  # parent class's setting without erroring when it is absent.  When the service
  # is managed, `ssh::server`'s `Service['sshd']` subscribes to this class, which
  # covers the resources declared directly in it.
  $_manage_service = (getvar('ssh::server::service_ensure') =~ NotUndef) or (getvar('ssh::server::service_enable') =~ NotUndef)

  # Resources declared inside a function (`ssh::add_sshd_config`) are contained
  # in `Class[main]`, not in this class, so the subscription above does not
  # cover them.  They notify the service directly when it is managed.
  $_sshd_notify = $_manage_service ? {
    true    => [Service['sshd']],
    default => [],
  }

  # `Port` is only emitted when explicitly set, but the firewall/SELinux paths
  # still need a concrete port list to work with.
  $_ports = flatten([pick($port, 22)])

  if $haveged {
    deprecation('ssh::server::conf::haveged', "${module_name}: 'ssh::server::conf::haveged' is deprecated and will be removed in the next major release. Use 'ssh::server::conf::rngd' instead.", false)
    simplib::assert_optional_dependency($module_name, 'simp/haveged')

    include 'haveged'
  }

  if $rngd {
    simplib::assert_optional_dependency($module_name, 'simp/rngd')

    include 'rngd'
  }

  if $authorizedkeyscommand {
    if empty($authorizedkeyscommanduser) {
      fail('$authorizedkeyscommanduser must be set if $authorizedkeyscommand is set')
    }
  }

  if $pki {
    simplib::assert_optional_dependency($module_name, 'simp/pki')

    pki::copy { 'sshd':
      source => $app_pki_external_source,
      pki    => $pki,
    }
  }

  if $ldap {
    if $sssd {
      $_use_ldap = false
    }
    else {
      $_use_ldap = $ldap
    }
  }
  else {
    $_use_ldap = $ldap
  }

  # OATH (when enabled) forces challenge/response on and password auth off.
  # An *explicit* `oath => false` forces password authentication back on
  # (unless the site set it) so that toggling OATH off cannot strand the
  # `PasswordAuthentication no` written while OATH was enabled — the OATH PAM
  # stack disappears at the same time, which would close both auth paths at
  # once.  When `$oath` is unset, nothing is forced (reduced blast radius).
  #
  # On EL9+ OATH's keyboard-interactive setting is carried by
  # 00-simp-kbdinteractive.conf (below), which is removed when OATH is off, so
  # only the site's value is written to 00-simp.conf.  Writing OATH's `yes`
  # there would leave it in effect after OATH is disabled.
  if ssh::sshd_config_target('ChallengeResponseAuthentication') =~ Undef and $oath {
    $_challengeresponseauthentication = true
  }
  else {
    $_challengeresponseauthentication = $challengeresponseauthentication
  }
  $_passwordauthentication = $oath ? {
    true    => false,
    false   => pick($passwordauthentication, true),
    default => $passwordauthentication,
  }
  $_usepam = $oath ? {
    true    => true,
    default => $usepam,
  }

  # sshd_config expects strings; only convert when the value is actually set so
  # that an unset (undef) parameter declares no resource (reduced blast radius).
  $_clientalivecountmax = $clientalivecountmax =~ NotUndef ? { true => String($clientalivecountmax), default => undef }
  $_clientaliveinterval = $clientaliveinterval =~ NotUndef ? { true => String($clientaliveinterval), default => undef }
  $_logingracetime      = $logingracetime      =~ NotUndef ? { true => String($logingracetime),      default => undef }
  $_maxauthtries        = $maxauthtries        =~ NotUndef ? { true => String($maxauthtries),        default => undef }

  # `Port` is emitted only when explicitly set; the firewall/SELinux paths use
  # the concrete `$_ports` list regardless.
  $_port_value = $port =~ NotUndef ? { true => $_ports, default => undef }

  # sshd_config resource does not treat Protocol as an array
  if $protocol =~ NotUndef {
    $_protocol = $protocol.unique.join(',')
  } else {
    $_protocol = undef
  }

  if $oath {
    simplib::assert_optional_dependency($module_name, 'simp/oath')

    include 'oath'
  }

  # Managed independently of `$_usepam` so that `manage_pam_sshd: true` on its
  # own does what its name says; `$usepam` only controls the sshd_config
  # `UsePAM` entry.  (OATH forces `$_usepam` on, so the OATH path is unchanged.)
  if $manage_pam_sshd {
    file { '/etc/pam.d/sshd':
      ensure  => file,
      content => epp('ssh/etc/pam.d/sshd.epp'),
    }
  }

  # On EL9+, the vendor sshd_config Includes /etc/ssh/sshd_config.d/*.conf at
  # the TOP of the file and sshd uses first-match-wins, so the vendor
  # 50-redhat.conf (ChallengeResponseAuthentication no) silently overrides
  # any keyboard-interactive setting in the main sshd_config. When OATH is
  # enabled, manage a drop-in that sorts before the vendor file so the
  # required setting actually takes effect; remove it otherwise so vendor
  # behavior is restored when OATH is disabled.  Ensuring absence is a no-op
  # on systems this module never configured, so a bare include still changes
  # nothing.  No notify: the sshd service is not always in the catalog, and
  # when it is managed it already subscribes to this class.
  if versioncmp($facts['os']['release']['major'], '9') >= 0 {
    file { '/etc/ssh/sshd_config.d/00-simp-kbdinteractive.conf':
      ensure                  => bool2str(pick($oath, false), 'file', 'absent'),
      owner                   => 'root',
      group                   => 'root',
      mode                    => '0600',
      selinux_ignore_defaults => true,
      content                 => "# This file is managed by Puppet; changes will be overwritten\nKbdInteractiveAuthentication yes\n",
    }
  }

  # The sshd_config file perms are only owned when we manage the service; a bare
  # include leaves /etc/ssh/sshd_config exactly as the package left it.
  if $_manage_service {
    file { '/etc/ssh/sshd_config':
      owner                   => 'root',
      group                   => 'root',
      mode                    => '0600',
      selinux_ignore_defaults => true,
      require                 => Package['openssh-server'],
    }
  }

  # The central key directory is tied to the parameter that points sshd at it,
  # not to service management: `AuthorizedKeysFile` takes no fallback to
  # `~/.ssh/authorized_keys`, so emitting the entry without creating the
  # directory would break every key-based login.
  if $manage_authorizedkeysfile and ($authorizedkeysfile =~ NotUndef) {
    file { '/etc/ssh/local_keys':
      ensure  => 'directory',
      owner   => 'root',
      group   => 'root',
      mode    => '0644',
      recurse => true,
      require => Package['openssh-server'],
    }
  }

  ssh::add_sshd_config('AcceptEnv', $acceptenv, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('AllowGroups', $allowgroups, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('AllowUsers', $allowusers, $remove_entries, $_sshd_notify)
  if $authorizedkeyscommand {
    ssh::add_sshd_config('AuthorizedKeysCommand', $authorizedkeyscommand, $remove_entries, $_sshd_notify)
    ssh::add_sshd_config('AuthorizedKeysCommandUser', $authorizedkeyscommanduser, $remove_entries, $_sshd_notify)
  }
  elsif $sssd {
    if $ensure_sssd_packages {
      if $ensure_sssd_packages =~ Array {
        $_sssd_packages = $ensure_sssd_packages
      }
      else {
        $_sssd_packages = ['sssd-common']
      }

      ensure_packages($_sssd_packages)
    }

    ssh::add_sshd_config('AuthorizedKeysCommand', '/usr/bin/sss_ssh_authorizedkeys', $remove_entries, $_sshd_notify)
    ssh::add_sshd_config('AuthorizedKeysCommandUser', $authorizedkeyscommanduser, $remove_entries, $_sshd_notify)
  }
  elsif $_use_ldap {
    ssh::add_sshd_config('AuthorizedKeysCommand', '/usr/libexec/openssh/ssh-ldap-wrapper', $remove_entries, $_sshd_notify)
    ssh::add_sshd_config('AuthorizedKeysCommandUser', $authorizedkeyscommanduser, $remove_entries, $_sshd_notify)
  }
  if $manage_authorizedkeysfile {
    ssh::add_sshd_config('AuthorizedKeysFile', $authorizedkeysfile, $remove_entries, $_sshd_notify)
  }
  ssh::add_sshd_config('Banner', $banner, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('ChallengeResponseAuthentication', ssh::config_bool_translate($_challengeresponseauthentication), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('Ciphers', $ciphers, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('ClientAliveCountMax', $_clientalivecountmax, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('ClientAliveInterval', $_clientaliveinterval, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('Compression', ssh::config_bool_translate($compression), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('DenyGroups', $denygroups, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('DenyUsers', $denyusers, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('GSSAPIAuthentication', ssh::config_bool_translate($gssapiauthentication), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('HostbasedAuthentication', ssh::config_bool_translate($hostbasedauthentication), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('IgnoreRhosts', ssh::config_bool_translate($ignorerhosts), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('IgnoreUserKnownHosts', ssh::config_bool_translate($ignoreuserknownhosts), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('KerberosAuthentication', ssh::config_bool_translate($kerberosauthentication), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('KexAlgorithms', $kex_algorithms, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('ListenAddress', $listenaddress, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('LoginGraceTime', $_logingracetime, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('LogLevel', $ssh_loglevel, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('MACs', $macs, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('MaxAuthTries', $_maxauthtries, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('PasswordAuthentication', ssh::config_bool_translate($_passwordauthentication), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('PermitEmptyPasswords', ssh::config_bool_translate($permitemptypasswords), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('PermitRootLogin', ssh::config_bool_translate($permitrootlogin), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('PermitUserEnvironment', ssh::config_bool_translate($permituserenvironment), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('Port', $_port_value, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('PrintLastLog', ssh::config_bool_translate($printlastlog), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('Protocol', $_protocol, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('RhostsRSAAuthentication', ssh::config_bool_translate($rhostsrsaauthentication), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('StrictModes', ssh::config_bool_translate($strictmodes), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('SyslogFacility', $syslogfacility, $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('UsePAM', ssh::config_bool_translate($_usepam), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('UsePrivilegeSeparation', ssh::config_bool_translate($useprivilegeseparation), $remove_entries, $_sshd_notify)
  ssh::add_sshd_config('X11Forwarding', ssh::config_bool_translate($x11forwarding), $remove_entries, $_sshd_notify)

  # Custom manipulation
  if $custom_entries {
    $custom_entries.each |$key, $value| {
      sshd_config { $key:
        value   => $value,
        require => Package['openssh-server'],
      }
    }
  }

  # sshd_config entries from Hiera (see the parameter docs).  Each becomes an
  # `ssh::server::sshd_config_entry`, which orders the entry after the
  # openssh-server package (in addition to any `require` the entry supplies)
  # and notifies the sshd service only when it is managed.
  $sshd_config_entries.each |$entry_title, $entry_attrs| {
    ssh::server::sshd_config_entry { $entry_title:
      * => $entry_attrs,
    }
  }

  if $remove_entries {
    $remove_entries.unique.each |$key| {
      sshd_config { $key:
        ensure  => absent,
        require => Package['openssh-server'],
      }

      # A key the module writes to a drop-in on EL9+ is removed from there too.
      $_target = ssh::sshd_config_target($key)

      if $_target {
        sshd_config { "${key} in ${_target}":
          ensure  => absent,
          key     => $key,
          target  => $_target,
          require => Package['openssh-server'],
        }
      }
    }
  }

  if $subsystem {
    $subsystem_array = split($subsystem, ' +')
    sshd_config_subsystem { $subsystem_array[0]:
      command => join($subsystem_array[1,-1], ' '),
      require => Package['openssh-server'],
    }
  }

  if $remove_subsystems {
    $remove_subsystems.unique.each |$remove_subsystem| {
      sshd_config_subsystem { $remove_subsystem:
        ensure  => absent,
        require => Package['openssh-server'],
      }
    }
  }

  $_ports.each |Simplib::Port $sel_port| {
    if ($sel_port != 22) and $facts['os']['selinux']['enforced'] {
      if simplib::module_exist('simp/selinux') {
        simplib::assert_optional_dependency($module_name, 'simp/selinux')
        simplib::assert_optional_dependency($module_name, 'simp/vox_selinux')

        include vox_selinux
      }
      else {
        simplib::assert_optional_dependency($module_name, 'puppet/selinux')
        include selinux
      }

      selinux_port { "tcp_${sel_port}-${sel_port}":
        low_port  => $sel_port,
        high_port => $sel_port,
        seltype   => 'ssh_port_t',
        protocol  => 'tcp'
      }
    }
  }

  if $firewall {
    simplib::assert_optional_dependency($module_name, 'simp/iptables')

    include 'iptables'

    iptables::listen::tcp_stateful { 'allow_sshd':
      order        => 8,
      trusted_nets => $trusted_nets,
      dports       => $_ports,
    }
  }
}
