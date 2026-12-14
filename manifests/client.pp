# @summary Sets up a ssh client and creates /etc/ssh/ssh_config.
#
# A bare `include ssh` (or `include ssh::client`) installs the
# `openssh-clients` package and does *nothing else*.  The default `Host *`
# entry in `/etc/ssh/ssh_config` (and management of `ssh_config`/
# `ssh_known_hosts`) is opt-in via `$add_default_entry`.  Activate the bundled
# `simp:defaults` compliance_engine profile (or set `$add_default_entry`) to
# restore the pre-9.0.0 behavior.
#
# @param add_default_entry Set this if you wish to automatically
#   have the '*' Host entry set up with some sane defaults.
#
# @param ciphers
#   `ciphers` for every `ssh::client::host_config_entry` that does not set
#   its own, including the default `Host *` entry.
#
#   * `undef` (the default): no `Ciphers` line is managed, so the system
#     crypto policy decides.
#   * A list: written to every such entry.
#   * `'absent'`: removes the `Ciphers` line from every such entry, including
#     the lists releases before 12.0.0 wrote.
#
# @param macs
#   `macs` for every `ssh::client::host_config_entry` that does not set its
#   own, like `$ciphers`.
#
# @param fips
#   If set, or if the host is in FIPS mode, `ssh::client::host_config_entry`
#   forces `Protocol 2` and does not write the protocol-1 `Cipher` setting.
#   It does not select ciphers or MACs; the system crypto policy does.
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
# @param package_ensure The ensure status the openssh-clients package
#
# @param ssh_config_entries
#   A Hash of raw ``ssh_config`` resources.  Each key is a resource title and
#   each value is a hash of attributes for the ``ssh_config`` type from
#   ``augeasproviders_ssh``, applied without validation.
#
#   This exposes the full type through Hiera — most notably ``target``, which
#   manages a keyword inside a drop-in file.  The ``ssh_config`` type only
#   manages ``Host`` blocks (``host`` defaults to ``*``); it cannot edit the
#   ``Match final all`` block that wraps the vendor client drop-ins
#   (``05-redhat.conf`` on EL8, ``50-redhat.conf`` on EL9+).  ssh applies a
#   ``Match final`` block in a final pass, and only for options nothing else
#   has set — so the reliable way to pin a client option is a drop-in of your
#   own that ssh reads *before* the vendor's: the first obtained value wins.
#   Do not point entries at the vendor files themselves.
#
#   * Each resource requires ``Package['openssh-clients']`` in addition to
#     any ``require`` the entry provides.
#
#   @example Disable GSSAPIAuthentication ahead of the vendor drop-in
#     ---
#     ssh::client::ssh_config_entries:
#       'simp GSSAPIAuthentication':
#         key: 'GSSAPIAuthentication'
#         value: 'no'
#         target: '/etc/ssh/ssh_config.d/00-simp.conf'
#
# @author https://github.com/simp/pupmod-simp-ssh/graphs/contributors
#
class ssh::client (
  Boolean                                               $add_default_entry     = false,
  Boolean                                               $haveged               = false,
  Boolean                                               $rngd                  = false,
  Boolean                                               $fips                  = false,
  Optional[Variant[Array[String[1],1], Enum['absent']]] $ciphers               = undef,
  Optional[Variant[Array[String[1],1], Enum['absent']]] $macs                  = undef,
  String                                                $package_ensure        = 'installed',
  Hash[String[1],Hash[String[1],NotUndef]]              $ssh_config_entries    = {},
) {
  simplib::assert_metadata( $module_name )

  include 'ssh::crypto_policy'

  package { 'openssh-clients':
    ensure => $package_ensure
  }

  if $add_default_entry {
    ssh::client::host_config_entry { '*': }

    file { '/etc/ssh/ssh_config':
      owner                   => 'root',
      group                   => 'root',
      mode                    => '0644',
      selinux_ignore_defaults => true,
      require                 => Package['openssh-clients']
    }

    file { '/etc/ssh/ssh_known_hosts':
      owner => 'root',
      group => 'root',
      mode  => '0644'
    }
  }

  if $haveged {
    deprecation('ssh::client::haveged', "${module_name}: 'ssh::client::haveged' is deprecated and will be removed in the next major release. Use 'ssh::client::rngd' instead.", false)
    simplib::assert_optional_dependency($module_name, 'simp/haveged')

    include 'haveged'
  }

  if $rngd {
    simplib::assert_optional_dependency($module_name, 'simp/rngd')

    include 'rngd'
  }

  # Raw ssh_config resources from Hiera (see the parameter docs).  Merge
  # (never replace) the package edge: an entry adding its own ordering
  # constraint must not lose the guarantee that openssh-clients is installed
  # before augeas touches its config files.
  $ssh_config_entries.each |$entry_title, $entry_attrs| {
    if 'require' in $entry_attrs {
      $_entry_require = [Package['openssh-clients']] + Array($entry_attrs['require'], true)
    } else {
      $_entry_require = Package['openssh-clients']
    }

    ssh_config { $entry_title:
      *       => $entry_attrs - ['require'],
      require => $_entry_require,
    }
  }
}
