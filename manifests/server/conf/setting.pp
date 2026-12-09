# @summary Set one sshd keyword to the value `ssh::server::conf` manages
#
# Declared by `ssh::server::conf` (and by the `ssh::add_sshd_config` function)
# for each keyword that has a value.  Declaring it inside `ssh::server::conf`
# keeps the resources it creates contained in that class, so the managed
# `Service['sshd']`'s subscription to the class covers them, as does any
# ordering a site writes against `Class['ssh::server::conf']`.
#
# The entry is written to the file `ssh::sshd_config_target` returns for the
# key: a drop-in that sorts first on EL9+, so vendor and installer drop-ins
# cannot override it, or `/etc/ssh/sshd_config`.  The drop-in is declared only
# once something is written to it.
#
# @param value
#   The value of the sshd configuration keyword
#
# @param key
#   The sshd configuration keyword
#
# @api private
#
define ssh::server::conf::setting (
  NotUndef  $value,
  String[1] $key = $title,
) {
  $_target = ssh::sshd_config_target($key)

  if $_target {
    # Same attributes as 00-simp-kbdinteractive.conf: the CIS sshd_config.d
    # rules require root:root 0600, and without selinux_ignore_defaults the
    # augeas write leaves a SELinux user the next run would relabel.
    ensure_resource('file', $_target, {
      'ensure'                  => 'file',
      'owner'                   => 'root',
      'group'                   => 'root',
      'mode'                    => '0600',
      'selinux_ignore_defaults' => true,
      'require'                 => Package['openssh-server'],
    })

    $_require = [Package['openssh-server'], File[$_target]]
  }
  else {
    $_require = Package['openssh-server']
  }

  sshd_config { $key:
    value   => $value,
    target  => $_target,
    require => $_require,
  }

  # An `ensure => absent` entry for this keyword in the same drop-in yields
  # to the class's value instead of removing the line on alternate runs.
  if $_target {
    Sshd_config <| key == $key and target == $_target and ensure == absent |> {
      ensure => present,
      value  => $value,
    }
  }
}
