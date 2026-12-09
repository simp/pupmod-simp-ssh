# Add a sshd_config entry if it has a value and is not in the remove list
#
# A `$value` of `undef` is skipped entirely so that an unset class parameter
# declares no `sshd_config` resource (reduced blast radius: Puppet leaves that
# setting exactly as the package/admin left it).
#
# The entry is declared through `ssh::server::conf::setting`, which writes it
# to the file `ssh::sshd_config_target` returns for the key.
#
# `ssh::server::conf` no longer calls this function: resources declared in a
# function are contained in `Class[main]` rather than in the calling class, so
# a subscription or ordering against the calling class does not reach them.
#
# @param key The name of the sshd configuration parameter
# @param value The value of the sshd configuration parameter
# @param remove_keys List of sshd configuration parameters not to add,
#   compared case-insensitively
# @param resources_to_notify Catalog resources to notify when the sshd
#   configuration has changed.  When `undef`, `Service['sshd']` is notified if
#   `ssh::server` manages the service, and nothing otherwise.  This is decided
#   when the function is called, so `ssh::server` must already be evaluated
#   for the service to be notified.  Pass `[]` to notify nothing.
#
# @return [Nil]
#
function ssh::add_sshd_config(
  String[1]                           $key,
  Any                                 $value,
  Variant[Array[String[1]],Undef]     $remove_keys,
  Optional[Array[Type[Catalogentry]]] $resources_to_notify = undef
) {
  # sshd keywords are case-insensitive, as is the sshd_config type's matching.
  $_add = ($value =~ NotUndef) and (( $remove_keys == undef ) or ( !(downcase($key) in $remove_keys.map |$k| { downcase($k) }) ))

  if $_add {
    if $resources_to_notify =~ NotUndef {
      $_notify = $resources_to_notify
    }
    elsif getvar('ssh::server::_manage_service') == true {
      $_notify = [Service['sshd']]
    }
    else {
      $_notify = []
    }

    ssh::server::conf::setting { $key:
      value  => $value,
      notify => $_notify,
    }
  }
}
