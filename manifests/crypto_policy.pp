# @summary Applies the system crypto policy through `simp/crypto_policy`
#
# SSH algorithms are chosen by the system crypto policy.  To restrict them,
# use a crypto sub-policy rather than `Ciphers`, `MACs` or `KexAlgorithms`
# lines, which on the server have no effect while sshd follows the policy.
#
# This class only includes `crypto_policy` when `$manage` is set.  The
# sub-policy itself comes from `crypto_policy::custom_subpolicies` in Hiera.
# The `simp:defaults` profile sets both, adding the `SIMP-SSH` sub-policy:
#
# ```
# cipher@SSH = -AES-256-CBC -AES-192-CBC -AES-128-CBC -3DES-CBC
# mac@SSH = -HMAC-SHA1 -UMAC-128 -UMAC-64
# hash@SSH = -SHA1
# ```
#
# It removes CBC ciphers, SHA-1 and UMAC MACs and SHA-1 key exchange from
# sshd and the ssh client, keeping everything else the policy enables
# (including post-quantum key exchange).
#
# When `ssh::server` manages the `sshd` service, a change to the policy
# restarts it, because sshd reads the policy only at startup.
#
# @param manage
#   Include `crypto_policy`, which manages `/etc/crypto-policies/config` and
#   applies its `custom_subpolicies` and `subpolicies`.  `simp/crypto_policy`
#   is an optional dependency and must be installed separately.
#
# @author https://github.com/simp/pupmod-simp-ssh/graphs/contributors
#
class ssh::crypto_policy (
  Boolean $manage = false,
) {
  if $manage {
    simplib::assert_optional_dependency($module_name, 'simp/crypto_policy')

    include 'crypto_policy'
  }
}
