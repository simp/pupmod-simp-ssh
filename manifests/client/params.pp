# @summary Default parameters for the SSH client
#
# @author https://github.com/simp/pupmod-simp-ssh/graphs/contributors
#
class ssh::client::params {
  # If the host is configured to use IPA, enable this setting
  if $facts['ipa'] {
    $gssapiauthentication = true
  }
  else {
    $gssapiauthentication = false
  }
}
