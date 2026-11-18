[![License](https://img.shields.io/:license-apache-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0.html)
[![CII Best Practices](https://bestpractices.coreinfrastructure.org/projects/73/badge)](https://bestpractices.coreinfrastructure.org/projects/73)
[![Puppet Forge](https://img.shields.io/puppetforge/v/simp/ssh.svg)](https://forge.puppetlabs.com/simp/ssh)
[![Puppet Forge Downloads](https://img.shields.io/puppetforge/dt/simp/ssh.svg)](https://forge.puppetlabs.com/simp/ssh)
[![Build Status](https://travis-ci.org/simp/pupmod-simp-ssh.svg)](https://travis-ci.org/simp/pupmod-simp-ssh)

# SSH

#### Table of Contents

<!-- vim-markdown-toc GFM -->

* [Module Description](#module-description)
* [Breaking changes in 12.0.0](#breaking-changes-in-1200)
* [Breaking changes in 11.0.0](#breaking-changes-in-1100)
* [Breaking changes in 10.0.0](#breaking-changes-in-1000)
* [Breaking changes in 9.0.0](#breaking-changes-in-900)
* [Setup](#setup)
  * [What ssh affects](#what-ssh-affects)
  * [Setup requirements](#setup-requirements)
  * [Beginning with SSH](#beginning-with-ssh)
* [Usage](#usage)
  * [SSH client](#ssh-client)
    * [Managing client settings](#managing-client-settings)
    * [Managing client settings for specific hosts](#managing-client-settings-for-specific-hosts)
    * [Managing additional client settings using ``ssh_config``](#managing-additional-client-settings-using-ssh_config)
    * [Including the client by itself](#including-the-client-by-itself)
  * [SSH server](#ssh-server)
    * [Managing server settings](#managing-server-settings)
    * [Managing additional server settings](#managing-additional-server-settings)
      * [Using Hiera](#using-hiera)
      * [Using ``sshd_config``](#using-sshd_config)
    * [Including the server by itself](#including-the-server-by-itself)
  * [Managing SSH ciphers](#managing-ssh-ciphers)
    * [SSH algorithms and the crypto policy](#ssh-algorithms-and-the-crypto-policy)
    * [Server ciphers](#server-ciphers)
    * [Client ciphers](#client-ciphers)
  * [Managing ssh_authorized_keys](#managing-ssh_authorized_keys)
* [Limitations](#limitations)
* [Development](#development)
* [Acceptance tests](#acceptance-tests)
  * [Environment variables specific to pupmod-simp-ssh](#environment-variables-specific-to-pupmod-simp-ssh)

<!-- vim-markdown-toc -->

## Module Description

Manages the SSH Client and Server

## Breaking changes in 12.0.0

The client no longer sets `Ciphers` or `MACs`, and the `simp:defaults` profile
no longer sets sshd's `Ciphers`, `MACs` or `KexAlgorithms`.  The system crypto
policy decides them, as it does for the rest of the system.

* `ssh::client::host_config_entry` writes `Ciphers` and `MACs` only when
  `ciphers` or `macs` is set, on the entry or module-wide through the new
  `ssh::client::ciphers` and `ssh::client::macs`.  It no longer falls back to
  built-in lists.  Those lists took precedence over the crypto policy for
  every host an entry matched and, in FIPS mode, offered `hmac-sha1` and left
  out the SHA-512, ETM and AES-GCM algorithms the `FIPS` policy allows.  An
  empty list is no longer accepted.  `'absent'` removes the line.
* The `simp:defaults` profile sets `ssh::client::ciphers` and
  `ssh::client::macs` to `'absent'`.  On a site that enforces it, the lists
  earlier releases wrote are removed from every entry that does not set its
  own.  To keep fixed lists, set those two parameters, or the entry's own
  `ciphers`/`macs`, in your own Hiera.
* The `simp:defaults` profile no longer sets `ssh::server::conf::ciphers`,
  `macs` or `kex_algorithms`.  While sshd follows the crypto policy those
  values have no effect: on EL8, sshd is started with the policy's algorithms
  on its command line, and on EL9 and later a vendor drop-in that sshd reads
  first sets them.  Lines earlier releases wrote to `/etc/ssh/sshd_config` are
  left in place.
  * If sshd does **not** follow the policy, the profile's lists did take
    effect, and after the upgrade sshd falls back to the OpenSSH built-in
    algorithms (which include `chacha20-poly1305`, `umac` and SHA-1 MACs).
    That is the case on EL8 with `CRYPTO_POLICY=` set in `/etc/sysconfig/sshd`,
    or on EL9 and later with the vendor drop-in removed or overridden.  Such a
    site should set `ssh::server::conf::ciphers`, `ssh::server::conf::macs`
    and `ssh::server::conf::kex_algorithms` in its own Hiera.
* The `ssh::client::params` cipher and MAC lists are removed.
* `ssh::client::fips` no longer affects algorithms.  It only forces
  `Protocol 2` and drops the protocol-1 `Cipher` setting.

* Instead, the `simp:defaults` profile restricts SSH algorithms with a crypto
  sub-policy, `SIMP-SSH`, which applies to sshd and the ssh client alike.  See
  [SSH algorithms and the crypto policy](#ssh-algorithms-and-the-crypto-policy).

## Breaking changes in 11.0.0

`ssh::server::conf::tcpwrappers` has been removed, along with the optional
dependency on the archived `simp/tcpwrappers` module. `sshd` on EL8 and later
is not built with libwrap, so the parameter had no effect on access control.
Remove `ssh::server::conf::tcpwrappers` from your Hiera data and from any
resource-style declarations of `ssh::server::conf`.

## Breaking changes in 10.0.0

On EL9+, `ssh::server::conf` writes its settings to
`/etc/ssh/sshd_config.d/00-simp.conf` instead of `/etc/ssh/sshd_config`. The
vendor `sshd_config` reads `sshd_config.d/*.conf` before its own lines, and
`sshd` keeps the first value it reads, so drop-ins such as `50-redhat.conf`
used to override what this module wrote. `00-simp.conf` sorts before them, so
the values you set now take effect. EL8 is unchanged.

Before upgrading an EL9+ host, compare the parameters you set with its
drop-ins in `/etc/ssh/sshd_config.d`; wherever they differ, the module's value
now wins. In particular:

- **Cloud images:** `simp:defaults` sets `passwordauthentication: true`.
  cloud-init writes `PasswordAuthentication no` to `50-cloud-init.conf`, which
  used to win. Set `ssh::server::conf::passwordauthentication: false` to keep
  password authentication off.
- **Entries in `00-simp.conf`:** releases 9.1.0 to 9.3.0 suggested pointing
  `sshd_config_entries` (or `ssh::server::sshd_config_entry`) at
  `00-simp.conf`. Such an entry that sets a value keeps precedence over the
  class's value for its keyword, as before. An `ensure: absent` entry there
  yields to the class's value. Move these entries to a drop-in of your own.

Some keywords are still written to `/etc/ssh/sshd_config`: those `sshd` adds
up across files (`AcceptEnv`, `AllowGroups`, `AllowUsers`, `DenyGroups`,
`DenyUsers`, `ListenAddress`, `Port`) and those the system crypto policy sets
(`Ciphers`, `MACs`, `KexAlgorithms`; use a crypto sub-policy to change them).
`/etc/ssh/sshd_config` itself is not edited to make way for the drop-in: lines
earlier releases wrote there stay, and `00-simp.conf` overrides them.

## Breaking changes in 9.0.0

Version 9.0.0 drastically reduces the "blast radius" of `include ssh`. A bare
`include ssh` now **installs the `openssh-server`/`openssh-clients` packages
and manages only the `/etc/ssh` directory** — it does *not* manage the `sshd`
service, rewrite `/etc/ssh/sshd_config` or `/etc/ssh/ssh_config`, or silently
enable any `simp_options::*` feature. Everything that used to be automatic is
now opt-in:

- The `sshd` service (and the `sshd` user/group, `/var/empty/sshd`,
  host-key file management) is only managed when `ssh::server::service_ensure`
  or `ssh::server::service_enable` is set.
- Each `ssh::server::conf` setting defaults to `undef` and only writes a
  `sshd_config` entry when you set it. A bare include leaves
  `/etc/ssh/sshd_config` exactly as the package and administrator left it.
- `ssh::client::add_default_entry` now defaults to `false`, so the `Host *`
  entry in `/etc/ssh/ssh_config` is no longer written automatically.
- The `simp_options::*` lookups are gone, along with the server-side
  FIPS/version cipher auto-detection and the `ssh::server::conf::fips`,
  `enable_fallback_ciphers`, and `fallback_ciphers` parameters.
- **IPA-joined hosts:** the automatic `GSSAPIAuthentication yes` (driven by
  the `ipa` fact) is gone, and the `simp:defaults` profile deliberately leaves
  `GSSAPIAuthentication` unmanaged so it cannot break Kerberos SSO. If your
  users log in via Kerberos/GSSAPI, set
  `ssh::server::conf::gssapiauthentication: true` explicitly.
- **OATH:** `ssh::server::conf::oath` now defaults to unset. Enabling it still
  forces `PasswordAuthentication no`; when you later disable it, set
  `oath: false` *explicitly* (rather than removing the key) so the module
  restores `PasswordAuthentication` and you are not locked out.

There are **two ways to restore the previous behavior**:

1. **Per parameter** — set the specific `ssh::*` parameters you want (e.g.
   `ssh::server::service_ensure: running`,
   `ssh::server::conf::permitrootlogin: false`,
   `ssh::client::add_default_entry: true`).
2. **The `simp:defaults` profile** — the module ships a
   [compliance_engine][compliance_engine] profile named `simp:defaults` that is
   a drop-in restoration of the pre-9.0.0 behavior. Enable it stack-wide with a
   single Hiera key:

   ```yaml
   compliance_engine::enforcement:
     - simp:defaults
   ```

   This is opinionated for SIMP sites: it manages the service, re-applies the
   hardening defaults, and **re-enables** the SIMP integrations (PKI, rngd).
   Site Hiera outranks the profile, so to get "old behavior, but safer" enable
   the profile and then override the individual keys you care about in your
   own Hiera.

   The firewall integration follows `simp_options::firewall` instead of being
   forced on: with that key `true`, the profile sets
   `ssh::server::conf::firewall: true` (opening the sshd port through
   `iptables`); with it `false` or unset, no firewall rule is managed. A site
   enforcing `simp:defaults` needs either `simp/simp_options` 3.2.0 or later
   installed (it ships `simp_options::firewall: false` as module data) or
   `simp_options::firewall` set in its own Hiera. Otherwise compilation fails
   with `parameter 'firewall' expects a Boolean value, got String`. SIMP
   scenarios that set `simp_options::firewall: true` keep the firewall rule. To
   override the profile for ssh alone, set `ssh::server::conf::firewall` in
   your own Hiera.

## Setup

### What ssh affects

A bare `include ssh` installs the SSH packages and manages the `/etc/ssh`
directory. The sshd service and the contents of the files in `/etc/ssh` are
managed only when the relevant parameters are set (or the `simp:defaults`
profile is enabled) — see [Breaking changes in 9.0.0](#breaking-changes-in-900).

### Setup requirements

The only requirement is including the ssh module in your modulepath

### Beginning with SSH

```puppet
include 'ssh'
```

## Usage

Including `ssh` will manage both the server and the client with reasonable
settings:

```puppet
include 'ssh'
```

The `ssh` class automatically includes both the `ssh::client` and `ssh:server`
classes. To exclude one or both of these classes, set the appropriate parameter
to false as shown:

```puppet
class{ 'ssh':
  enable_client => false,
  enable_server => false,
}
```

### SSH client

#### Managing client settings

As of 9.0.0, `ssh::client` does **not** manage `/etc/ssh/ssh_config` by
default. Set `ssh::client::add_default_entry: true` to manage the `Host *`
entry with the module's sane defaults.

If you want to customize the default entry, leave `add_default_entry` at its
default of `false` and manage `Host *` directly with the defined type
`ssh::client::host_config_entry`:

<!--
  Maintainers: You can validate these examples with the acceptance test
  "with customized settings" in `spec/acceptance/suites/default/ssh_spec.rb`.
-->

<!--
  This example demonstrates the client side of SIMP-4440.

  Acceptance test manifest = :client_manifest_w_custom_host_entries
-->

```puppet

class{ 'ssh::client': add_default_entry => false }

ssh::client::host_config_entry{ '*':
  gssapiauthentication      => true,
  gssapikeyexchange         => true,
  gssapidelegatecredentials => true,
}
```

#### Managing client settings for specific hosts

Different settings for particular hosts can be managed by using the defined
type `ssh::client::host_config_entry`:

<!--
  Acceptance test manifest = :client_manifest_w_new_host
-->

```puppet
# `ancient.switch.fqdn` only understands old ciphers:
ssh::client::host_config_entry { 'ancient.switch.fqdn':
  ciphers => [ 'aes128-cbc', '3des-cbc' ],
}
```

#### Managing additional client settings using ``ssh_config``

If you need to customize a setting in `/etc/ssh/ssh_config` that
`ssh::client::host_config_entry` doesn't manage, use the
[`ssh_config`][aug_ssh__ssh_config] type, provided by augeasproviders_ssh:

<!--
  Acceptance test manifest = :client_manifest_w_ssh_config
-->

```puppet
# RequestTTY isn't handled by ssh::client::host_config_entry
# Note: RequestTTY is not a valid ssh_config setting on OpenSSH where version < 5.9
ssh_config { 'Global RequestTTY':
  ensure => present,
  key    => 'RequestTTY',
  value  => 'auto',
}
```

#### Including the client by itself

```puppet
include `ssh::client`
```

You can prevent all inclusions of `ssh` from inadvertently managing the SSH
server by specifying `ssh::enable_server: false`:

```puppet
class{ 'ssh':
  enable_client => true,
  enable_server => false,
}
```


### SSH server

#### Managing server settings

As of 9.0.0, `ssh::server` only manages the `sshd` service and the contents of
`/etc/ssh/sshd_config` when you opt in. Set `ssh::server::service_ensure` and
`ssh::server::service_enable` to manage the service, and set the individual
`ssh::server::conf` parameters (or enable the `simp:defaults` profile) for the
hardening defaults.

```puppet
include 'ssh::server'

# Alternative:
# if `ssh::enable_server: true`, this will also work
include 'ssh'
```

If you want to customize any ``ssh::server`` settings, you must edit the
parameters of `ssh::server::conf` using Hiera or ENC (Automatic Parameter
Lookup).  These customizations **_cannot be made directly_** using a
resource-style class declaration; they _must_ be made via APL:

```yaml
---
# Note: Hiera only!
ssh::server::conf::port: 2222
ssh::server::conf::ciphers:
- 'chacha20-poly1305@openssh.com'
- 'aes256-ctr'
- 'aes256-gcm@openssh.com'
ssh::server::conf::ssh_loglevel: "verbose"
ssh::server::conf::gssapiauthentication: true
```

```puppet
include 'ssh::server'

# Alternative:
# if `ssh::enable_server: true`, this will also work
include 'ssh'
```

#### Managing additional server settings

##### Using Hiera

Users may specify any undefined **global** ``sshd`` settings using the
``ssh::server::conf::custom_entries`` parameter as follows:

```yaml
---
ssh::server::conf::custom_entries:
  GSSAPIKeyExchange: "yes"
  GSSAPICleanupCredentials: "yes"
```

<!--
  This example demonstrates the server side of SIMP-4440 and SIMP-4197.
-->

NOTE: This is parameter is **not validated**.  Be careful to only specify
options that are allowed for your particular SSH daemon. Invalid options may
cause the ssh service to fail on restart. Duplicate settings will result in
duplicate Puppet resources (i.e., manifest compilation failures).

##### Managing settings in drop-in files (``sshd_config.d``)

On EL9+ the vendor ``sshd_config`` ``Include``s ``/etc/ssh/sshd_config.d/*.conf``
at the *top* of the file, and ``sshd`` uses the first obtained value — so a
keyword the vendor pre-sets in ``50-redhat.conf`` (``X11Forwarding``,
``GSSAPIAuthentication``, ``UsePAM``, …) silently overrides anything written to
the main file.  ``ssh::server::conf``'s own parameters are therefore written to
``/etc/ssh/sshd_config.d/00-simp.conf``, which sorts before the vendor drop-ins
(see the class documentation for the keywords that stay in ``sshd_config``).
For a keyword the class has no parameter for, manage it in the drop-in itself
with ``ssh::server::conf::sshd_config_entries``, which declares
``ssh::server::sshd_config_entry`` resources (see below) — including the
[`sshd_config`][aug_ssh__sshd_config] type's ``target`` attribute — through
Hiera:

```yaml
---
ssh::server::conf::sshd_config_entries:
  '50-redhat X11Forwarding':
    key: 'X11Forwarding'
    value: 'no'
    target: '/etc/ssh/sshd_config.d/50-redhat.conf'
```

Give each entry a title distinct from any module-managed keyword (module
entries use the bare keyword as the title) and set ``key`` explicitly.  When
the ``sshd`` service is managed, changes notify it; with an unmanaged service
nothing is restarted.  Each entry is ordered after the openssh package in
addition to any ``require`` it declares itself.

Instead of editing the vendor file you may also point entries at a drop-in of
your own that sorts before it (e.g.
``target: '/etc/ssh/sshd_config.d/10-site.conf'`` — augeas creates the file):
that wins the same first-obtained-value race without modifying vendor content,
so the next openssh update does not leave an ``.rpmnew`` behind.  Editing the
vendor file remains supported — some compliance audits check the vendor file's
own contents, which only an in-place edit satisfies.

Do not target ``00-simp.conf``: the class owns it.  So that two resources do
not rewrite the same line, an entry there that sets a value takes precedence
over the class for its keyword, and an ``ensure: absent`` entry there yields to
the class's value.  A keyword set both by the class and in your own drop-in
takes the class's value, because ``00-simp.conf`` sorts first.

The client has the equivalent ``ssh::client::ssh_config_entries`` for raw
``ssh_config`` resources.  Note that the vendor *client* drop-ins
(``/etc/ssh/ssh_config.d/05-redhat.conf`` on EL8, ``50-redhat.conf`` on EL9+)
wrap their settings in a ``Match final all`` block, which the ``ssh_config``
type cannot edit (it only manages ``Host`` blocks) and which ssh applies last,
only for options nothing else has set.  So on the client, do **not** point
entries at the vendor file — manage a drop-in of your own that ssh reads
first, e.g.:

```yaml
---
ssh::client::ssh_config_entries:
  'simp GSSAPIAuthentication':
    key: 'GSSAPIAuthentication'
    value: 'no'
    target: '/etc/ssh/ssh_config.d/00-simp.conf'
```

##### Managing an entry from another module

Other modules (e.g. application profiles) that need an ``sshd`` setting should
declare it with ``ssh::server::sshd_config_entry`` rather than a raw
``sshd_config`` resource.  The defined type includes ``ssh::server``, orders
the entry after the ``openssh-server`` package, and notifies ``Service['sshd']``
only when this module has been asked to manage the service — so the catalog
compiles whether or not the service is managed, and neither
``Package['openssh-server']`` nor ``Service['sshd']`` has to be referenced from
outside this module:

```puppet
ssh::server::sshd_config_entry { 'AuthorizedKeysFile GitLab user':
  key       => 'AuthorizedKeysFile',
  condition => 'User git',
  value     => '/var/opt/gitlab/.ssh/authorized_keys',
}
```

It accepts the ``sshd_config`` type's attributes (``ensure``, ``key``,
``value``, ``condition``, ``target``, ``array_append``, ``comment``); ``key``
defaults to the title.  The same entries can be declared from Hiera with
``ssh::server::conf::sshd_config_entries`` (above), which is implemented with
this defined type.

##### Using ``sshd_config``

Prior to version 6.7.0 of the `simp-ssh` module, undefined ``sshd`` settings
were managed with [`sshd_config`][aug_ssh__sshd_config]_ type, provided by
[augeasproviders_ssh][aug_ssh]. Although this functionality has been
incorporated into ``ssh::server::conf::custom_entries``, it is still available,
and in some cases such as ``Match`` entries, necessary to call directly.

<!--
  Maintainers: You can validate these examples with the acceptance test
  "should permit additional settings via the sshd_config type" in
  spec/acceptance/suites/default/default_spec.rb

  Acceptance test hiera    = :server_hieradata_w_additions
  Acceptance test manifest = :server_manifest_w_additions
-->

The following examples illustrate ``Match`` entries using `sshd_config`:

Puppet:
```puppet
include 'ssh::server'

sshd_config { 
  "AllowAgentForwarding":
    ensure    => present,
    condition => "Host *.example.net",
    value     => "yes",
}

# Specify unique names to avoid duplicate declarations and compilation failures
sshd_config { 
  "X11Forwarding foo":
    ensure    => present,
    keys      => "X11Forwarding",
    condition => "Host foo User root",
    value     => "yes",
}
```

To delete a `sshd_config` entry, simply set `ensure` to absent as shown:

```puppet
sshd_config {
  "X11Forwarding foo":
    ensure => absent,
}
```

#### Including the server by itself

You can focus `ssh` on managing the SSH server by itself by specifying
`ssh::enable_client: false`:

```puppet
class{ 'ssh':
  enable_client => false,
  enable_server => true,
}
```

Note: including `ssh::client` directly would still manage the SSH client


### Managing SSH ciphers

The system crypto policy chooses the ciphers, MACs and key exchange
algorithms for both sshd and the client, including in [FIPS mode][fips_mode].
The module leaves them to the policy unless you set them.  To restrict
algorithms, use a crypto sub-policy rather than sshd or client settings.

#### SSH algorithms and the crypto policy

`ssh::crypto_policy::manage: true` includes the `crypto_policy` class from
the optional [`simp/crypto_policy`][crypto_policy] module (4.0.0 or later).
The `simp:defaults` profile sets it, and adds this sub-policy through
`crypto_policy::custom_subpolicies`:

```yaml
crypto_policy::custom_subpolicies:
  SIMP-SSH:
    content: |
      cipher@SSH = -AES-256-CBC -AES-192-CBC -AES-128-CBC -3DES-CBC
      mac@SSH = -HMAC-SHA1 -UMAC-128 -UMAC-64
      hash@SSH = -SHA1
```

It removes the algorithms earlier releases kept out of their fixed lists, and
keeps everything else the policy enables, including post-quantum key exchange
on EL10:

| Release | Removed under `DEFAULT` | Removed under `FIPS` |
|---|---|---|
| EL8 | CBC ciphers, SHA-1 and UMAC MACs, SHA-1 key exchange | CBC ciphers, SHA-1 MACs |
| EL9, EL10 | SHA-1 and UMAC MACs | nothing (the `FIPS` policy already excludes them) |

Things to know before enabling it:

* `crypto_policy` manages `/etc/crypto-policies/config`, keeps the
  `crypto-policies` and `crypto-policies-scripts` packages at `latest` (set
  `crypto_policy::manage_installation: false` to leave them alone), and runs
  `update-crypto-policies` when the policy changes.  It keeps the policy and sub-policies already set on the
  host and adds `SIMP-SSH`.  On a host in FIPS mode whose policy is not
  FIPS-based, it switches the base policy to `FIPS`.
* When `ssh::server` manages the `sshd` service, a policy change restarts
  sshd, which reads the policy only at startup.  Otherwise restart it
  yourself.
* `crypto_policy::custom_subpolicies` set in your own Hiera replaces the
  profile's value rather than merging with it.  Include `SIMP-SSH` in it to
  keep the sub-policy.
* Without the profile, set `ssh::crypto_policy::manage: true` and the
  `crypto_policy::custom_subpolicies` above in your Hiera.

#### Server ciphers

`ssh::server::conf::ciphers`, `ssh::server::conf::macs` and
`ssh::server::conf::kex_algorithms` are unset by default, and no
`sshd_config` line is managed for them.  When set, they are written to
`/etc/ssh/sshd_config`, where the crypto policy overrides them on EL8 (through
the sshd command line) and on EL9 and later (through a vendor drop-in that
sshd reads first).  They take effect only where sshd does not follow the
policy (`CRYPTO_POLICY=` in `/etc/sysconfig/sshd` on EL8, or the vendor
drop-in removed on EL9 and later).

#### Client ciphers

`ssh::client::host_config_entry` writes `Ciphers` and `MACs` only when its
`ciphers` or `macs` parameter is set, or, for entries that don't set their
own, when `ssh::client::ciphers` or `ssh::client::macs` is set.  The values
apply only to the hosts the entry matches.  Set any of these to `'absent'` to
remove a line an earlier release wrote.

If you need to connect to a system that only supports older or weaker
algorithms, either:
  - Manage an entry for that specific host using an additional
    `ssh::client::host_config_entry`, or:
  - Connect to the client with custom ciphers specified by the command line
    option, `ssh -c`
    * You can see a list of ciphers that your ssh client supports with `ssh -Q
      cipher`.
    * See the [ssh man pages][ssh_man] for further information.

Either of the choices above is preferable to weakening the system-wide
client settings unnecessarily.

### Managing ssh_authorized_keys

You can manage users authorized_keys file using the ``ssh::authorized_keys``
class and the ``ssh::authorized_keys::keys`` hiera value.

```yaml
---
ssh::authorized_keys::keys:
  kelly: ssh-rsa skjfhslkdjfs...
  nick:
  - ssh-rsa sajhgfsaihd...
  - ssh-rsa jrklsahsgfs...
  mike:
    key: dlfkjsahh...
    type: ssh-rsa
    user: mlast
    target: /home/gitlab-runner/.ssh/authorized_keys
```


## Limitations

SIMP Puppet modules are generally intended to be used on a Red Hat Enterprise
Linux-compatible distribution.

## Development

Please read our [Contribution Guide][simp_contrib].

If you find any issues, they can be submitted to our
[JIRA](https://simp-project.atlassian.net).

To see a list of development tasks available for this module, run

      bundle exec rake -T

## Acceptance tests

To run the system tests, you need `Vagrant` installed.

You can then run the following to execute the acceptance tests:

```shell
   bundle exec rake beaker:suites
```

Some environment variables may be useful:

```shell
   BEAKER_debug=true
   BEAKER_destroy=onpass
   BEAKER_provision=no
   BEAKER_fips=yes
```

*  ``BEAKER_debug``: show the commands being run on the SUT and their output.
*  ``BEAKER_destroy=onpass`` prevent the machine destruction if the tests fail.
*  ``BEAKER_provision=no``: prevent the machine from being recreated.  This can
   save a lot of time while you're writing the tests.
*  ``BEAKER_fips=yes``:  Provision the SUTs in [FIPS mode][fips_mode].

### Environment variables specific to pupmod-simp-ssh

```shell
   SIMP_SSH_report_dir=/PATH/TO/DIRECTORY
```

* ``SIMP_SSH_report_dir``: If set to a valid directory, will record the Ciphers
  / MACs / kexalgorithms for each SSH server during the test.  This can be used
  to validate and update the information in the [Server
  ciphers](#server-ciphers) section.

[compliance_engine]: https://github.com/simp/rubygem-simp-compliance_engine
[crypto_policy]: https://github.com/simp/pupmod-simp-crypto_policy
[fips140_2]: https://csrc.nist.gov/publications/detail/fips/140/2/final
[ssh_man]: https://man.openbsd.org/ssh
[aug_ssh]: https://github.com/hercules-team/augeasproviders_ssh/
[aug_ssh__ssh_config]: https://github.com/hercules-team/augeasproviders_ssh#ssh_config-provider
[aug_ssh__sshd_config]: https://github.com/hercules-team/augeasproviders_ssh#sshd_config-provider
[simp_contrib]: https://simp.readthedocs.io/en/stable/contributors_guide/
[fips_mode]: https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/7/html/security_guide/chap-federal_standards_and_regulations#sec-Enabling-FIPS-Mode
