require 'spec_helper'
require 'yaml'
require 'set'

# Every sshd_config setting restarts sshd when it changes, either because it
# is contained (at any depth) in `Class[Ssh::Server::Conf]`, which the managed
# `Service['sshd']` subscribes to, or because it notifies the service itself.
# Resources declared inside a function are contained in `Class[main]`, where
# the subscription does not reach them.
shared_examples 'a catalog that restarts sshd on any sshd_config change' do
  it 'restarts sshd when any sshd_config setting changes' do
    contained = Set.new
    queue = [catalogue.resource('Class', 'Ssh::Server::Conf')]
    until queue.empty?
      catalogue.adjacent(queue.shift, direction: :out).each do |child|
        queue << child if contained.add?(child)
      end
    end

    not_restarting = catalogue.resources.select { |r| r.type.start_with?('Sshd_config') }.reject do |r|
      contained.include?(r) || [r[:notify]].flatten.compact.map(&:to_s).include?('Service[sshd]')
    end
    expect(not_restarting.map(&:ref)).to be_empty
  end
end

# Proves that enabling the bundled `simp:defaults` compliance_engine profile
# restores the pre-9.0.0 behavior of `include ssh` (service management,
# hardening defaults, client algorithm cleanup, and the SIMP integrations).
describe 'ssh' do
  let(:hiera_config) do
    File.expand_path('../fixtures/hieradata/hiera_compliance_engine.yaml', __dir__)
  end

  context 'with the simp:defaults profile enforced' do
    on_supported_os.each do |os, os_facts|
      context "on #{os}" do
        let(:facts) do
          os_facts.merge(
            openssh_version: '8.0',
            timezone_file: '/etc/localtime',
            fips_enabled: false,
            custom_hiera: 'simp_defaults_enforced',
          )
        end

        it { is_expected.to compile.with_all_deps }

        # Service management restored
        it {
          is_expected.to contain_service('sshd').with(
            ensure: 'running',
            enable: true,
          )
        }
        it { is_expected.to contain_user('sshd') }
        it { is_expected.to contain_group('sshd') }
        it { is_expected.to create_file('/var/empty/sshd') }
        it { is_expected.to create_file('/etc/ssh/sshd_config') }

        it_behaves_like 'a catalog that restarts sshd on any sshd_config change'

        # Hardening defaults restored
        it { is_expected.to contain_sshd_config('PermitRootLogin').with_value('no') }
        it { is_expected.to contain_sshd_config('PasswordAuthentication').with_value('yes') }
        it { is_expected.to contain_sshd_config('Port').with_value([22]) }
        it { is_expected.to contain_sshd_config('Banner').with_value('/etc/issue.net') }
        it { is_expected.to contain_sshd_config('MaxAuthTries').with_value('6') }
        it { is_expected.to contain_sshd_config('ClientAliveCountMax').with_value('1') }
        it { is_expected.to contain_sshd_config('UsePAM').with_value('yes') }
        it { is_expected.to contain_sshd_config('X11Forwarding').with_value('no') }
        it { is_expected.to contain_sshd_config_subsystem('sftp') }

        # Algorithms are left to the system crypto policy
        ['Ciphers', 'MACs', 'KexAlgorithms'].each do |key|
          it { is_expected.not_to contain_sshd_config(key) }
        end
        it { is_expected.to contain_ssh_config('zzzz98_st____Ciphers').with_ensure('absent') }
        it { is_expected.to contain_ssh_config('zzzz98_st____MACs').with_ensure('absent') }

        # ...restricted with the SIMP-SSH sub-policy instead
        it { is_expected.to contain_class('crypto_policy') }
        it 'adds the SIMP-SSH sub-policy' do
          content = catalogue.resource('Class', 'crypto_policy')[:custom_subpolicies]['SIMP-SSH']['content']
          expect(content).to include('cipher@SSH = -AES-256-CBC -AES-192-CBC -AES-128-CBC -3DES-CBC')
          expect(content).to include('mac@SSH = -HMAC-SHA1 -UMAC-128 -UMAC-64')
          expect(content).to include('hash@SSH = -SHA1')
        end

        # Client default Host entry restored
        it { is_expected.to create_ssh__client__host_config_entry('*') }
        it { is_expected.to contain_file('/etc/ssh/ssh_config') }

        # SIMP integrations restored (the firewall follows simp_options::firewall;
        # see the firewall contexts below)
        it { is_expected.to contain_class('rngd') }
        it { is_expected.to contain_service('rngd').with_ensure('running').with_enable(true) }
        it { is_expected.not_to contain_class('haveged') }
        it { is_expected.to create_pki__copy('sshd') }

        # Deliberately unmanaged by the profile: the old default was IPA-aware,
        # so pinning either value would be wrong for someone (see checks.yaml).
        it { is_expected.not_to contain_sshd_config('GSSAPIAuthentication') }
      end
    end
  end

  context 'firewall integration follows simp_options::firewall' do
    let(:os_facts) { on_supported_os.first.last }
    let(:base_facts) do
      os_facts.merge(
        openssh_version: '8.0',
        timezone_file: '/etc/localtime',
        fips_enabled: false,
      )
    end

    context 'with the key unset (simp_options module data supplies false)' do
      let(:facts) { base_facts.merge(custom_hiera: 'simp_defaults_enforced') }

      it { is_expected.to compile.with_all_deps }
      it { is_expected.to contain_class('ssh::server::conf').with_firewall(false) }
      it { is_expected.not_to contain_class('iptables') }
    end

    context 'with simp_options::firewall: true' do
      let(:facts) { base_facts.merge(custom_hiera: 'simp_defaults_firewall_true') }

      it { is_expected.to compile.with_all_deps }
      it { is_expected.to contain_class('ssh::server::conf').with_firewall(true) }
      it { is_expected.to contain_class('iptables') }
    end

    context 'with simp_options::firewall: true and ssh::server::conf::firewall: false' do
      let(:facts) { base_facts.merge(custom_hiera: 'simp_defaults_firewall_true_ssh_false') }

      it { is_expected.to compile.with_all_deps }
      it { is_expected.to contain_class('ssh::server::conf').with_firewall(false) }
    end
  end

  context 'with the profile enforced in FIPS mode' do
    let(:os_facts) { on_supported_os.first.last }
    let(:facts) do
      os_facts.merge(
        openssh_version: '8.0',
        timezone_file: '/etc/localtime',
        fips_enabled: true,
        custom_hiera: 'simp_defaults_enforced',
      )
    end

    it { is_expected.to compile.with_all_deps }
    ['Ciphers', 'MACs', 'KexAlgorithms'].each do |key|
      it { is_expected.not_to contain_sshd_config(key) }
    end
    it { is_expected.to contain_ssh_config('zzzz98_st____Ciphers').with_ensure('absent') }
    it { is_expected.to contain_ssh_config('zzzz98_st____MACs').with_ensure('absent') }
  end

  context 'with an explicit site override on top of the profile' do
    let(:os_facts) { on_supported_os.first.last }
    let(:facts) do
      os_facts.merge(
        openssh_version: '8.0',
        timezone_file: '/etc/localtime',
        fips_enabled: false,
        custom_hiera: 'simp_defaults_with_override',
      )
    end

    it { is_expected.to compile.with_all_deps }

    # The site Hiera value (permitrootlogin: true) sits above the profile, so it
    # must win.  This guards that the profile is at *middle* Hiera priority.
    it { is_expected.to contain_sshd_config('PermitRootLogin').with_value('yes') }
  end

  # A `sshd_config_entries` entry is contained in its own
  # `ssh::server::sshd_config_entry`, and notifies the service directly.
  context 'with the profile enforced and a site sshd_config entry' do
    let(:facts) do
      on_supported_os.first.last.merge(
        openssh_version: '8.0',
        timezone_file: '/etc/localtime',
        fips_enabled: false,
        custom_hiera: 'simp_defaults_with_sshd_config_entry',
      )
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_sshd_config('gitlab AuthorizedKeysFile').that_notifies('Service[sshd]') }
    it_behaves_like 'a catalog that restarts sshd on any sshd_config change'
  end

  # Parity guard: every check the profile ships must actually reach its class
  # parameter under enforcement.  Iterating the profile's own check list keeps
  # checks.yaml and the manifests honest with each other — a check whose
  # parameter is renamed/removed, or whose value stops resolving, fails here
  # instead of drifting silently.  (The converse — a *new* parameter gaining a
  # non-undef default without a profile check — is prevented by policy: 9.0.0
  # defaults everything to undef.)
  context 'profile/manifest parity' do
    profile_checks = YAML.safe_load(
      File.read(File.expand_path('../../SIMP/compliance_profiles/checks.yaml', __dir__)),
    )['checks']

    let(:os_facts) { on_supported_os.first.last }
    let(:facts) do
      os_facts.merge(
        openssh_version: '8.0',
        timezone_file: '/etc/localtime',
        custom_hiera: 'simp_defaults_enforced',
      )
    end

    profile_checks.each do |name, check|
      it "pins #{check['settings']['parameter']} to the profile value (#{name})" do
        klass, _sep, param = check['settings']['parameter'].rpartition('::')
        value = check['settings']['value']
        # An alias() check resolves from simp_options::firewall, which the
        # simp_options module data sets to false when the key is unset.
        value = false if value.is_a?(String) && value.start_with?('%{alias(')
        is_expected.to contain_class(klass).with(param => value)
      end
    end
  end
end
