require 'spec_helper'

describe 'ssh::client' do
  on_supported_os.each do |os, os_facts|
    let(:facts) { os_facts }

    context "on #{os}" do
      context 'with default parameters' do
        # Reduced blast radius: a bare include installs the package and does
        # nothing else.
        it { is_expected.to create_class('ssh::client') }
        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_package('openssh-clients').with_ensure('installed') }
        it { is_expected.not_to create_ssh__client__host_config_entry('*') }
        it { is_expected.not_to contain_file('/etc/ssh/ssh_config') }
        it { is_expected.not_to contain_file('/etc/ssh/ssh_known_hosts') }
        it { is_expected.not_to contain_class('haveged') }
        it { is_expected.not_to contain_class('rngd') }
      end

      context 'with add_default_entry = true' do
        let(:params) { { add_default_entry: true } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to create_ssh__client__host_config_entry('*') }
        it { is_expected.to contain_file('/etc/ssh/ssh_config').that_requires('Package[openssh-clients]') }
        it { is_expected.to contain_file('/etc/ssh/ssh_known_hosts') }
        it { is_expected.not_to contain_ssh_config('zzzz98_st____Ciphers') }
        it { is_expected.not_to contain_ssh_config('zzzz98_st____MACs') }
      end

      context 'with add_default_entry and module-wide algorithms set' do
        let(:params) do
          {
            add_default_entry: true,
            ciphers: ['aes256-gcm@openssh.com'],
            macs: 'absent',
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_ssh_config('zzzz98_st____Ciphers').with_value(['aes256-gcm@openssh.com']).with_host('*') }
        it { is_expected.to contain_ssh_config('zzzz98_st____MACs').with_ensure('absent').with_host('*') }

        context 'with another host entry' do
          let(:pre_condition) do
            <<~PP
              ssh::client::host_config_entry { 'old.example.com': }
              ssh::client::host_config_entry { 'own.example.com':
                ciphers => ['aes128-ctr'],
                macs    => ['hmac-sha2-512'],
              }
            PP
          end

          it 'applies the module-wide values to entries that do not set their own' do
            is_expected.to contain_ssh_config('old.example.com__Ciphers').with_value(['aes256-gcm@openssh.com']).with_host('old.example.com')
            is_expected.to contain_ssh_config('old.example.com__MACs').with_ensure('absent').with_host('old.example.com')
          end

          it "keeps an entry's own values" do
            is_expected.to contain_ssh_config('own.example.com__Ciphers').with_value(['aes128-ctr'])
            is_expected.to contain_ssh_config('own.example.com__MACs').with_value(['hmac-sha2-512']).with_ensure('present')
          end
        end
      end

      context 'with ssh_config_entries' do
        # The vendor client drop-ins wrap their settings in `Match final all`,
        # which the ssh_config type cannot edit -- the documented shape is a
        # drop-in of our own that ssh reads first.
        let(:pre_condition) { "file { '/etc/ssh-entries-test': ensure => file }" }
        let(:params) do
          {
            ssh_config_entries: {
              'simp GSSAPIAuthentication' => {
                'key'    => 'GSSAPIAuthentication',
                'value'  => 'no',
                'target' => '/etc/ssh/ssh_config.d/00-simp.conf',
              },
              'simp ForwardX11Trusted' => {
                'key'     => 'ForwardX11Trusted',
                'value'   => 'no',
                'target'  => '/etc/ssh/ssh_config.d/00-simp.conf',
                'require' => 'File[/etc/ssh-entries-test]',
              },
            },
          }
        end

        it { is_expected.to compile.with_all_deps }
        it {
          is_expected.to contain_ssh_config('simp GSSAPIAuthentication')
            .with_key('GSSAPIAuthentication')
            .with_value('no')
            .with_target('/etc/ssh/ssh_config.d/00-simp.conf')
            .that_requires('Package[openssh-clients]')
        }
        # An entry-supplied `require` is merged with -- never replaces -- the
        # package dependency.
        it {
          is_expected.to contain_ssh_config('simp ForwardX11Trusted')
            .that_requires('Package[openssh-clients]')
            .that_requires('File[/etc/ssh-entries-test]')
        }
        # Everything else stays reduced-blast-radius.
        it { is_expected.not_to create_ssh__client__host_config_entry('*') }
        it { is_expected.not_to contain_file('/etc/ssh/ssh_config') }
      end

      context 'with haveged enabled (deprecated)' do
        let(:params) { { haveged: true } }

        it { is_expected.to contain_class('haveged') }
        it { is_expected.not_to contain_class('rngd') }
      end

      context 'with rngd enabled' do
        let(:params) { { rngd: true } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_class('rngd') }
        it { is_expected.to contain_package('rng-tools') }
        it { is_expected.not_to contain_service('rngd') }
        it { is_expected.not_to contain_class('haveged') }
      end
    end
  end
end
