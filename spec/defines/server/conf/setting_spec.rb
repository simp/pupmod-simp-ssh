require 'spec_helper'

describe 'ssh::server::conf::setting' do
  let(:hiera_config) do
    File.expand_path('../../../fixtures/hieradata/hiera_compliance_engine.yaml', __dir__)
  end
  # The define requires Package['openssh-server'].
  let(:pre_condition) { 'include ssh::server' }
  let(:base_facts) { on_supported_os.first.last.merge(openssh_version: '8.0', fips_enabled: false, custom_hiera: 'none') }
  let(:dropin) { '/etc/ssh/sshd_config.d/00-simp.conf' }

  def facts_for(major)
    os = base_facts[:os].merge('release' => { 'major' => major, 'full' => "#{major}.0" })
    base_facts.merge(os: os)
  end

  context 'on EL9+' do
    let(:facts) { facts_for('9') }

    context 'with a first-wins keyword' do
      let(:title) { 'PermitRootLogin' }
      let(:params) { { value: 'no' } }

      it { is_expected.to compile.with_all_deps }
      it {
        is_expected.to contain_sshd_config('PermitRootLogin')
          .with_value('no')
          .with_target(dropin)
          .with_notify(nil)
          .that_requires(['Package[openssh-server]', "File[#{dropin}]"])
      }
      it {
        is_expected.to contain_file(dropin).with(
          ensure: 'file',
          owner: 'root',
          group: 'root',
          mode: '0600',
          selinux_ignore_defaults: true,
        )
      }
    end

    context 'with several keywords' do
      let(:title) { 'PermitRootLogin' }
      let(:params) { { value: 'no' } }
      let(:pre_condition) { "include ssh::server\nssh::server::conf::setting { 'X11Forwarding': value => 'no' }" }

      it 'declares the drop-in once' do
        expect(catalogue.resources.count { |r| r.type == 'File' && r.title == dropin }).to eq(1)
      end
    end

    ['Port', 'AllowUsers', 'Ciphers'].each do |key|
      context "with #{key}" do
        let(:title) { key }
        let(:params) { { value: ['x'] } }

        it { is_expected.to contain_sshd_config(key).without_target }
        it { is_expected.not_to contain_file(dropin) }
      end
    end
  end

  context 'on EL8' do
    let(:facts) { facts_for('8') }
    let(:title) { 'PermitRootLogin' }
    let(:params) { { value: 'no' } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_sshd_config('PermitRootLogin').without_target.that_requires('Package[openssh-server]') }
    it { is_expected.not_to contain_file(dropin) }
  end
end
