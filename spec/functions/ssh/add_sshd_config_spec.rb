require 'spec_helper'

# The function declares `ssh::server::conf::setting`; what that writes is
# covered in spec/defines/server/conf/setting_spec.rb.
describe 'ssh::add_sshd_config' do
  key_info = {
    'string'  => [ 'AuthorizedKeysFile', '/etc/ssh/local_keys/%u' ],
    'array'   => [ 'AcceptEnv', [ 'LANG', 'LC_CTYPE' ] ],
    'integer' => [ 'ClientAliveCountMax', 0 ],
  }

  def setting(key)
    catalogue.resource('Ssh::Server::Conf::Setting', key)
  end

  context 'with undef remove_keys' do
    key_info.each do |type, (key, value)|
      it "declares the setting with #{type} value" do
        is_expected.to run.with_params(key, value, nil)
        expect(setting(key)).not_to be_nil
        expect(setting(key)[:value]).to eq(value)
      end
    end
  end

  context 'with remove_keys no match' do
    it 'declares the setting' do
      is_expected.to run.with_params('ClientAliveCountMax', 1, [ 'AcceptEnv', 'AuthorizedKeysFile' ])
      expect(setting('ClientAliveCountMax')[:value]).to eq(1)
    end
  end

  context 'with remove_keys match' do
    it 'does not declare the setting' do
      is_expected.to run.with_params('ClientAliveCountMax', 1, [ 'AcceptEnv', 'ClientAliveCountMax' ])
      expect(setting('ClientAliveCountMax')).to be_nil
    end
  end

  # sshd keywords are case-insensitive.
  context 'with remove_keys matching in a different case' do
    it 'does not declare the setting' do
      is_expected.to run.with_params('ClientAliveCountMax', 1, ['clientalivecountmax'])
      expect(setting('ClientAliveCountMax')).to be_nil
    end
  end

  context 'with an undef value' do
    it 'does not declare the setting' do
      is_expected.to run.with_params('ClientAliveCountMax', nil, nil)
      expect(setting('ClientAliveCountMax')).to be_nil
    end
  end

  context 'resources_to_notify' do
    let(:facts) { on_supported_os.first.last.merge(openssh_version: '8.0', fips_enabled: false, timezone_file: '/etc/localtime') }

    context 'without ssh::server' do
      it 'notifies nothing by default' do
        is_expected.to run.with_params('ClientAliveCountMax', 1, nil)
        expect(setting('ClientAliveCountMax')[:notify]).to eq([])
      end
    end

    context 'with the sshd service unmanaged' do
      let(:pre_condition) { 'include ssh::server' }

      it 'notifies nothing by default' do
        is_expected.to run.with_params('ClientAliveCountMax', 1, nil)
        expect(setting('ClientAliveCountMax')[:notify]).to eq([])
      end
    end

    context 'with the sshd service managed' do
      let(:pre_condition) { "class { 'ssh::server': service_ensure => 'running', service_enable => true }" }

      it 'notifies the service by default' do
        is_expected.to run.with_params('ClientAliveCountMax', 1, nil)
        expect(setting('ClientAliveCountMax')[:notify].map(&:to_s)).to eq(['Service[sshd]'])
      end

      it 'notifies nothing when given []' do
        is_expected.to run.with_params('ClientAliveCountMax', 1, nil, [])
        expect(setting('ClientAliveCountMax')[:notify]).to eq([])
      end
    end
  end
end
