require 'spec_helper'

describe 'ssh::crypto_policy' do
  on_supported_os.each do |os, os_facts|
    context "on #{os}" do
      let(:facts) do
        os_facts.merge(
          crypto_policy_state: {
            'global_policy' => 'DEFAULT',
            'global_policy_applied' => true,
            'global_policies_available' => ['DEFAULT', 'FIPS', 'LEGACY'],
            'sub_policies_available' => ['NO-SHA1', 'OSPP'],
          },
        )
      end

      context 'with default parameters' do
        it { is_expected.to compile.with_all_deps }
        it { is_expected.not_to contain_class('crypto_policy') }
      end

      context 'with manage => true' do
        let(:params) { { manage: true } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_class('crypto_policy') }
      end
    end
  end
end
