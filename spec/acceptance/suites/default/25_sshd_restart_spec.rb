require 'spec_helper_acceptance'

test_name 'sshd restart on configuration change'

# With the service managed, a change to any setting ssh::server::conf manages
# restarts sshd in the same run, so the running daemon uses what `sshd -T`
# reports.  While sshd runs, every run checks the configuration with
# `sshd -t`: an invalid value fails the run with the `sshd -t` error, leaves
# the running daemon (and its old configuration) in place, and keeps failing
# later runs until it is corrected.
describe 'sshd restart on configuration change' do
  let(:manifest) { "include 'ssh'" }

  def hieradata(extra = {})
    {
      'ssh::server::service_ensure' => 'running',
      'ssh::server::service_enable' => true,
    }.merge(extra)
  end

  def sshd_pid(host)
    on(host, 'systemctl show --property MainPID --value sshd').stdout.strip
  end

  hosts.each do |host|
    context "on #{host.hostname}" do
      let(:ciphers) do
        on(host, %(sshd -T 2>/dev/null | awk '/^ciphers /{print $2}')).stdout.strip.split(',')
      end

      it 'applies with the service managed' do
        set_hieradata_on(host, hieradata('ssh::server::conf::maxauthtries' => 5))
        apply_manifest_on(host, manifest, catch_failures: true)
        apply_manifest_on(host, manifest, catch_changes: true)
      end

      it 'restarts sshd when a setting changes' do
        pid = sshd_pid(host)

        set_hieradata_on(host, hieradata('ssh::server::conf::maxauthtries' => 4))
        apply_manifest_on(host, manifest, catch_failures: true)

        expect(sshd_pid(host)).not_to eq(pid)
        on(host, 'systemctl is-active sshd')
      end

      it 'does not restart sshd when the new configuration is invalid' do
        valid_ciphers = ciphers
        pid = sshd_pid(host)

        set_hieradata_on(host, hieradata(
          'ssh::server::conf::maxauthtries' => 4,
          'ssh::server::conf::ciphers'      => ['not-a-cipher'],
        ))
        result = apply_manifest_on(host, manifest, expect_failures: true)

        expect(result.stderr + result.stdout).to include('not-a-cipher')
        on(host, 'systemctl is-active sshd')
        expect(sshd_pid(host)).to eq(pid)

        # Nothing changes on the next run, but it still fails with the error.
        result = apply_manifest_on(host, manifest, expect_failures: true)
        expect(result.stderr + result.stdout).to include('not-a-cipher')
        expect(sshd_pid(host)).to eq(pid)

        # The invalid value stays on disk until it is replaced.
        set_hieradata_on(host, hieradata(
          'ssh::server::conf::maxauthtries' => 4,
          'ssh::server::conf::ciphers'      => valid_ciphers,
        ))
        apply_manifest_on(host, manifest, catch_failures: true)
        on(host, 'sshd -t')
        expect(sshd_pid(host)).not_to eq(pid)
      end

      it 'stops managing Ciphers' do
        set_hieradata_on(host, hieradata(
          'ssh::server::conf::maxauthtries'   => 4,
          'ssh::server::conf::remove_entries' => ['Ciphers'],
        ))
        apply_manifest_on(host, manifest, catch_failures: true)
        on(host, 'sshd -t')
      end
    end
  end
end
