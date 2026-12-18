# frozen_string_literal: true

require 'spec_helper_acceptance'

describe 'pam' do
  def pam_manifest(service, position)
    <<~PUPPET
      pam { 'Add pam_test.so to #{service} auth':
        ensure   => present,
        service  => '#{service}',
        type     => 'auth',
        control  => 'sufficient',
        module   => 'pam_test.so',
        position => '#{position}',
      }
    PUPPET
  end

  before(:all) do
    shell("printf 'auth required pam_env.so\\nauth required pam_deny.so\\n' > /etc/pam.d/puppet-test")
  end

  context 'with ensure => present' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Set pam_unix in puppet-test auth':
            ensure    => present,
            service   => 'puppet-test',
            type      => 'auth',
            control   => 'sufficient',
            module    => 'pam_unix.so',
            arguments => ['nullok', 'try_first_pass'],
            position  => 'before module pam_deny.so',
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test') do
      its(:content) { is_expected.to match(%r{^auth\s+required\s+pam_env\.so\nauth\s+sufficient\s+pam_unix\.so\s+nullok\s+try_first_pass\nauth\s+required\s+pam_deny\.so$}) }
    end
  end

  context 'with ensure => absent' do
    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Remove pam_unix from puppet-test auth':
            ensure  => absent,
            service => 'puppet-test',
            type    => 'auth',
            module  => 'pam_unix.so',
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test') do
      its(:content) { is_expected.not_to match(%r{pam_unix}) }
      its(:content) { is_expected.to match(%r{^auth\s+required\s+pam_deny\.so$}) }
    end
  end

  context 'with ensure => absent and no type' do
    before(:all) do
      shell("printf 'auth sufficient pam_sss.so\\nauth required pam_deny.so\\naccount sufficient pam_sss.so\\nsession optional pam_sss.so\\n' > /etc/pam.d/puppet-test-absent-all")
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Remove all pam_sss from puppet-test-absent-all':
            ensure  => absent,
            service => 'puppet-test-absent-all',
            module  => 'pam_sss.so',
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test-absent-all') do
      its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_deny\.so\n\z}) }
    end
  end

  context 'when changing an existing entry in place' do
    before(:all) do
      shell("printf 'auth required pam_env.so\\nauth required pam_unix.so nullok\\nauth required pam_deny.so\\n' > /etc/pam.d/puppet-test-update")
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Update pam_unix in puppet-test-update auth':
            ensure    => present,
            service   => 'puppet-test-update',
            type      => 'auth',
            control   => 'sufficient',
            module    => 'pam_unix.so',
            arguments => ['nullok', 'try_first_pass'],
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test-update') do
      its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+sufficient[ \t]+pam_unix\.so[ \t]+nullok[ \t]+try_first_pass\nauth[ \t]+required[ \t]+pam_deny\.so\n\z}) }
    end
  end

  context 'with a complex control' do
    before(:all) do
      shell("printf 'auth [success=1 default=ignore] pam_unix.so nullok\\nauth requisite pam_deny.so\\n' > /etc/pam.d/puppet-test-complex-control")
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Update pam_unix in puppet-test-complex-control auth':
            ensure    => present,
            service   => 'puppet-test-complex-control',
            type      => 'auth',
            control   => '[success=1 default=ignore]',
            module    => 'pam_unix.so',
            arguments => ['try_first_pass'],
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test-complex-control') do
      its(:content) { is_expected.to match(%r{\Aauth[ \t]+\[success=1 default=ignore\][ \t]+pam_unix\.so[ \t]+try_first_pass\nauth[ \t]+requisite[ \t]+pam_deny\.so\n\z}) }
    end
  end

  context 'with control_is_param => true' do
    before(:all) do
      shell("printf 'auth required pam_faillock.so preauth\\nauth [default=die] pam_faillock.so authfail\\n' > /etc/pam.d/puppet-test-control-param")
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Set preauth pam_faillock in puppet-test-control-param auth':
            ensure           => present,
            service          => 'puppet-test-control-param',
            type             => 'auth',
            control          => 'required',
            control_is_param => true,
            module           => 'pam_faillock.so',
            arguments        => ['preauth', 'audit'],
          }
          pam { 'Set authfail pam_faillock in puppet-test-control-param auth':
            ensure           => present,
            service          => 'puppet-test-control-param',
            type             => 'auth',
            control          => '[default=die]',
            control_is_param => true,
            module           => 'pam_faillock.so',
            arguments        => ['authfail', 'audit', 'deny=3'],
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test-control-param') do
      its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_faillock\.so[ \t]+preauth[ \t]+audit\nauth[ \t]+\[default=die\][ \t]+pam_faillock\.so[ \t]+authfail[ \t]+audit[ \t]+deny=3\n\z}) }
    end

    context 'when removing one of the entries' do
      it_behaves_like 'an idempotent resource' do
        let(:manifest) do
          <<~PUPPET
            pam { 'Remove authfail pam_faillock from puppet-test-control-param auth':
              ensure           => absent,
              service          => 'puppet-test-control-param',
              type             => 'auth',
              control          => '[default=die]',
              control_is_param => true,
              module           => 'pam_faillock.so',
            }
          PUPPET
        end
      end

      describe file('/etc/pam.d/puppet-test-control-param') do
        its(:content) { is_expected.not_to match(%r{default=die}) }
        its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_faillock\.so[ \t]+preauth[ \t]+audit\n\z}) }
      end
    end
  end

  context 'with position variants' do
    before(:all) do
      %w[before-first after-first before-last after-last xpath before-last-required].each do |variant|
        shell("printf 'auth required pam_env.so\\nauth requisite pam_deny.so\\nauth required pam_permit.so\\nauth optional pam_cap.so\\n' > /etc/pam.d/puppet-test-position-#{variant}")
      end
    end

    context 'with before first' do
      it_behaves_like 'an idempotent resource' do
        let(:manifest) { pam_manifest('puppet-test-position-before-first', 'before first') }
      end

      describe file('/etc/pam.d/puppet-test-position-before-first') do
        its(:content) { is_expected.to match(%r{\Aauth[ \t]+sufficient[ \t]+pam_test\.so\nauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+requisite[ \t]+pam_deny\.so\nauth[ \t]+required[ \t]+pam_permit\.so\nauth[ \t]+optional[ \t]+pam_cap\.so\n\z}) }
      end
    end

    context 'with after first' do
      it_behaves_like 'an idempotent resource' do
        let(:manifest) { pam_manifest('puppet-test-position-after-first', 'after first') }
      end

      describe file('/etc/pam.d/puppet-test-position-after-first') do
        its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+sufficient[ \t]+pam_test\.so\nauth[ \t]+requisite[ \t]+pam_deny\.so\nauth[ \t]+required[ \t]+pam_permit\.so\nauth[ \t]+optional[ \t]+pam_cap\.so\n\z}) }
      end
    end

    context 'with before last' do
      it_behaves_like 'an idempotent resource' do
        let(:manifest) { pam_manifest('puppet-test-position-before-last', 'before last') }
      end

      describe file('/etc/pam.d/puppet-test-position-before-last') do
        its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+requisite[ \t]+pam_deny\.so\nauth[ \t]+required[ \t]+pam_permit\.so\nauth[ \t]+sufficient[ \t]+pam_test\.so\nauth[ \t]+optional[ \t]+pam_cap\.so\n\z}) }
      end
    end

    context 'with after last' do
      it_behaves_like 'an idempotent resource' do
        let(:manifest) { pam_manifest('puppet-test-position-after-last', 'after last') }
      end

      describe file('/etc/pam.d/puppet-test-position-after-last') do
        its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+requisite[ \t]+pam_deny\.so\nauth[ \t]+required[ \t]+pam_permit\.so\nauth[ \t]+optional[ \t]+pam_cap\.so\nauth[ \t]+sufficient[ \t]+pam_test\.so\n\z}) }
      end
    end

    context 'with an xpath position' do
      it_behaves_like 'an idempotent resource' do
        let(:manifest) { pam_manifest('puppet-test-position-xpath', 'before *[type="auth" and module="pam_deny.so"]') }
      end

      describe file('/etc/pam.d/puppet-test-position-xpath') do
        its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+sufficient[ \t]+pam_test\.so\nauth[ \t]+requisite[ \t]+pam_deny\.so\nauth[ \t]+required[ \t]+pam_permit\.so\nauth[ \t]+optional[ \t]+pam_cap\.so\n\z}) }
      end
    end

    context 'with a control-qualified last position' do
      it_behaves_like 'an idempotent resource' do
        let(:manifest) { pam_manifest('puppet-test-position-before-last-required', 'before last required') }
      end

      describe file('/etc/pam.d/puppet-test-position-before-last-required') do
        its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+requisite[ \t]+pam_deny\.so\nauth[ \t]+sufficient[ \t]+pam_test\.so\nauth[ \t]+required[ \t]+pam_permit\.so\nauth[ \t]+optional[ \t]+pam_cap\.so\n\z}) }
      end
    end
  end

  context 'with ensure => positioned' do
    before(:all) do
      shell("printf 'auth sufficient pam_unix.so nullok\\nauth required pam_env.so\\nauth required pam_deny.so\\n' > /etc/pam.d/puppet-test-positioned")
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Move pam_unix to the end of puppet-test-positioned auth':
            ensure    => positioned,
            service   => 'puppet-test-positioned',
            type      => 'auth',
            control   => 'sufficient',
            module    => 'pam_unix.so',
            arguments => ['nullok'],
            position  => 'after last',
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test-positioned') do
      its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+required[ \t]+pam_deny\.so\nauth[ \t]+sufficient[ \t]+pam_unix\.so[ \t]+nullok\n\z}) }
    end
  end

  context 'with ensure => positioned and before first' do
    before(:all) do
      shell("printf 'auth required pam_env.so\\nauth sufficient pam_unix.so nullok\\nauth required pam_deny.so\\n' > /etc/pam.d/puppet-test-positioned-first")
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Move pam_unix to the start of puppet-test-positioned-first auth':
            ensure    => positioned,
            service   => 'puppet-test-positioned-first',
            type      => 'auth',
            control   => 'sufficient',
            module    => 'pam_unix.so',
            arguments => ['nullok'],
            position  => 'before first',
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test-positioned-first') do
      its(:content) { is_expected.to match(%r{\Aauth[ \t]+sufficient[ \t]+pam_unix\.so[ \t]+nullok\nauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+required[ \t]+pam_deny\.so\n\z}) }
    end
  end

  context 'with @include lines' do
    before(:all) do
      shell("printf '@include common-auth\\nauth required pam_env.so\\n@include common-account\\nauth required pam_deny.so\\n' > /etc/pam.d/puppet-test-include")
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Add pam_unix to puppet-test-include auth':
            ensure    => present,
            service   => 'puppet-test-include',
            type      => 'auth',
            control   => 'sufficient',
            module    => 'pam_unix.so',
            arguments => ['nullok'],
            position  => 'before module pam_deny.so',
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test-include') do
      its(:content) { is_expected.to match(%r{\A@include[ \t]+common-auth\nauth[ \t]+required[ \t]+pam_env\.so\n@include[ \t]+common-account\nauth[ \t]+sufficient[ \t]+pam_unix\.so[ \t]+nullok\nauth[ \t]+required[ \t]+pam_deny\.so\n\z}) }
    end
  end

  context 'with optional => true' do
    before(:all) do
      shell("printf 'session required pam_env.so\\n' > /etc/pam.d/puppet-test-optional")
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Add optional pam_motd to puppet-test-optional session':
            ensure    => present,
            service   => 'puppet-test-optional',
            type      => 'session',
            control   => 'optional',
            module    => 'pam_motd.so',
            optional  => true,
            position  => 'after last',
          }
        PUPPET
      end
    end

    describe file('/etc/pam.d/puppet-test-optional') do
      its(:content) { is_expected.to match(%r{\Asession[ \t]+required[ \t]+pam_env\.so\n-session[ \t]+optional[ \t]+pam_motd\.so\n\z}) }
    end

    context 'when removing the entry' do
      it 'removes the optional entry' do
        apply_manifest_on(default, <<~PUPPET, catch_failures: true)
          pam { 'Remove optional pam_motd from puppet-test-optional session':
            ensure  => absent,
            service => 'puppet-test-optional',
            type    => 'session',
            module  => 'pam_motd.so',
          }
        PUPPET
      end

      describe file('/etc/pam.d/puppet-test-optional') do
        its(:content) { is_expected.to match(%r{\Asession[ \t]+required[ \t]+pam_env\.so\n\z}) }
      end
    end
  end

  context 'with a target outside /etc/pam.d' do
    before(:all) do
      shell("printf 'auth required pam_env.so\\n' > /etc/pam-test.conf")
      shell('rm -f /etc/pam.d/puppet-test-target')
    end

    it_behaves_like 'an idempotent resource' do
      let(:manifest) do
        <<~PUPPET
          pam { 'Add pam_unix to /etc/pam-test.conf':
            ensure   => present,
            service  => 'puppet-test-target',
            target   => '/etc/pam-test.conf',
            type     => 'auth',
            control  => 'sufficient',
            module   => 'pam_unix.so',
            position => 'after last',
          }
        PUPPET
      end
    end

    describe file('/etc/pam-test.conf') do
      its(:content) { is_expected.to match(%r{\Aauth[ \t]+required[ \t]+pam_env\.so\nauth[ \t]+sufficient[ \t]+pam_unix\.so\n\z}) }
    end

    describe file('/etc/pam.d/puppet-test-target') do
      it { is_expected.not_to exist }
    end
  end

  context 'with the real common-auth service file' do
    before(:all) do
      shell('cp -p /etc/pam.d/common-auth /tmp/puppet-common-auth.orig')
    end

    after(:all) do
      shell('cp -p /tmp/puppet-common-auth.orig /etc/pam.d/common-auth')
    end

    let(:present_manifest) do
      <<~PUPPET
        pam { 'Add pam_test to common-auth':
          ensure   => present,
          service  => 'common-auth',
          type     => 'auth',
          control  => 'optional',
          module   => 'pam_test.so',
          position => 'after last',
        }
      PUPPET
    end

    let(:absent_manifest) do
      <<~PUPPET
        pam { 'Remove pam_test from common-auth':
          ensure  => absent,
          service => 'common-auth',
          type    => 'auth',
          module  => 'pam_test.so',
        }
      PUPPET
    end

    it 'adds an entry without touching the rest of the file' do
      apply_manifest_on(default, present_manifest, catch_failures: true)
      apply_manifest_on(default, present_manifest, catch_changes: true)

      expect(shell('grep -q pam_test.so /etc/pam.d/common-auth').exit_code).to eq(0)
      expect(shell('grep -v pam_test.so /etc/pam.d/common-auth | diff - /tmp/puppet-common-auth.orig').exit_code).to eq(0)
    end

    it 'removes the entry again and restores the original file' do
      apply_manifest_on(default, absent_manifest, catch_failures: true)
      apply_manifest_on(default, absent_manifest, catch_changes: true)

      expect(shell('diff /etc/pam.d/common-auth /tmp/puppet-common-auth.orig').exit_code).to eq(0)
    end
  end

  context 'with a service file generated by the type' do
    before(:all) do
      shell('rm -f /etc/pam.d/puppet-test-functional')
      begin
        install_package(default, 'pamtester')
      rescue StandardError => e
        logger.debug("pamtester is unavailable: #{e.message}")
      end
    end

    let(:manifest) do
      <<~PUPPET
        pam { 'Permit authentication for puppet-test-functional':
          ensure  => present,
          service => 'puppet-test-functional',
          type    => 'auth',
          control => 'required',
          module  => 'pam_permit.so',
        }
        pam { 'Permit account management for puppet-test-functional':
          ensure  => present,
          service => 'puppet-test-functional',
          type    => 'account',
          control => 'required',
          module  => 'pam_permit.so',
        }
      PUPPET
    end

    it 'creates the service file idempotently' do
      apply_manifest_on(default, manifest, catch_failures: true)
      apply_manifest_on(default, manifest, catch_changes: true)
    end

    it 'authenticates with pamtester' do
      skip 'pamtester is not installed' unless shell('command -v pamtester', acceptable_exit_codes: [0, 1]).exit_code.zero?

      result = shell('pamtester puppet-test-functional root authenticate < /dev/null')
      expect(result.exit_code).to eq(0)
    end
  end
end
