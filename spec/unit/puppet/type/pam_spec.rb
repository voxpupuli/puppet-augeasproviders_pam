#!/usr/bin/env rspec
# frozen_string_literal: true

require 'spec_helper'

describe Puppet::Type.type(:pam) do
  def pam(arguments)
    described_class.new(
      title: 'Test pam_test.so',
      service: 'system-auth',
      type: 'auth',
      control: 'required',
      module: 'pam_test.so',
      arguments: arguments,
    )
  end

  describe 'arguments' do
    ['nullok', 'retry=3', 'type=', '[default=die]', '[query=select user from users where name=%u]'].each do |argument|
      it "accepts #{argument}" do
        expect { pam([argument]) }.not_to raise_error
      end
    end

    ['nullok try_first_pass', "nullok\ttry_first_pass", 'nullok#comment', '', '[unclosed', "[new\nline]"].each do |argument|
      it "rejects #{argument.inspect}" do
        expect { pam([argument]) }.to raise_error(Puppet::ResourceError, %r{Invalid argument})
      end
    end
  end
end
