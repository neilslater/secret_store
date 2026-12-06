# frozen_string_literal: true

require 'spec_helper'
require 'open3'

describe SecretStore do
  let(:console_file) { File.join(test_directory, 'console') }
  let(:helpers_file) { File.join(test_directory, 'console_helpers.rb') }
  let(:command) { [RbConfig.ruby, "-I#{File.expand_path('../lib', __dir__)}", console_file] }
  let(:session) { ConsoleSession.new(command: command, skip_helpers: false) }

  before { FileUtils.cp(File.expand_path('../bin/console', __dir__), console_file) }

  it 'starts normally without a helper file' do
    _, status = session.run
    expect(status).to be_success
  end

  context 'with a valid helper file' do
    before do
      File.write(helpers_file, <<~RUBY)
        raise 'Built-in helpers missing' unless respond_to?(:read_secret)
        puts 'Personal helpers loaded'
        def personal_test_secret
          read_secret('example')
        end
      RUBY
    end

    it 'loads adjacent helpers before authentication and makes methods available in IRB', :aggregate_failures do
      output, status = session.run(steps: [['>', 'personal_test_secret']])
      expect(status).to be_success
      expect(output).to include(primary_plaintext)
      expect(output).to match(/Personal helpers loaded.*Password:/m)
      expect(session.artifacts).to eq('rc-marker' => false, 'history' => false, 'wrong.dat' => false)
    end
  end

  it 'can bypass a broken helper file' do
    File.write(helpers_file, "raise 'Helpers must be skipped'")
    _, status = ConsoleSession.new(command: command).run
    expect(status).to be_success
  end

  { 'syntax error' => ['def unfinished(', 'SyntaxError'],
    'runtime error' => ["raise 'Broken personal helper'", 'Broken personal helper'] }.each do |kind, (source, message)|
    it "reports a helper #{kind} before requesting a password", :aggregate_failures do
      File.write(helpers_file, source)
      output, status = Open3.capture2e({ 'SECRET_STORE_SKIP_HELPERS' => nil }, *command, stdin_data: '')
      expect(status).not_to be_success
      expect(output).to include(message, helpers_file)
      expect(output).not_to include('Password:')
    end
  end
end
