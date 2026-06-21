# frozen_string_literal: true
#
# RSpec verification for GHSA-v222-6mr4-qj29
# Path Traversal via nil jail in resolve_target_path
#
# BEFORE the fix (nil jail):
#   normalize_system_path(target, reader.dir, nil, ...) allowed path traversal
#   because nil jail means no directory restriction in UNSAFE mode.
#
# AFTER the fix (base_dir as jail):
#   normalize_system_path(target, reader.dir, reader.document.base_dir, ...)
#   enforces that resolved paths stay within base_dir.
#
# Run: bundle exec rspec spec/path_traversal_spec.rb

require_relative 'spec_helper'
require 'asciidoctor/include_ext/include_processor'
require 'tmpdir'

describe 'GHSA-v222-6mr4-qj29: Path Traversal' do
  let(:processor) { Asciidoctor::IncludeExt::IncludeProcessor.new }
  let(:base_dir) { Dir.mktmpdir('asciidoc_jail') }

  after { FileUtils.rm_rf(base_dir) }

  before do
    processor.define_singleton_method(:freeze) { self }
  end

  context 'in UNSAFE mode (default for CLI)' do
    let(:options) do
      processor_ = processor
      {
        safe: :unsafe,
        header_footer: false,
        base_dir: base_dir,
        extensions: proc { include_processor processor_ },
      }
    end

    it 'blocks reading /etc/passwd via absolute path (fix verified)' do
      output = Asciidoctor.convert("include::/etc/passwd[]", **options)

      # With the fix, absolute path traversal is blocked by base_dir jail
      expect(output).not_to include('root:')
    end

    it 'blocks reading files outside base_dir via relative traversal (fix verified)' do
      secret_dir = Dir.mktmpdir('asciidoc_secret')
      secret_file = File.join(secret_dir, 'secret.txt')
      File.write(secret_file, 'PATH_TRAVERSAL_PROOF')

      traversal = "../../../../../../../../..#{secret_file}"
      output = Asciidoctor.convert("include::#{traversal}[]", **options)

      # With the fix, relative path traversal is blocked by base_dir jail
      expect(output).not_to include('PATH_TRAVERSAL_PROOF')

      FileUtils.rm_rf(secret_dir)
    end

    it 'still allows including files within base_dir' do
      # Ensure legitimate includes still work
      allowed_file = File.join(base_dir, 'allowed.adoc')
      File.write(allowed_file, 'LEGITIMATE_INCLUDE_CONTENT')

      output = Asciidoctor.convert("include::allowed.adoc[]", **options)

      expect(output).to include('LEGITIMATE_INCLUDE_CONTENT')
    end
  end
end
