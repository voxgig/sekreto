# frozen_string_literal: true

# RUN: ruby test/test_text.rb
#
# A text whose bytes are not UTF-8 is read as the canonical port reads it,
# wherever it comes from. Each chain has a weaker store behind the one under
# test, so a text taken for an absent one shows.

require 'fileutils'
require 'json'
require 'minitest/autorun'
require 'tmpdir'

require_relative 'pluginhome'

pluginpath

require_relative '../lib/voxgig_sekreto'
require_relative '../lib/voxgig_sekreto/plugins'

BAD = "\uFFFD"

# What a secret holds after `tok-`, and the text the canonical port reads.
TEXTS = [
  ['good', "\xC3\xA9\xE2\x98\x83\xF0\x9F\x98\x80", "\u00E9\u2603\u{1F600}"],
  ['a byte order mark', "\xEF\xBB\xBFa", "\uFEFFa"],
  ['CR LF in the middle', "one\r\ntwo\rend", "one\r\ntwo\rend"],
  ['a lone FF', "\xFF", BAD],
  ['a letter of Latin-1', "\xE9a", "#{BAD}a"],
  ['cut at its end', "\xE2\x98", BAD],
  ['cut in the middle', "\xE2\x98a", "#{BAD}a"],
  ['four bytes, cut at three', "\xF0\x9F\x98", BAD],
  ['no lead byte', "\x80", BAD],
  ['overlong, two bytes', "\xC0\xAF", BAD * 2],
  ['overlong, three bytes', "\xE0\x80\xAF", BAD * 3],
  ['a surrogate', "\xED\xA0\x80", BAD * 3],
  ['past U+10FFFF', "\xF4\x90\x80\x80", BAD * 4],
  ['a lead byte of no sequence', "\xF5\x80\x80\x80", BAD * 4]
].map { |label, raw, text| [label, raw.b, text] }.freeze

class TestText < Minitest::Test
  def setup
    @dir = Dir.mktmpdir('sekreto-text')
    @held = [Encoding.default_external, Encoding.default_internal]
  end

  def teardown
    encodings(*@held)
    FileUtils.remove_entry(@dir)
  end

  def encodings(external, internal)
    warned = $VERBOSE
    $VERBOSE = nil
    Encoding.default_external = external
    Encoding.default_internal = internal
  ensure
    $VERBOSE = warned
  end

  # Whatever encodings the program around the library has chosen.
  def each_text
    [['UTF-8', nil], ['US-ASCII', nil], %w[ISO-8859-1 UTF-8], %w[UTF-8 ISO-8859-1]].each do |names|
      encodings(*names)
      TEXTS.each { |label, raw, text| yield "#{names.inspect} #{label}", raw, text }
    end
  end

  def put(name, raw, mode = 0o600)
    file = File.join(@dir, name)
    File.binwrite(file, raw)
    File.chmod(mode, file)
    file
  end

  def answer(spec, refuse = nil)
    VoxgigSekreto.sekreto(
      'plugins' => VoxgigSekreto::Plugins::ALL,
      'refuse' => refuse,
      'providers' => [
        spec, { 'kind' => 'memory', 'name' => 'weaker', 'values' => { 'API_TOKEN' => 'weaker' } }
      ]
    ).get('api.token')
  rescue StandardError => e
    "#{e.class}: #{e.message}"
  end

  def test_a_secret_file
    each_text do |label, raw, text|
      put('API_TOKEN', "tok-".b + raw + "\n".b)
      assert_equal "tok-#{text}", answer('kind' => 'file', 'dir' => @dir), label
    end
  end

  def test_a_dotenv_file
    each_text do |label, raw, text|
      next if raw.include?("\n".b)

      # The byte in the comment must not cost the file its key.
      file = put('.env', "# cl\xE9\nAPI_TOKEN=tok-".b + raw + "\n".b)
      assert_equal "tok-#{text}", answer('kind' => 'dotenv', 'file' => file), label
    end
  end

  def test_what_a_child_prints
    tool = put('tool', "#!/bin/sh\ncat \"$(dirname \"$0\")/out\"\n", 0o700)
    each_text do |label, raw, text|
      put('out', "tok-".b + raw + "\n".b)
      %w[boru secretspec].each do |kind|
        assert_equal "tok-#{text}", answer('kind' => kind, 'command' => tool), "#{kind}: #{label}"
      end
    end
  end

  def test_a_jwt_file
    file = put('jwt', "a.jwt\xFF\n".b)
    auth = { 'method' => 'kubernetes', 'role' => 'r', 'jwtfile' => file }
    spec = { 'kind' => 'hashicorp', 'addr' => 'https://vault.test', 'auth' => auth }
    asked = ->(method, url) { raise VoxgigSekreto::SekretoError, "asked #{method} #{url}" }
    assert_equal 'VoxgigSekreto::SekretoError: asked POST https://vault.test/v1/auth/kubernetes/login',
                 answer(spec, asked)
  end
end
