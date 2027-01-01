# frozen_string_literal: true

# RUN: ruby test/test_env.rb
#
# The environment is read as UTF-8 whatever the locale.
#
# Ruby takes its locale when it starts, so each setting is a child ruby,
# started with variables given as bytes. The child asks an `env` store for
# each row and prints what came back: the encoding Ruby says the text has,
# and its code points. The ones this file expects are written out in it.

require 'json'
require 'minitest/autorun'
require 'open3'
require 'rbconfig'

require_relative 'pluginhome'

HERE = File.dirname(File.expand_path(__FILE__))

# The child's variables in order: name, value. A name another begins with
# comes after it, where a loose match shows.
ENTRIES = [
  ['API_TOKEN_2', 'second'],
  ['API_TOKEN', "tok-\xC3\xA9\xE2\x98\x83\xF0\x9F\x98\x80"],
  ['API', 'short'],
  ['EQ_TOKEN', 'a=b=='],
  ['EMPTY_TOKEN', ''],
  ["\xC3\x89_API_TOKEN", "named-\xC3\xA9"],
  ['BAD_FF', "tok-\xFF"],
  ['BAD_CUT', "a\xE2\x98"],
  ['BAD_LONE', "\xED\xA0\x80z"]
].map { |name, value| [name.b, value.b] }.freeze

# A label, the store's prefix, the secret's name, and the answer's code
# points in hex, or `miss`. They are the canonical's in every setting.
ROWS = [
  ['value', '', 'api.token', '74 6F 6B 2D E9 2603 1F600'],
  ['longer', '', 'api.token.2', '73 65 63 6F 6E 64'],
  ['shorter', '', 'api', '73 68 6F 72 74'],
  ['equals', '', 'eq.token', '61 3D 62 3D 3D'],
  ['empty', '', 'empty.token', ''],
  ['name', "\u00C9_", 'api.token', '6E 61 6D 65 64 2D E9'],
  ['unset', '', 'api.toke', 'miss'],
  ['badff', '', 'bad.ff', '74 6F 6B 2D FFFD'],
  ['badcut', '', 'bad.cut', '61 FFFD'],
  ['badlone', '', 'bad.lone', 'FFFD FFFD FFFD 7A']
].freeze

# Labels of the child's own rows, and the answer with the encoding Ruby
# says it has. Each puts another object in ENV's place or has Ruby turn
# what it reads into an encoding of the program's choice. API_TOKEN is
# really set in all of them.
STUBBED = [
  ['held', 'UTF-8 62 79 20 73 74 75 62'],
  ['held, past ASCII', 'UTF-8 74 6F 6B 2D E9'],
  ['held, in Latin-1', 'ISO-8859-1 74 6F 6B 2D E9'],
  ['not held', 'miss'],
  ['a number', 'US-ASCII 35'],
  ['a number from ENV itself', 'US-ASCII 35'],
  ['turned into UTF-8', 'UTF-8 74 6F 6B 2D E9 2603 1F600 / UTF-8 6E 61 6D 65 64 2D E9'],
  ['turned into ISO-8859-1', 'UTF-8 74 6F 6B 2D E9 2603 1F600 / UTF-8 6E 61 6D 65 64 2D E9'],
  ['turned into UTF-16LE', 'UTF-8 74 6F 6B 2D E9 2603 1F600 / UTF-8 6E 61 6D 65 64 2D E9']
].freeze

# Names no variable has. The reader answers them as `ENV` does.
ODD = ['', 'EQ_TOKEN=a', 'API_TOKEN=', "API_TOKEN\u0000", '=', 'API_TOKE'].freeze

SETTINGS = [
  ['no locale', {}],
  ['LC_ALL=C', { 'LC_ALL' => 'C' }],
  ['LC_ALL=POSIX', { 'LC_ALL' => 'POSIX' }],
  ['LC_ALL=C.UTF-8', { 'LC_ALL' => 'C.UTF-8' }],
  ['LANG=C.UTF-8', { 'LANG' => 'C.UTF-8' }]
].freeze

# A locale that is neither C nor UTF-8, where the machine has one.
OTHERS = ['en_US.ISO-8859-1', 'de_DE.ISO-8859-1', 'en_US.iso88591', 'fr_FR.ISO-8859-1'].freeze

BIG = 100_000

CHILD = <<~'RUBY'
  require 'json'
  require 'voxgig_sekreto'

  # Ruby's own word on the text: its encoding, and its code points where
  # it holds them to be text in that encoding.
  def show(text)
    return 'miss' if text.nil?
    return text.encoding.name + ' not text' unless text.valid_encoding?

    text.encoding.name + ' ' + text.codepoints.map { |point| point.to_s(16).upcase }.join(' ')
  end

  def ask(prefix, name)
    spec = { 'kind' => 'env' }
    spec['prefix'] = prefix unless prefix.empty?
    VoxgigSekreto::Sekreto.new('providers' => [spec]).try(name)
  end

  def answer
    yield.inspect
  rescue StandardError => err
    'raised ' + err.class.name
  end

  out = ['encoding' + "\t" + Encoding.find('locale').name]
  JSON.parse(ARGV[0]).each do |label, prefix, name|
    got = begin
      show(ask(prefix, name))
    rescue StandardError => err
      'raised ' + err.class.name
    end
    out << (label + "\t" + got)
  end

  big = ask('', 'big.token')
  out << if big.nil?
           "big\tmiss"
         else
           "big\t" + big.encoding.name + " n=#{big.length} x=#{big.count('x')} " \
                     "last=#{big.valid_encoding? ? big[-1].ord.to_s(16).upcase : 'not text'}"
         end

  apart = JSON.parse(ARGV[1]).count do |odd|
    answer { VoxgigSekreto::Environ[odd] } != answer { ENV[odd] }
  end
  out << "odd\t#{apart}"

  def answered
    yield
  rescue StandardError => err
    'raised ' + err.class.name
  end

  # As `stub_const` does.
  def stubbed(given)
    held = ENV
    Object.send(:remove_const, :ENV)
    Object.const_set(:ENV, given)
    answered { show(ask('', 'api.token')) }
  ensure
    Object.send(:remove_const, :ENV)
    Object.const_set(:ENV, held)
  end

  # As `allow(ENV).to receive(:[])` does.
  def received(given)
    held = ENV.method(:[])
    ENV.define_singleton_method(:[]) { |_name| given }
    answered { show(ask('', 'api.token')) }
  ensure
    ENV.define_singleton_method(:[], held)
  end

  def turned(encoding)
    Encoding.default_internal = encoding
    answered { show(ask('', 'api.token')) + ' / ' + show(ask("\u00C9_", 'api.token')) }
  ensure
    Encoding.default_internal = nil
  end

  $VERBOSE = nil
  {
    'held' => stubbed({ 'API_TOKEN' => 'by stub'.encode('UTF-8') }),
    'held, past ASCII' => stubbed({ 'API_TOKEN' => "tok-\u00e9" }),
    'held, in Latin-1' => stubbed({ 'API_TOKEN' => "tok-\u00e9".encode('ISO-8859-1') }),
    'not held' => stubbed({ 'OTHER' => 'by stub' }),
    'a number' => stubbed({ 'API_TOKEN' => 5 }),
    'a number from ENV itself' => received(5),
    'turned into UTF-8' => turned('UTF-8'),
    'turned into ISO-8859-1' => turned('ISO-8859-1'),
    'turned into UTF-16LE' => turned('UTF-16LE')
  }.each { |label, got| out << (label + "\t" + got) }

  $stdout.binmode
  $stdout.write(out.join("\n") + "\n")
RUBY

class TestEnv < Minitest::Test
  # A child's lines by label, or nil where the system would not start it.
  def run_child(setting, bigsize)
    env = { 'PATH' => ENV.fetch('PATH', '/usr/bin:/bin') }
    env['LOCPATH'] = ENV['LOCPATH'] if ENV.key?('LOCPATH')
    env.update(setting)
    ENTRIES.each { |name, value| env[name] = value }
    env['BIG_TOKEN'] = (('x' * bigsize) + "\xC3\xA9").b

    words = [RbConfig.ruby, '-I', File.join(HERE, '..', 'lib'),
             '-I', File.join(pluginhome, 'ruby', 'lib'),
             '-e', CHILD,
             JSON.generate(ROWS, ascii_only: true), JSON.generate(ODD, ascii_only: true)]

    said, status = begin
      Open3.capture2e(env, *words, unsetenv_others: true, stdin_data: '')
    rescue Errno::E2BIG
      return nil
    end

    raise "the child ended with #{status.exitstatus}: #{said.scrub}" unless status.success?

    said.b.lines.to_h { |line| line.chomp.split("\t", 2).then { |label, rest| [label, rest.to_s] } }
  end

  def rows(lines, bigsize)
    ROWS.each do |label, _prefix, _name, want|
      expect = 'miss' == want ? want : ('UTF-8 ' + want)
      assert_equal expect, lines[label], label
    end
    assert_equal "UTF-8 n=#{bigsize + 1} x=#{bigsize} last=E9", lines['big'], 'big'
    assert_equal '0', lines['odd'], 'odd'
    STUBBED.each { |label, want| assert_equal want, lines[label], label }
  end

  def test_every_setting_reads_the_same
    SETTINGS.each do |name, setting|
      lines = run_child(setting, BIG)
      rows(lines, BIG)
      puts "note - #{name}: ruby took the locale's encoding as #{lines['encoding']}"
    end
  end

  def test_a_locale_that_is_neither_c_nor_utf8
    OTHERS.each do |other|
      lines = run_child({ 'LC_ALL' => other }, BIG)
      rows(lines, BIG)
      return nil unless %w[UTF-8 US-ASCII ASCII-8BIT].include?(lines['encoding'])
    end
    skipped 'a locale that is neither C nor UTF-8: this machine has none of ' + OTHERS.join(', ')
  end

  def test_a_value_of_a_megabyte
    lines = run_child({}, 1_048_576)
    if lines.nil?
      skipped 'a value of 1048576 bytes: the system starts no process with a variable that long'
    end
    rows(lines, 1_048_576)
  end

  # Minitest keeps a skip's reason to itself unless it is asked.
  def skipped(why)
    puts 'skip - ' + why
    skip why
  end
end
