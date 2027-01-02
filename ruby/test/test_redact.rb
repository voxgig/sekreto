# frozen_string_literal: true

# RUN: ruby test/test_redact.rb
#
# A log line can be in any encoding, as an HTTP body is binary, and `redact`
# must neither raise nor leave a secret in it. The spec holds no encoding.

require 'minitest/autorun'

require_relative 'pluginhome'

pluginpath

require_relative '../lib/voxgig_sekreto'

ACUTE = "tok-\u00E9"
PLAIN = 'tok-abcd'

# A label, the text, the secrets, and the answer. The answer's encoding is
# the text's.
ROWS = [
  ['UTF-8', "a #{ACUTE} b", [ACUTE], 'a [redacted] b'],
  ['binary', "a #{ACUTE} b".b, [ACUTE], 'a [redacted] b'.b],
  ['binary, and no secret in it', "a \u00E9 b".b, [ACUTE], "a \xC3\xA9 b".b],
  ['US-ASCII by its tag alone', "a #{ACUTE} b".dup.force_encoding('US-ASCII'), [ACUTE],
   'a [redacted] b'.encode('US-ASCII')],
  ['ISO-8859-1', "a #{ACUTE} b".encode('ISO-8859-1'), [ACUTE], 'a [redacted] b'.encode('ISO-8859-1')],
  ['ISO-8859-1 by its tag alone', "a #{ACUTE} b".dup.force_encoding('ISO-8859-1'), [ACUTE],
   'a [redacted] b'.encode('ISO-8859-1')],
  ['UTF-16LE', "a #{ACUTE} b".encode('UTF-16LE'), [ACUTE], 'a [redacted] b'.encode('UTF-16LE')],
  ['UTF-16BE, and a binary secret', "a #{ACUTE} b".encode('UTF-16BE'), [ACUTE.b],
   'a [redacted] b'.encode('UTF-16BE')],
  ['UTF-8 with a byte that is not', "a #{PLAIN} \xFF b", [PLAIN], "a [redacted] \xFF b"],
  ['UTF-8, and a binary secret', "a #{ACUTE} b", [ACUTE.b], 'a [redacted] b'],
  ['UTF-8, and a secret that is not', "a tok-\xFF b", ["tok-\xFF"], 'a [redacted] b'],
  ['UTF-8, and a secret that is not beside', "a #{PLAIN} b", ["tok-\xFF", PLAIN], 'a [redacted] b'],
  ['the longest first, whatever its tag', "a #{ACUTE}\u2603 b", [ACUTE.b, "#{ACUTE}\u2603"], 'a [redacted] b'],
  ['an encoding Ruby cannot convert', "a #{PLAIN} b".dup.force_encoding('UTF-7'), [PLAIN],
   'a [redacted] b'.dup.force_encoding('UTF-7')]
].freeze

class TestRedact < Minitest::Test
  def test_any_encoding
    wrong = ROWS.filter_map do |label, text, values, want|
      got = begin
        VoxgigSekreto.redact(text, values)
      rescue StandardError => err
        "raised #{err.class}"
      end
      "#{label}: #{got.inspect} in #{got.encoding}" if want.b != got.b || want.encoding != got.encoding
    end

    assert_empty(wrong, wrong.join("\n"))
  end

  def test_the_texts_stay_as_they_are
    text = "a #{ACUTE} b".b.freeze
    value = ACUTE.dup.freeze
    VoxgigSekreto.redact(text, [value])

    assert_equal(Encoding::BINARY, text.encoding)
    assert_equal(Encoding::UTF_8, value.encoding)
  end
end
