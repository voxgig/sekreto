# frozen_string_literal: true

# RUN: ruby test/test_json.rb
#
# Which texts a store's answer and a `SecretString` may be, and what an
# answer of another shape holds.
#
# A port of typescript/test/json.test.ts.

require 'json'
require 'minitest/autorun'
require 'socket'

require_relative 'pluginhome'

pluginpath

require_relative '../lib/voxgig_sekreto'
require_relative '../lib/voxgig_sekreto/plugins'

# A store whose answer to each request is what `answer` makes of its path.
class Store
  attr_reader :addr
  attr_accessor :answer

  def initialize
    @server = TCPServer.new('127.0.0.1', 0)
    @addr = 'http://127.0.0.1:' + @server.addr[1].to_s
    @thread = Thread.new { loop { give(@server.accept) } }
  end

  def give(client)
    path = client.gets.split[1]
    length = 0
    while (line = client.gets) && "\r\n" != line
      length = line.split(':', 2)[1].to_i if line.downcase.start_with?('content-length:')
    end
    client.read(length) if length.positive?
    body = @answer.call(path)
    client.write("HTTP/1.1 200 OK\r\ncontent-length: #{body.bytesize}\r\n" \
                 "connection: close\r\n\r\n#{body}")
    client.close
  end

  def close
    @thread.kill
    @server.close
  end
end

class TestJson < Minitest::Test
  # Texts that JSON.parse refuses in the canonical port.
  REFUSED = [
  '{"a":1} x', '{"a":1}{"a":2}', '{"a":1}}', '{"a":1},', '1 2', '[1]]', 'truex', 'nullx',
  '{"a":1 "b":2}', '[1 2]', '{"a":1]', '[1}', '{"a":1,}', '[1,]', '{,"a":1}', '[,1]',
  '{"a":1,,"b":2}', '[1,,2]', '{"a"}', '{"a" 1}', '{"a"=1}', '{"a":}', '{"a"::1}', '{a:1}',
  "{'a':1}", "'a'", 'tru', 'True', 'undefined', '"\\q"', "\"\\'\"", '"\\x41"', '"\\U0041"', '"\\0"',
  "\"\\\n\"", '/* c */{"a":1}', '{"a":1/* c */}', '{"a":1}//c', "{\"a\":1//c\n}", "#c\n{\"a\":1}",
  "\"x\u0001y\"", "\"x\ty\"", "\"x\ny\"", "\"x\ry\"", "\"x\u001fy\"", "\"x\u0000y\"",
  "{\"x\ty\":1}", "[\f1]", "[\v1]", "[\u00001]", "[\u001c1]", "[\u00851]", "[\u00a01]", "[\u16801]",
  "[\u20001]", "[\u20281]", "[\u202f1]", "[\u205f1]", "[\u30001]", "\f1", "1\f", "1\u0000",
  '{"a":"b', '{"a":"b"', '{"a":', '{"a"', '{"a', '{', '[1', '[', '"a', '"a\\', '"a\\u00', '', ' ',
  ].freeze

  # Texts that it reads, each with what it holds under `a`.
  READ = [
  [" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", 'x'],
  ['{"b":{},"c":null,"d":true,"e":false,"f":-0.5e+1,"a":"x"}', 'x'],
  ['{"a":"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC"}', "\"\\/\b\f\n\r\tA\u00e9\u20ac"],
  ['{"a":"\\\\q"}', '\\q'], ['{"a":"// \\"/* \\\\"}', '// "/* \\'],
  ["{\"a\":\"\u007f\u0085\u2028\"}", "\u007f\u0085\u2028"], ['{"a":"x","a":"y"}', 'y'],
  ['{"a":"x","b":1,"a":{"a":"z"},"a":"y"}', 'y'], ['{"":"x","a":"y"}', 'y'],
  ].freeze

  # JSON with no map, or no list, where the store is known to give one.
  SHAPES = ['"x"', '1', '[1]', 'true', 'null', '{}'].freeze

  def setup
    @store = Store.new
    @vault = { 'kind' => 'hashicorp', 'addr' => @store.addr, 'token' => 't', 'kv' => 1 }
    @aws = { 'kind' => 'awssecrets', 'addr' => @store.addr, 'region' => 'r', 'keyid' => 'k',
             'secret' => 's' }
  end

  def teardown
    @store.close
  end

  def chain(spec)
    VoxgigSekreto::Sekreto.new(
      'plugins' => VoxgigSekreto::Plugins::ALL, 'providers' => [spec], 'cache' => false
    )
  end

  # What a chain of one store makes of the answer.
  def ask(spec, name, body)
    @store.answer = ->(_path) { body }
    chain(spec).try(name)
  end

  def test_an_answer_that_is_not_json_is_malformed
    REFUSED.each do |text|
      err = assert_raises(VoxgigSekreto::SekretoError, text.inspect) { ask(@vault, 'api.a', text) }
      assert_includes(err.message, 'malformed response', text.inspect)
    end
  end

  def test_a_secretstring_that_is_not_json_is_a_plain_text_with_no_fields
    REFUSED.each do |text|
      body = JSON.generate('SecretString' => text)
      assert_equal(text, ask(@aws, 'api', body))
      assert_nil(ask(@aws, 'api.a', body), text.inspect)
    end
  end

  def test_a_text_that_is_json_is_read
    READ.each do |text, want|
      assert_equal(want, ask(@vault, 'api.a', '{"data":' + text + '}'))
      assert_equal(want, ask(@aws, 'api.a', JSON.generate('SecretString' => text)))
    end
  end

  def test_a_1password_item_of_another_shape_holds_no_secret
    secrets = chain('kind' => 'onepassword', 'addr' => @store.addr, 'token' => 't', 'vault' => 'v')

    SHAPES.each do |held|
      [['[$]', '{}'], ['[{"id":"i"}]', '$'],
       ['[{"id":"i"}]', '{"fields":$}'], ['[{"id":"i"}]', '{"fields":[$]}']].each do |items, item|
        @store.answer = lambda do |path|
          next '[{"id":"v"}]' if path.end_with?('/vaults')

          (path.include?('/items?') ? items : item).sub('$', held)
        end
        assert_nil(secrets.try('api.token'), items + ' ' + item + ' ' + held)
      end
    end
  end
end
