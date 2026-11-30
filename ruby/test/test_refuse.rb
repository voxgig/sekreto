# frozen_string_literal: true

# RUN: ruby test/test_refuse.rb
#
# The `refuse` option, past what the shared spec can show: an allowed
# request still goes out, and every request is asked, the login too.
# A port of typescript/test/refuse.test.ts.

require 'json'
require 'minitest/autorun'
require 'socket'

require_relative 'pluginhome'

pluginpath

require_relative '../lib/voxgig_sekreto'
require_relative '../lib/voxgig_sekreto/plugins'
require_relative '../lib/voxgig_sekreto/plugins/hashicorp'

# A vault that logs an approle in and serves `api.token`, recording every
# request it is sent.
class Vault
  attr_reader :addr, :seen

  def initialize
    @server = TCPServer.new('127.0.0.1', 0)
    @addr = 'http://127.0.0.1:' + @server.addr[1].to_s
    @seen = []
    @thread = Thread.new { loop { answer(@server.accept) } }
  end

  def answer(client)
    method, path = client.gets.split
    length = 0
    while (line = client.gets) && "\r\n" != line
      length = line.split(':', 2)[1].to_i if line.downcase.start_with?('content-length:')
    end
    client.read(length) if length.positive?
    @seen << (method + ' ' + path)
    status, body = reply(method, path)
    client.write("HTTP/1.1 #{status} X\r\ncontent-type: application/json\r\n" \
                 "content-length: #{body.bytesize}\r\nconnection: close\r\n\r\n#{body}")
    client.close
  end

  def reply(method, path)
    if 'POST' == method && '/v1/auth/approle/login' == path
      [200, JSON.generate('auth' => { 'client_token' => 'tok', 'lease_duration' => 0 })]
    elsif 'GET' == method && '/v1/secret/data/api' == path
      [200, JSON.generate('data' => { 'data' => { 'token' => 'S3' } })]
    else
      [404, '{}']
    end
  end

  def close
    @thread.kill
    @server.close
  end
end

class TestRefuse < Minitest::Test
  def setup
    @vault = Vault.new
  end

  def teardown
    @vault.close
  end

  def approle
    { 'kind' => 'hashicorp', 'addr' => @vault.addr,
      'auth' => { 'method' => 'approle', 'roleid' => 'r', 'secretid' => 's' } }
  end

  def test_asked_before_every_request_and_nil_lets_it_go
    asked = []
    secrets = VoxgigSekreto::Sekreto.new(
      'plugins' => VoxgigSekreto::Plugins::ALL,
      'providers' => [approle],
      'refuse' => lambda { |method, url|
        asked << (method + ' ' + url)
        nil
      }
    )

    assert_equal 'S3', secrets.get('api.token')
    assert_equal ['POST ' + @vault.addr + '/v1/auth/approle/login',
                  'GET ' + @vault.addr + '/v1/secret/data/api'], asked
    assert_equal ['POST /v1/auth/approle/login', 'GET /v1/secret/data/api'], @vault.seen
  end

  def test_a_refusal_sends_nothing_and_raises_the_callbacks_own_error
    blocked = SecurityError.new('blocked')
    secrets = VoxgigSekreto::Sekreto.new(
      'plugins' => VoxgigSekreto::Plugins::ALL,
      'providers' => [approle, { 'kind' => 'memory', 'values' => { 'API_TOKEN' => 'weaker' } }],
      'refuse' => ->(method, _url) { 'GET' == method ? nil : blocked }
    )

    [-> { secrets.get('api.token') },
     -> { secrets.try('api.token') },
     -> { secrets.tryfrom('hashicorp', 'api.token') }].each do |read|
      raised = assert_raises(SecurityError) { read.call }
      assert_same blocked, raised
    end
    assert_empty @vault.seen
  end

  def test_a_callback_that_raises_is_not_a_cannot_reach
    secrets = VoxgigSekreto::Sekreto.new(
      'plugins' => VoxgigSekreto::Plugins::ALL,
      'providers' => [{ 'kind' => 'hashicorp', 'addr' => @vault.addr, 'token' => 't' }],
      'refuse' => ->(_method, _url) { raise TypeError, 'raised' }
    )

    raised = assert_raises(TypeError) { secrets.get('api.token') }
    assert_equal 'raised', raised.message
  end

  def test_a_provider_built_by_hand_takes_refuse
    refused = VoxgigSekreto::SekretoError.new('by hand')
    provider = VoxgigSekreto::HashicorpProvider.new(@vault.addr, 't', 'refuse' => ->(_m, _u) { refused })
    secrets = VoxgigSekreto::Sekreto.new('providers' => [provider])

    raised = assert_raises(VoxgigSekreto::SekretoError) { secrets.get('api.token') }
    assert_same refused, raised
    assert_empty @vault.seen
  end
end
