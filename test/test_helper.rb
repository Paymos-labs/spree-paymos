# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "minitest/autorun"
require "json"
require "socket"
require "stringio"
require "spree_paymos"

module TestHelpers
  CONTRACT_PATH = File.expand_path("fixtures/contract.json", __dir__)
  CONTRACT = JSON.parse(File.read(CONTRACT_PATH, encoding: "UTF-8")).freeze
  VECTORS = CONTRACT.fetch("vectors").freeze

  module_function

  def synth_live_secret(suffix)
    "sk_" + "live_" + suffix
  end

  def synth_live_key(prefix, suffix)
    "#{prefix}_" + "live_" + suffix
  end

  def resolve_path(obj, path)
    path.reduce(obj) { |acc, seg| acc.fetch(seg) }
  end

  # Minimal stdlib TCPServer loopback helper (zero external gems, supports raw HTTP,
  # 302 redirects, stalled headers, stalled chunked streams, and oversized responses).
  def with_loopback_server(handler, bind_host: "127.0.0.1")
    server = TCPServer.new(bind_host, 0)
    port = server.addr[1]
    requests = []
    mutex = Mutex.new

    thread = Thread.new do
      loop do
        client_sock = begin
          server.accept
        rescue IOError, Errno::EBADF, Errno::EINVAL
          break
        end

        Thread.new(client_sock) do |sock|
          begin
            handler.call(sock, requests, mutex)
          rescue IOError, Errno::EPIPE, Errno::ECONNRESET, Errno::ECONNABORTED
            nil
          ensure
            begin
              sock.close unless sock.closed?
            rescue IOError
              nil
            end
          end
        end
      end
    end

    url_host = bind_host.include?(":") ? "[#{bind_host}]" : bind_host
    yield "http://#{url_host}:#{port}", requests
  ensure
    begin
      server&.close unless server&.closed?
    rescue IOError
      nil
    end
    thread&.join(1.0)
  end

  def read_http_request(sock)
    request_line = sock.gets("\r\n")
    return nil if request_line.nil?

    method, target, _version = request_line.strip.split(" ", 3)
    headers = {}
    while (line = sock.gets("\r\n"))
      break if line == "\r\n"

      k, v = line.split(":", 2)
      headers[k.strip.downcase] = v.to_s.strip if k
    end

    cl = headers["content-length"].to_i
    body = cl > 0 ? sock.read(cl).to_s : ""
    { method: method, target: target, headers: headers, body: body }
  end
end
