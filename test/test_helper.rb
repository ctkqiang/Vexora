# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "socket"
require "stringio"

require "Vexora"

# Minimal HTTP server used to exercise the scanners without touching the
# network. Routes map a request path to a response hash:
#
#   { status: 200, body: "html", headers: { "Location" => "/next" } }
#
# `status` defaults to 200 and `headers` to {}. The routes hash is held by
# reference, so tests can register routes once they know the server's port.
class FakeServer
  STATUS_TEXT = {
    200 => "OK",
    301 => "Moved Permanently",
    302 => "Found",
    404 => "Not Found",
    500 => "Internal Server Error"
  }.freeze

  attr_reader :requests

  def initialize(routes = {})
    @routes = routes
    @requests = []
    @server = TCPServer.new("127.0.0.1", 0)
    @thread = Thread.new { serve }
  end

  # Starts a server, yields it, and always shuts it down.
  def self.serve(routes = {})
    server = new(routes)
    yield server
  ensure
    server&.stop
  end

  def url(path = "/", host: "127.0.0.1")
    "http://#{host}:#{@server.addr[1]}#{path}"
  end

  def stop
    @thread&.kill
    @server&.close
  end

  private

  def serve
    loop do
      client = @server.accept
      respond(client)
    end
  rescue IOError, Errno::EBADF, Errno::ECONNRESET
    nil
  end

  def respond(client)
    request_line = client.gets
    return if request_line.nil?

    @requests << request_line.split(" ")[1]
    content_length = 0
    while (line = client.gets) && line != "\r\n"
      name, value = line.split(":", 2)
      content_length = value.strip.to_i if name.to_s.casecmp("content-length").zero?
    end
    client.read(content_length) if content_length.positive?

    write(client, @routes[@requests.last] || { status: 404, body: "not found" })
  rescue Errno::EPIPE, Errno::ECONNRESET
    nil
  ensure
    begin
      client.close
    rescue IOError
      nil
    end
  end

  def write(client, route)
    status = route[:status] || 200
    body = route[:body].to_s
    headers = { "Content-Type" => "text/html", "Connection" => "close" }
              .merge(route[:headers] || {})

    client.write "HTTP/1.1 #{status} #{STATUS_TEXT[status] || "Status"}\r\n"
    headers.each { |name, value| client.write "#{name}: #{value}\r\n" }
    client.write "Content-Length: #{body.bytesize}\r\n\r\n"
    client.write body
  end
end

# Injected stand-in for Vexora::HTTP, used by scanners that accept a custom
# client (external APIs, DNS-backed modules, active probes). The block receives
# a request hash and returns a StubHTTP::Response (or nil to simulate failure):
#
#   StubHTTP.new { |req| StubHTTP::Response.new(200, "{}") }
#
# `req` is `{ url:, method:, headers:, body: }`.
class StubHTTP
  # Minimal Net::HTTPResponse-like object.
  class Response
    attr_reader :body, :code

    def initialize(code, body = "", headers = {})
      @code = code.to_s
      @body = body.to_s
      @headers = headers.each_with_object({}) { |(name, value), acc| acc[name.to_s.downcase] = value }
    end

    def [](name)
      @headers[name.to_s.downcase]
    end

    def each_header
      @headers
    end
  end

  def initialize(&block)
    @handler = block
  end

  def request(url, method: :get, headers: {}, body: nil, **_options)
    @handler.call({ url: url, method: method, headers: headers, body: body })
  end

  def fetch(url, **_options)
    response = @handler.call({ url: url, method: :get, headers: {}, body: nil })
    response ? [response, url] : nil
  end

  def fetch_text(url, max_redirects: 5)
    response, = fetch(url, max_redirects: max_redirects)
    response&.body
  end
end

# Injected stand-in for Resolv::DNS. Records are keyed by the queried name, so
# a CNAME chain can terminate:
#
#   StubResolver.new("www.example.com" => [Struct.new(:name).new("app.herokuapp.com")])
class StubResolver
  def initialize(map)
    @map = map
  end

  def getresources(name, _type)
    Array(@map[name])
  end
end
