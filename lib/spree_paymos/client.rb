# frozen_string_literal: true

require "json"
require "net/http"
require "openssl"
require "uri"
require_relative "catalog"
require_relative "checkout_url"
require_relative "errors"
require_relative "payloads"
require_relative "problem_details"
require_relative "redactor"
require_relative "signer"

module SpreePaymos
  # Hardened zero-dependency stdlib HTTP/HTTPS client for the Paymos Merchant API v1.
  #
  # Security & reliability guarantees:
  # - Single locked production/sandbox origin: https://api.paymos.io
  #   (loopback HTTP requires explicit allow_loopback_http: true for tests only).
  # - NEVER follows HTTP 3xx redirects (fails closed immediately with RedirectError).
  # - TLS 1.2+ with peer certificate and hostname verification enabled.
  # - Monotonic wall-clock deadline enforced across connect, write, response headers,
  #   and EVERY streaming response body chunk read.
  # - Bounded response size cap (default 1 MiB) enforced on Content-Length AND
  #   during chunked streaming reads.
  # - Strict route-vs-role/environment validation (GET /v1/time unsigned; rk_* on
  #   /v1/balances and /v1/withdrawals*; pk_* on /v1/invoices*, /v1/payment-channels*,
  #   /v1/payment-channel-deposits*, /v1/refunds*; *_test_* on /v1/sandbox/*).
  # - Hosted Checkout payment_url validation on BOTH create_invoice and get_invoice.
  class Client
    DEFAULT_MAX_RETRIES = 2
    DEFAULT_BASE_DELAY_SECONDS = 0.150
    MAX_RETRY_DELAY_SECONDS = 30.0

    MIN_SERVER_TIME_SECONDS = 1_577_836_800 # 2020-01-01T00:00:00Z
    MAX_SERVER_TIME_SECONDS = 4_102_444_800 # 2100-01-01T00:00:00Z

    ASCII_METHOD_RE = /\A[A-Za-z]+\z/
    BALANCE_CURRENCY_RE = /\A[A-Z0-9]{2,16}\z/
    SANDBOX_INVOICE_STAGES = %w[paid overpaid underpay cancel].freeze
    IDEMPOTENT_METHODS = %w[GET HEAD OPTIONS].freeze
    RETRYABLE_429_METHODS = %w[GET HEAD OPTIONS POST].freeze

    # Singleton mixin attached per-connection to Net::BufferedIO so EVERY socket read
    # (status line, slow-drip headers, 204 responses, first body chunk, streaming chunks)
    # enforces the monotonic wall-clock deadline without global monkey-patching.
    module DeadlineBufferedIO
      def paymos_configure_deadline(deadline, monotonic)
        @paymos_deadline = deadline
        @paymos_monotonic = monotonic
      end

      private

      def rbuf_fill
        rem = @paymos_deadline - @paymos_monotonic.call
        raise ::SpreePaymos::TimeoutError, "Paymos API request exceeded wall-clock deadline." if rem <= 0.0

        @read_timeout = rem
        super
      end
    end

    HttpResponse = Struct.new(:status, :body, :headers, keyword_init: true)

    attr_reader :base_url, :key_metadata, :project_id, :timeout_seconds,
                :max_response_bytes, :max_retries, :base_delay_seconds

    def initialize(
      api_key:,
      api_secret:,
      project_id: nil,
      base_url: Catalog::API_BASE_URL,
      allow_loopback_http: false,
      timeout_seconds: Catalog::DEFAULT_TIMEOUT_SECONDS,
      max_response_bytes: Catalog::DEFAULT_MAX_RESPONSE_BYTES,
      max_retries: DEFAULT_MAX_RETRIES,
      base_delay_seconds: DEFAULT_BASE_DELAY_SECONDS,
      transport: nil,
      clock: nil,
      monotonic: nil,
      sleep_fn: nil
    )
      @key_metadata = begin
        Redactor.validate_credential_pair(api_key, api_secret)
      rescue ArgumentError => e
        raise ConfigurationError.new(e.message, secrets: [api_secret])
      end

      @base_url = begin
        CheckoutUrl.validate_api_base_url(base_url, allow_loopback_http: allow_loopback_http)
      rescue ArgumentError => e
        raise ConfigurationError.new(e.message, secrets: [api_secret])
      end

      @api_key = api_key.dup.freeze
      @api_secret = api_secret.dup.freeze

      @project_id =
        if project_id.nil?
          nil
        else
          begin
            CheckoutUrl.validate_project_id(Payloads.require_non_empty_str(project_id, "project_id"))
          rescue ArgumentError => e
            raise ConfigurationError, e.message
          end
        end

      unless (timeout_seconds.is_a?(Integer) || timeout_seconds.is_a?(Float)) &&
             timeout_seconds.to_f.finite? && timeout_seconds > 0
        raise ConfigurationError, "timeout_seconds must be a positive finite number."
      end
      unless max_response_bytes.is_a?(Integer) && max_response_bytes >= 64
        raise ConfigurationError, "max_response_bytes must be an integer >= 64."
      end
      unless max_retries.is_a?(Integer) && max_retries >= 0
        raise ConfigurationError, "max_retries must be a non-negative integer."
      end
      unless (base_delay_seconds.is_a?(Integer) || base_delay_seconds.is_a?(Float)) &&
             base_delay_seconds.to_f.finite? && base_delay_seconds >= 0
        raise ConfigurationError, "base_delay_seconds must be a non-negative finite number."
      end

      @timeout_seconds = timeout_seconds.to_f
      @max_response_bytes = max_response_bytes
      @max_retries = max_retries
      @base_delay_seconds = base_delay_seconds.to_f
      @clock = clock || -> { Time.now.to_f }
      @monotonic = monotonic || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      @sleep_fn = sleep_fn || ->(secs) { Kernel.sleep(secs) }
      @transport = transport || method(:stdlib_http_transport)
      @base_origin = URI.parse(@base_url)
    end

    def inspect
      "#<SpreePaymos::Client base_url=#{@base_url.inspect} " \
        "key=#{@key_metadata.masked_key.inspect} " \
        "role=#{@key_metadata.role.inspect} " \
        "env=#{@key_metadata.environment.inspect}>"
    end
    alias to_s inspect

    def api_key
      @api_key
    end

    # Execute a Paymos Merchant API request (unsigned for GET /v1/time, HMAC-SHA256 signed otherwise).
    def request(method, path, query: nil, payload: nil, max_retries: nil)
      unless method.is_a?(String) && ASCII_METHOD_RE.match?(method)
        raise ConfigurationError, "HTTP method must be a non-empty ASCII alphabetic token."
      end
      upper_method = method.upcase

      clean_path, query_str = begin
        [CheckoutUrl.validate_api_path(path), Signer.canonicalize_query(query)]
      rescue ArgumentError, TypeError => e
        raise ConfigurationError.new(e.message, secrets: secret_list)
      end

      unsigned = false
      begin
        if Signer.unsigned_route?(clean_path)
          raise ConfigurationError, "GET /v1/time only supports HTTP GET." unless upper_method == "GET"

          unsigned = true
        else
          Signer.validate_key_for_route(@key_metadata, clean_path)
        end
      rescue ArgumentError => e
        raise ConfigurationError.new(e.message, secrets: secret_list)
      end

      body_bytes =
        if payload.nil?
          nil
        else
          raise ConfigurationError, "Request payload must be a Hash or nil." unless payload.is_a?(Hash)

          begin
            JSON.generate(payload).encode(Encoding::UTF_8).b
          rescue JSON::GeneratorError, Encoding::UndefinedConversionError
            raise ConfigurationError.new("Request payload could not be serialized to strict JSON.", secrets: secret_list)
          end
        end

      url = "#{@base_url}#{clean_path}#{query_str}"
      parsed_target = URI.parse(url)
      if parsed_target.scheme != @base_origin.scheme ||
         parsed_target.hostname != @base_origin.hostname ||
         parsed_target.port != @base_origin.port
        raise ConfigurationError, "Constructed request URL does not match configured origin."
      end

      retries = max_retries.nil? ? @max_retries : max_retries
      unless retries.is_a?(Integer) && retries >= 0
        raise ConfigurationError, "max_retries must be a non-negative integer."
      end

      overall_deadline = @monotonic.call + @timeout_seconds

      (0..retries).each do |attempt|
        remaining = overall_deadline - @monotonic.call
        raise TimeoutError, "Paymos API request exceeded overall wall-clock deadline." if remaining <= 0.0

        headers = {
          "Accept" => "application/json",
          "User-Agent" => Catalog::USER_AGENT
        }
        unless unsigned
          timestamp = @clock.call.to_i
          signed = begin
            Signer.sign_request(
              api_key: @api_key,
              api_secret: @api_secret,
              timestamp: timestamp,
              method: upper_method,
              path: clean_path,
              query: query_str,
              body: body_bytes || "".b
            )
          rescue ArgumentError, TypeError => e
            raise ConfigurationError.new(e.message, secrets: secret_list)
          end
          headers.merge!(signed.headers)
        end
        headers["Content-Type"] = "application/json" unless body_bytes.nil?

        begin
          response = @transport.call(
            upper_method,
            url,
            headers,
            body_bytes,
            remaining,
            @max_response_bytes
          )
        rescue RedirectError, ResponseTooLargeError, ConfigurationError
          raise
        rescue TimeoutError, SystemCallError, IOError, SocketError, OpenSSL::SSL::SSLError, Net::HTTPError, Net::ProtocolError => e
          if attempt < retries && IDEMPOTENT_METHODS.include?(upper_method)
            rem_after = overall_deadline - @monotonic.call
            delay = [@base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS].min
            if rem_after > 0.0 && delay < rem_after
              @sleep_fn.call(delay) if delay > 0
              next
            end
          end
          raise if e.is_a?(TimeoutError)

          raise Error.new("Paymos API transport failure: #{e.class.name}", secrets: secret_list)
        end

        raise RedirectError, response.status if response.status >= 300 && response.status <= 399

        should_retry =
          (response.status == 429 && RETRYABLE_429_METHODS.include?(upper_method)) ||
          (response.status >= 500 && response.status <= 599 && IDEMPOTENT_METHODS.include?(upper_method))

        if attempt < retries && should_retry
          rem_after = overall_deadline - @monotonic.call
          retry_after = ApiError.parse_retry_after_seconds(response.headers) || 0.0
          backoff = @base_delay_seconds * (2**attempt)
          delay = [[backoff, retry_after].max, MAX_RETRY_DELAY_SECONDS].min
          if rem_after > 0.0 && delay < rem_after
            @sleep_fn.call(delay) if delay > 0
            next
          end
        end

        unless response.status >= 200 && response.status < 300
          raise ApiError.new(
            response.status,
            response.body,
            response.headers,
            secrets: secret_list
          )
        end

        return {} if response.body.nil? || response.body.strip.empty?

        begin
          return JSON.parse(response.body, max_nesting: 32, allow_nan: false)
        rescue JSON::ParserError, JSON::NestingError
          raise Error, "Paymos API returned invalid JSON."
        end
      end
    end

    # Unsigned anonymous server-time probe without requiring API credentials.
    def self.fetch_server_time(
      base_url: Catalog::API_BASE_URL,
      allow_loopback_http: false,
      timeout_seconds: 10.0,
      max_response_bytes: 16_384,
      transport: nil,
      monotonic: nil
    )
      clean_base = begin
        CheckoutUrl.validate_api_base_url(base_url, allow_loopback_http: allow_loopback_http)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      unless (timeout_seconds.is_a?(Integer) || timeout_seconds.is_a?(Float)) &&
             timeout_seconds.to_f.finite? && timeout_seconds > 0
        raise ConfigurationError, "timeout_seconds must be a positive finite number."
      end
      unless max_response_bytes.is_a?(Integer) && max_response_bytes >= 64
        raise ConfigurationError, "max_response_bytes must be an integer >= 64."
      end

      mono = monotonic || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      url = "#{clean_base}/v1/time"
      headers = {
        "Accept" => "application/json",
        "User-Agent" => Catalog::USER_AGENT
      }
      response = begin
        if transport
          transport.call("GET", url, headers, nil, timeout_seconds.to_f, max_response_bytes)
        else
          perform_stdlib_http_request(
            "GET",
            url,
            headers,
            nil,
            timeout_seconds.to_f,
            max_response_bytes,
            monotonic: mono
          )
        end
      rescue TimeoutError, RedirectError, ResponseTooLargeError, ConfigurationError, ApiError
        raise
      rescue SystemCallError, IOError, SocketError, OpenSSL::SSL::SSLError, Net::HTTPError, Net::ProtocolError => e
        raise Error, "Paymos /v1/time transport failure: #{e.class.name}"
      end

      raise RedirectError, response.status if response.status >= 300 && response.status <= 399
      raise ApiError.new(response.status, response.body, response.headers) unless response.status == 200

      data = begin
        JSON.parse(response.body, max_nesting: 32, allow_nan: false)
      rescue JSON::ParserError, JSON::NestingError
        raise Error, "Paymos /v1/time returned invalid JSON."
      end
      raise Error, "Paymos /v1/time response must be a JSON object." unless data.is_a?(Hash)

      validate_server_time!(data["server_time"])
    end

    def self.validate_server_time!(server_time)
      unless server_time.is_a?(Integer) &&
             server_time >= MIN_SERVER_TIME_SECONDS &&
             server_time <= MAX_SERVER_TIME_SECONDS
        raise Error, "Paymos /v1/time returned an invalid or out-of-bounds server_time."
      end

      server_time
    end

    def self.default_cert_store
      @default_cert_store ||= OpenSSL::X509::Store.new.tap(&:set_default_paths)
    end

    def self.remaining_or_timeout(deadline, monotonic)
      rem = deadline - monotonic.call
      raise TimeoutError, "Paymos API request exceeded wall-clock deadline." if rem <= 0.0

      rem
    end

    def self.perform_stdlib_http_request(method, url, headers, body_bytes, timeout_seconds, max_response_bytes, monotonic:)
      uri = URI.parse(url)
      scheme = uri.scheme.to_s.downcase
      host = uri.hostname
      if host.nil? || host.empty? || !(scheme == "https" || scheme == "http")
        raise ConfigurationError, "Unsupported request URL scheme or host."
      end

      port = uri.port || (scheme == "https" ? 443 : 80)
      request_target = uri.request_uri
      deadline = monotonic.call + timeout_seconds.to_f

      http = Net::HTTP.new(host, port)
      if scheme == "https"
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.verify_hostname = true if http.respond_to?(:verify_hostname=)
        http.min_version = OpenSSL::SSL::TLS1_2_VERSION if http.respond_to?(:min_version=)
        http.cert_store = default_cert_store
      end

      rem = remaining_or_timeout(deadline, monotonic)
      http.open_timeout = rem
      http.read_timeout = rem
      http.write_timeout = rem if http.respond_to?(:write_timeout=)
      http.max_retries = 0 if http.respond_to?(:max_retries=)

      req_class = {
        "GET" => Net::HTTP::Get,
        "POST" => Net::HTTP::Post,
        "PUT" => Net::HTTP::Put,
        "PATCH" => Net::HTTP::Patch,
        "DELETE" => Net::HTTP::Delete,
        "HEAD" => Net::HTTP::Head,
        "OPTIONS" => Net::HTTP::Options
      }.fetch(method) do
        raise ConfigurationError, "Unsupported HTTP method: #{method}."
      end

      req = req_class.new(request_target)
      headers.each { |k, v| req[k] = v }
      req["Accept-Encoding"] = "identity"
      unless body_bytes.nil?
        req.body = body_bytes
        req["Content-Length"] = body_bytes.bytesize.to_s
      end
      req["Connection"] = "close"

      status = nil
      resp_headers = {}
      buf = +""
      buf.force_encoding(Encoding::ASCII_8BIT)

      http.start do |conn|
        sock = conn.instance_variable_get(:@socket)
        if sock && sock.respond_to?(:rbuf_fill, true)
          sock.extend(DeadlineBufferedIO)
          sock.paymos_configure_deadline(deadline, monotonic)
        end

        rem = remaining_or_timeout(deadline, monotonic)
        conn.read_timeout = rem
        conn.write_timeout = rem if conn.respond_to?(:write_timeout=)

        conn.request(req) do |resp|
          rem = remaining_or_timeout(deadline, monotonic)
          conn.read_timeout = rem

          status = resp.code.to_i
          resp.each_header { |k, v| resp_headers[k.downcase] = v }

          # Never follow redirects; fail closed immediately before reading body.
          raise RedirectError, status if status >= 300 && status <= 399

          # Fail fast if Content-Length exceeds max_response_bytes.
          raw_cl = resp_headers["content-length"]
          if !raw_cl.nil?
            stripped_cl = raw_cl.strip
            if stripped_cl.ascii_only? && stripped_cl.match?(/\A[0-9]+\z/)
              significant = stripped_cl.sub(/\A0+/, "")
              significant = "0" if significant.empty?
              if significant.length > 18 || significant.to_i > max_response_bytes
                raise ResponseTooLargeError,
                      "Paymos API response exceeded maximum allowed size of #{max_response_bytes} bytes."
              end
            end
          end

          # Stream response body enforcing BOTH monotonic deadline and max_response_bytes on every chunk.
          resp.read_body do |chunk|
            rem = remaining_or_timeout(deadline, monotonic)
            conn.read_timeout = rem
            next if chunk.nil? || chunk.empty?

            buf << chunk.b
            if buf.bytesize > max_response_bytes
              raise ResponseTooLargeError,
                    "Paymos API response exceeded maximum allowed size of #{max_response_bytes} bytes."
            end

            rem_after = deadline - monotonic.call
            raise TimeoutError, "Paymos API request exceeded wall-clock deadline." if rem_after <= 0.0

            conn.read_timeout = rem_after
          end
        end

        remaining_or_timeout(deadline, monotonic)
      end

      body_text = buf.force_encoding(Encoding::UTF_8)
      unless body_text.valid_encoding? && Redactor.valid_utf8_string?(body_text)
        raise Error, "Paymos API returned non-UTF-8 response bytes."
      end

      HttpResponse.new(status: status, body: body_text, headers: resp_headers)
    rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout, ::Timeout::Error, Errno::ETIMEDOUT
      raise TimeoutError, "Paymos API request timed out."
    end

    # -----------------------------------------------------------------------
    # Resource endpoints
    # -----------------------------------------------------------------------

    def get_time
      result = request("GET", "/v1/time")
      raise Error, "Paymos /v1/time response must be a JSON object." unless result.is_a?(Hash)

      self.class.validate_server_time!(result["server_time"])
      result
    end

    def create_invoice(
      amount:,
      currency:,
      external_order_id:,
      project_id: nil,
      network: nil,
      customer_fee_percent: nil,
      client_id: nil,
      products: nil,
      validate_checkout_url: true,
      **extra
    )
      resolved_project = project_id.nil? ? @project_id : project_id
      raise ConfigurationError, "project_id is required to create an invoice." if resolved_project.nil?

      body = Payloads.build_invoice_payload(
        project_id: resolved_project,
        amount: amount,
        currency: currency,
        external_order_id: external_order_id,
        network: network,
        customer_fee_percent: customer_fee_percent,
        client_id: client_id,
        products: products,
        **extra
      )
      result = request("POST", "/v1/invoices", payload: body)
      raise Error, "Paymos POST /v1/invoices response must be a JSON object." unless result.is_a?(Hash)

      if validate_checkout_url
        validate_invoice_payment_url!(result, required: true, endpoint: "POST /v1/invoices")
      end

      result
    end

    def get_invoice(invoice_id, validate_checkout_url: true)
      clean_id = begin
        CheckoutUrl.validate_prefixed_invoice_id(invoice_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      result = request("GET", "/v1/invoices/#{CheckoutUrl.encode_path_segment(clean_id)}")
      raise Error, "Paymos GET /v1/invoices/{id} response must be a JSON object." unless result.is_a?(Hash)

      if validate_checkout_url && result.key?("payment_url") && !result["payment_url"].nil?
        validate_invoice_payment_url!(result, required: true, endpoint: "GET /v1/invoices/{id}")
      end

      result
    end

    def list_invoices(
      project_id: nil,
      limit: nil,
      cursor: nil,
      status: nil,
      external_order_id: nil,
      created_from: nil,
      created_to: nil
    )
      filters = {}
      clean_project = Payloads.optional_str_filter(project_id, "project_id")
      filters["project_id"] = clean_project unless clean_project.nil?

      unless limit.nil?
        unless limit.is_a?(Integer) && limit >= 1 && limit <= 100
          raise ConfigurationError, "limit must be an integer between 1 and 100."
        end
        filters["limit"] = limit
      end

      clean_cursor = Payloads.optional_str_filter(cursor, "cursor")
      filters["cursor"] = clean_cursor unless clean_cursor.nil?

      unless status.nil?
        if status.is_a?(String)
          cs = Payloads.require_non_empty_str(status, "status")
          raise ConfigurationError, "Invalid invoice status filter: #{cs.inspect}." unless Catalog.invoice_status?(cs)

          filters["status"] = cs
        elsif status.is_a?(Array)
          raise ConfigurationError, "status array cannot be empty." if status.empty?

          filters["status"] = status.map do |item|
            cs = Payloads.require_non_empty_str(item, "status")
            raise ConfigurationError, "Invalid invoice status filter: #{cs.inspect}." unless Catalog.invoice_status?(cs)

            cs
          end
        else
          raise ConfigurationError, "status must be a String or Array of Strings."
        end
      end

      clean_order = Payloads.optional_str_filter(external_order_id, "external_order_id")
      filters["external_order_id"] = clean_order unless clean_order.nil?

      unless created_from.nil?
        raise ConfigurationError, "created_from must be a non-negative integer." unless created_from.is_a?(Integer) && created_from >= 0

        filters["created_from"] = created_from
      end

      unless created_to.nil?
        raise ConfigurationError, "created_to must be a non-negative integer." unless created_to.is_a?(Integer) && created_to >= 0

        filters["created_to"] = created_to
      end

      result = request("GET", "/v1/invoices", query: filters)
      raise Error, "Paymos GET /v1/invoices response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def cancel_invoice(invoice_id, reason:)
      clean_id = begin
        CheckoutUrl.validate_prefixed_invoice_id(invoice_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      payload = Payloads.build_cancel_invoice_payload(reason: reason)
      result = request("POST", "/v1/invoices/#{CheckoutUrl.encode_path_segment(clean_id)}/cancel", payload: payload)
      raise Error, "Paymos POST /v1/invoices/{id}/cancel response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def confirm_invoice_payment(invoice_id, network:, currency:)
      clean_id = begin
        CheckoutUrl.validate_prefixed_invoice_id(invoice_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      payload = Payloads.build_confirm_payment_payload(network: network, currency: currency)
      result = request(
        "POST",
        "/v1/invoices/#{CheckoutUrl.encode_path_segment(clean_id)}/confirm-payment",
        payload: payload
      )
      raise Error, "Paymos POST /v1/invoices/{id}/confirm-payment response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def create_refund(invoice_id:, external_order_id:, mode: "full", **extra)
      payload = Payloads.build_refund_payload(
        invoice_id: invoice_id,
        external_order_id: external_order_id,
        mode: mode,
        **extra
      )
      result = request("POST", "/v1/refunds", payload: payload)
      raise Error, "Paymos POST /v1/refunds response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def get_refund(refund_id)
      clean_id = begin
        CheckoutUrl.validate_invoice_id(refund_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      result = request("GET", "/v1/refunds/#{CheckoutUrl.encode_path_segment(clean_id)}")
      raise Error, "Paymos GET /v1/refunds/{id} response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def list_refunds(invoice_id: nil, status: nil, created_from: nil, created_to: nil, cursor: nil, limit: nil)
      filters = {}
      clean_inv = Payloads.optional_str_filter(invoice_id, "invoice_id")
      filters["invoice_id"] = clean_inv unless clean_inv.nil?

      unless status.nil?
        if status.is_a?(String)
          filters["status"] = Payloads.require_non_empty_str(status, "status")
        elsif status.is_a?(Array)
          raise ConfigurationError, "status array cannot be empty." if status.empty?

          filters["status"] = status.map { |s| Payloads.require_non_empty_str(s, "status") }
        else
          raise ConfigurationError, "status must be a String or Array of Strings."
        end
      end

      clean_from = Payloads.optional_str_filter(created_from, "created_from")
      filters["created_from"] = clean_from unless clean_from.nil?
      clean_to = Payloads.optional_str_filter(created_to, "created_to")
      filters["created_to"] = clean_to unless clean_to.nil?
      clean_cursor = Payloads.optional_str_filter(cursor, "cursor")
      filters["cursor"] = clean_cursor unless clean_cursor.nil?

      unless limit.nil?
        unless limit.is_a?(Integer) && limit >= 1 && limit <= 100
          raise ConfigurationError, "limit must be an integer between 1 and 100."
        end
        filters["limit"] = limit
      end

      result = request("GET", "/v1/refunds", query: filters)
      raise Error, "Paymos GET /v1/refunds response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def create_payment_channel(external_id:, project_id: nil, **extra)
      resolved_project = project_id.nil? ? @project_id : project_id
      raise ConfigurationError, "project_id is required to create a payment channel." if resolved_project.nil?

      payload = Payloads.build_payment_channel_payload(
        project_id: resolved_project,
        external_id: external_id,
        **extra
      )
      result = request("POST", "/v1/payment-channels", payload: payload)
      raise Error, "Paymos POST /v1/payment-channels response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def get_payment_channel(channel_id)
      clean_id = begin
        CheckoutUrl.validate_invoice_id(channel_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      result = request("GET", "/v1/payment-channels/#{CheckoutUrl.encode_path_segment(clean_id)}")
      raise Error, "Paymos GET /v1/payment-channels/{id} response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def create_withdrawal(amount:, currency:, network:, destination_address:, external_order_id:, **extra)
      payload = Payloads.build_withdrawal_payload(
        amount: amount,
        currency: currency,
        network: network,
        destination_address: destination_address,
        external_order_id: external_order_id,
        **extra
      )
      result = request("POST", "/v1/withdrawals", payload: payload)
      raise Error, "Paymos POST /v1/withdrawals response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def get_withdrawal(withdrawal_id)
      clean_id = begin
        CheckoutUrl.validate_invoice_id(withdrawal_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      result = request("GET", "/v1/withdrawals/#{CheckoutUrl.encode_path_segment(clean_id)}")
      raise Error, "Paymos GET /v1/withdrawals/{id} response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    # GET /v1/balances (requires Payout key rk_*; returns JSON array [{currency, available}]).
    def get_balances
      result = request("GET", "/v1/balances")
      raise Error, "Paymos GET /v1/balances response must be a JSON array." unless result.is_a?(Array)

      result.each do |entry|
        unless entry.is_a?(Hash)
          raise Error, "Paymos GET /v1/balances entry must be a JSON object."
        end

        currency = entry["currency"]
        available = entry["available"]
        unless currency.is_a?(String) &&
               !currency.strip.empty? &&
               currency == currency.strip &&
               currency.ascii_only? &&
               BALANCE_CURRENCY_RE.match?(currency)
          raise Error, "Paymos GET /v1/balances entry must contain a valid uppercase ASCII currency code."
        end

        unless Payloads.valid_non_negative_decimal_amount?(available)
          raise Error, "Paymos GET /v1/balances entry must contain a valid non-negative decimal string available amount."
        end
      end

      result
    end

    # Sandbox simulation helpers (require *_test_* key with matching role).
    def simulate_invoice_payment(invoice_id, stage: "paid", payload: nil)
      clean_id = begin
        CheckoutUrl.validate_prefixed_invoice_id(invoice_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      body =
        if payload.nil?
          unless stage.is_a?(String) && SANDBOX_INVOICE_STAGES.include?(stage)
            raise ConfigurationError,
                  "Sandbox invoice simulation stage must be one of: #{SANDBOX_INVOICE_STAGES.join(", ")}."
          end
          { "stage" => stage }
        else
          payload
        end

      result = request(
        "POST",
        "/v1/sandbox/invoices/#{CheckoutUrl.encode_path_segment(clean_id)}/simulate-payment",
        payload: body
      )
      raise Error, "Paymos sandbox simulate-payment response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    def simulate_refund(refund_id, status: "completed")
      clean_id = begin
        CheckoutUrl.validate_invoice_id(refund_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      unless %w[completed failed cancelled].include?(status)
        raise ConfigurationError, "Sandbox refund simulation status must be completed, failed, or cancelled."
      end

      result = request(
        "POST",
        "/v1/sandbox/refunds/#{CheckoutUrl.encode_path_segment(clean_id)}/simulate",
        payload: { "status" => status }
      )
      raise Error, "Paymos sandbox refund simulate response must be a JSON object." unless result.is_a?(Hash)

      result
    end

    private

    def secret_list
      [@api_key, @api_secret]
    end

    def stdlib_http_transport(method, url, headers, body_bytes, timeout_seconds, max_response_bytes)
      self.class.perform_stdlib_http_request(
        method,
        url,
        headers,
        body_bytes,
        timeout_seconds,
        max_response_bytes,
        monotonic: @monotonic
      )
    end

    def validate_invoice_payment_url!(result, required:, endpoint:)
      payment_url = result["payment_url"]
      if payment_url.nil?
        raise Error, "Paymos #{endpoint} response is missing payment_url." if required

        return
      end

      unless payment_url.is_a?(String)
        raise Error, "Paymos #{endpoint} response payment_url must be a string."
      end

      CheckoutUrl.validate_hosted_checkout_url(payment_url)
    rescue ArgumentError
      raise Error, "Paymos #{endpoint} returned a payment_url outside the Hosted Checkout allowlist."
    end
  end
end
