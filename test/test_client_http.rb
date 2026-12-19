# frozen_string_literal: true

require_relative "test_helper"

class TestClientHttp < Minitest::Test
  def make_payment_client(base_url, **opts)
    SpreePaymos::Client.new(
      api_key: "pk_test_key",
      api_secret: "sk_test_secret",
      project_id: "prj_1",
      base_url: base_url,
      allow_loopback_http: true,
      max_retries: 0,
      **opts
    )
  end

  def make_payout_client(base_url, **opts)
    SpreePaymos::Client.new(
      api_key: "rk_test_key",
      api_secret: "sk_test_secret",
      base_url: base_url,
      allow_loopback_http: true,
      max_retries: 0,
      **opts
    )
  end

  def write_json_response(sock, status, status_text, payload, extra_headers = {})
    body = payload.is_a?(String) ? payload : JSON.generate(payload)
    lines = [
      "HTTP/1.1 #{status} #{status_text}",
      "Content-Type: application/json; charset=utf-8",
      "Content-Length: #{body.bytesize}",
      "Connection: close"
    ]
    extra_headers.each { |k, v| lines << "#{k}: #{v}" }
    sock.write("#{lines.join("\r\n")}\r\n\r\n#{body}")
  end

  def test_blocks_302_redirect_without_following
    handler = lambda do |sock, reqs, mtx|
      req = TestHelpers.read_http_request(sock)
      mtx.synchronize { reqs << req } if req
      sock.write(
        "HTTP/1.1 302 Found\r\n" \
        "Location: https://evil.example.com/steal\r\n" \
        "Content-Length: 0\r\n" \
        "Connection: close\r\n\r\n"
      )
    end

    TestHelpers.with_loopback_server(handler) do |base_url, requests|
      client = make_payment_client(base_url)
      err = assert_raises(SpreePaymos::RedirectError) { client.get_invoice("inv_redirect_1") }
      assert_equal 302, err.status
      assert_equal 1, requests.length
    end
  end

  def test_stalled_streaming_response_aborts_on_monotonic_wall_clock_deadline
    # Drip 1 byte every 60ms so no single socket read stalls for 250ms,
    # proving the monotonic wall-clock deadline (not just per-read timeout) fires.
    handler = lambda do |sock, _reqs, _mtx|
      TestHelpers.read_http_request(sock)
      sock.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
      sock.flush
      25.times do
        sock.write("1\r\n \r\n")
        sock.flush
        sleep 0.06
      end
      sock.write("2\r\n{}\r\n0\r\n\r\n")
    end

    TestHelpers.with_loopback_server(handler) do |base_url, _|
      client = make_payment_client(base_url, timeout_seconds: 0.25)
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      assert_raises(SpreePaymos::TimeoutError) { client.get_invoice("inv_slow_1") }
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
      assert_operator elapsed, :<, 1.2
    end
  end

  def test_oversized_response_aborts_on_content_length_and_chunked_stream
    cl_handler = lambda do |sock, _reqs, _mtx|
      TestHelpers.read_http_request(sock)
      sock.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50000\r\nConnection: close\r\n\r\n{}")
    end

    TestHelpers.with_loopback_server(cl_handler) do |base_url, _|
      client = make_payment_client(base_url, max_response_bytes: 256)
      assert_raises(SpreePaymos::ResponseTooLargeError) { client.get_invoice("inv_big_cl") }
    end

    chunked_handler = lambda do |sock, _reqs, _mtx|
      TestHelpers.read_http_request(sock)
      sock.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
      chunk = "a" * 128
      5.times do
        sock.write("#{chunk.bytesize.to_s(16)}\r\n#{chunk}\r\n")
        sock.flush
      end
      sock.write("0\r\n\r\n")
    end

    TestHelpers.with_loopback_server(chunked_handler) do |base_url, _|
      client = make_payment_client(base_url, max_response_bytes: 256)
      assert_raises(SpreePaymos::ResponseTooLargeError) { client.get_invoice("inv_big_chunk") }
    end
  end

  def test_create_invoice_and_get_invoice_validate_hosted_checkout_payment_url
    handler = lambda do |sock, reqs, mtx|
      req = TestHelpers.read_http_request(sock)
      mtx.synchronize { reqs << req } if req
      if req[:method] == "POST" && req[:target] == "/v1/invoices"
        body = JSON.parse(req[:body])
        bad_url = body["external_order_id"] == "order-evil-url"
        url = bad_url ? "https://evil.example.com/phish" : "https://checkout.paymos.io/invoice/inv_ok_1"
        write_json_response(sock, 201, "Created", {
          "invoice_id" => "inv_ok_1",
          "project_id" => "prj_1",
          "status" => "awaiting_client",
          "payment_url" => url
        })
      elsif req[:method] == "GET" && req[:target] == "/v1/invoices/inv_good_get"
        write_json_response(sock, 200, "OK", {
          "invoice_id" => "inv_good_get",
          "status" => "awaiting_payment",
          "payment_url" => "https://pay.paymos.io/i/inv_good_get"
        })
      elsif req[:method] == "GET" && req[:target] == "/v1/invoices/inv_bad_get"
        write_json_response(sock, 200, "OK", {
          "invoice_id" => "inv_bad_get",
          "status" => "awaiting_payment",
          "payment_url" => "https://checkout.paymos.io/invoice/inv_bad_get?redirect=https://evil.example.com"
        })
      else
        write_json_response(sock, 404, "Not Found", { "status" => 404, "title" => "Not Found", "detail" => "Missing." })
      end
    end

    TestHelpers.with_loopback_server(handler) do |base_url, requests|
      client = make_payment_client(base_url, clock: -> { 1_700_000_000 })

      created = client.create_invoice(amount: "47.00", currency: "USD", external_order_id: "order-ok-1")
      assert_equal "https://checkout.paymos.io/invoice/inv_ok_1", created["payment_url"]
      assert requests.first[:headers]["authorization"].start_with?("HMAC-SHA256 pk_test_key:")
      assert_equal "1700000000", requests.first[:headers]["x-request-timestamp"]

      assert_raises(SpreePaymos::Error) do
        client.create_invoice(amount: "47.00", currency: "USD", external_order_id: "order-evil-url")
      end

      fetched = client.get_invoice("inv_good_get")
      assert_equal "https://pay.paymos.io/i/inv_good_get", fetched["payment_url"]

      assert_raises(SpreePaymos::Error) { client.get_invoice("inv_bad_get") }
    end
  end

  def test_get_time_is_unsigned_and_validates_bounds
    handler = lambda do |sock, reqs, mtx|
      req = TestHelpers.read_http_request(sock)
      mtx.synchronize { reqs << req } if req
      write_json_response(sock, 200, "OK", { "server_time" => 1_700_000_000 })
    end

    TestHelpers.with_loopback_server(handler) do |base_url, requests|
      ts = SpreePaymos::Client.fetch_server_time(base_url: base_url, allow_loopback_http: true)
      assert_equal 1_700_000_000, ts
      assert_nil requests.first[:headers]["authorization"]
      assert_nil requests.first[:headers]["x-request-timestamp"]

      client = make_payment_client(base_url)
      res = client.get_time
      assert_equal 1_700_000_000, res["server_time"]
      assert_nil requests.last[:headers]["authorization"]
      assert_nil requests.last[:headers]["x-request-timestamp"]
    end
  end

  def test_wire_contracts_invoices_cancel_channels_withdrawals_and_balances
    handler = lambda do |sock, reqs, mtx|
      req = TestHelpers.read_http_request(sock)
      mtx.synchronize { reqs << req } if req
      case [req[:method], req[:target]]
      when ["POST", "/v1/invoices/inv_1/cancel"]
        write_json_response(sock, 200, "OK", { "invoice_id" => "inv_1", "status" => "cancelled" })
      when ["POST", "/v1/payment-channels"]
        write_json_response(sock, 201, "Created", { "id" => "pch_1", "project_id" => "prj_1", "external_id" => "cust-1" })
      when ["POST", "/v1/withdrawals"]
        write_json_response(sock, 201, "Created", { "withdrawal_id" => "wdr_1", "status" => "created" })
      when ["GET", "/v1/balances"]
        write_json_response(sock, 200, "OK", [
          { "currency" => "USDT", "available" => "150.250000" },
          { "currency" => "XAUT", "available" => "0.125000" }
        ])
      else
        write_json_response(sock, 404, "Not Found", { "status" => 404, "title" => "Not Found", "detail" => "Not found." })
      end
    end

    TestHelpers.with_loopback_server(handler) do |base_url, requests|
      pay_client = make_payment_client(base_url)
      payout_client = make_payout_client(base_url)

      # Strict 8-field allowlist on POST /v1/invoices rejects description/callback_url
      assert_raises(SpreePaymos::ConfigurationError) do
        pay_client.create_invoice(amount: "10.00", currency: "USD", external_order_id: "ord-1", description: "bad")
      end
      assert_raises(SpreePaymos::ConfigurationError) do
        pay_client.create_invoice(amount: "10.00", currency: "USD", external_order_id: "ord-1", callback_url: "https://example.com")
      end
      assert_raises(SpreePaymos::ConfigurationError) do
        pay_client.create_invoice(amount: "10.00", currency: "USD", external_order_id: "wgt_forbidden")
      end
      assert_raises(SpreePaymos::ConfigurationError) do
        pay_client.create_invoice(project_id: "bad_proj", amount: "10.00", currency: "USD", external_order_id: "ord-1")
      end

      # Cancel invoice requires 1..500 codepoint reason JSON body
      assert_raises(SpreePaymos::ConfigurationError) { pay_client.cancel_invoice("inv_1", reason: "   ") }
      assert_raises(SpreePaymos::ConfigurationError) { pay_client.cancel_invoice("inv_1", reason: "a" * 501) }
      cancelled = pay_client.cancel_invoice("inv_1", reason: "Customer cancelled order")
      assert_equal "cancelled", cancelled["status"]
      assert_equal({ "reason" => "Customer cancelled order" }, JSON.parse(requests.last[:body]))

      # Payment channel strictly accepts project_id + external_id ONLY (NO network)
      assert_raises(SpreePaymos::ConfigurationError) do
        pay_client.create_payment_channel(external_id: "cust-1", network: "TRC20")
      end
      ch = pay_client.create_payment_channel(external_id: "cust-1")
      assert_equal "pch_1", ch["id"]
      assert_equal({ "project_id" => "prj_1", "external_id" => "cust-1" }, JSON.parse(requests.last[:body]))

      # Withdrawals allow full token decimals (>2dp) and reject NEAR/SUI
      %w[NEAR SUI].each do |dep_only|
        assert_raises(SpreePaymos::ConfigurationError) do
          payout_client.create_withdrawal(
            amount: "10.123456",
            currency: "USDT",
            network: dep_only,
            destination_address: "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE",
            external_order_id: "wdr-bad-#{dep_only}"
          )
        end
      end

      wdr = payout_client.create_withdrawal(
        amount: "10.12345678",
        currency: "USDT",
        network: "TRC20",
        destination_address: "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE",
        external_order_id: "wdr-ok-1"
      )
      assert_equal "wdr_1", wdr["withdrawal_id"]
      assert_equal "10.12345678", JSON.parse(requests.last[:body])["amount"]

      # GET /v1/balances requires rk_* and returns JSON Array [{currency, available}]
      assert_raises(SpreePaymos::ConfigurationError) { pay_client.get_balances }
      balances = payout_client.get_balances
      assert_kind_of Array, balances
      assert_equal 2, balances.length
      assert_equal "USDT", balances.first["currency"]
      assert_equal "150.250000", balances.first["available"]
    end
  end

  def test_retry_on_429_with_retry_after_and_problem_details_error
    attempts = 0
    handler = lambda do |sock, _reqs, _mtx|
      TestHelpers.read_http_request(sock)
      attempts += 1
      if attempts == 1
        write_json_response(
          sock,
          429,
          "Too Many Requests",
          {
            "type" => "about:blank",
            "title" => "Too Many Requests",
            "status" => 429,
            "detail" => "Rate limited.",
            "code" => "rate_limit"
          },
          { "Retry-After" => "0" }
        )
      else
        write_json_response(sock, 200, "OK", {
          "invoice_id" => "inv_retry_ok",
          "status" => "paid",
          "payment_url" => "https://checkout.paymos.io/invoice/inv_retry_ok"
        })
      end
    end

    TestHelpers.with_loopback_server(handler) do |base_url, _|
      sleeps = []
      client = make_payment_client(
        base_url,
        max_retries: 2,
        base_delay_seconds: 0.01,
        sleep_fn: ->(d) { sleeps << d }
      )
      inv = client.get_invoice("inv_retry_ok")
      assert_equal "paid", inv["status"]
      assert_equal 2, attempts
      assert_equal 1, sleeps.length
    end
  end

  def test_h4_ipv6_loopback_works_with_unbracketed_hostname
    handler = lambda do |sock, reqs, mtx|
      req = TestHelpers.read_http_request(sock)
      mtx.synchronize { reqs << req } if req
      write_json_response(sock, 200, "OK", { "server_time" => 1_700_000_000 })
    end

    begin
      TestHelpers.with_loopback_server(handler, bind_host: "::1") do |base_url, requests|
        ts = SpreePaymos::Client.fetch_server_time(base_url: base_url, allow_loopback_http: true)
        assert_equal 1_700_000_000, ts
        assert_match(/\A\[::1\]:\d+\z/, requests.first[:headers]["host"])
        assert_equal "identity", requests.first[:headers]["accept-encoding"]
      end
    rescue Errno::EADDRNOTAVAIL, Errno::EAFNOSUPPORT, SocketError
      skip "IPv6 loopback (::1) unavailable in this container"
    end
  end

  def test_h5_slow_drip_headers_stalled_first_chunk_and_204_respect_monotonic_deadline
    # 1. Slow-drip headers: 1 header every 60ms for 25 lines with timeout_seconds: 0.25 -> TimeoutError
    slow_headers = lambda do |sock, _reqs, _mtx|
      TestHelpers.read_http_request(sock)
      sock.write("HTTP/1.1 200 OK\r\n")
      sock.flush
      25.times do |idx|
        sock.write("X-Pad-#{idx}: value\r\n")
        sock.flush
        sleep 0.06
      end
      sock.write("Content-Length: 2\r\nConnection: close\r\n\r\n{}")
    end

    TestHelpers.with_loopback_server(slow_headers) do |base_url, _|
      client = make_payment_client(base_url, timeout_seconds: 0.25)
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      assert_raises(SpreePaymos::TimeoutError) { client.get_invoice("inv_slow_hdr") }
      assert_operator(Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 1.2)
    end

    # 2. Stalled first body chunk after headers arrive
    stalled_body = lambda do |sock, _reqs, _mtx|
      TestHelpers.read_http_request(sock)
      sock.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 20\r\nConnection: close\r\n\r\n")
      sock.flush
      sleep 1.5
    end

    TestHelpers.with_loopback_server(stalled_body) do |base_url, _|
      client = make_payment_client(base_url, timeout_seconds: 0.20)
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      assert_raises(SpreePaymos::TimeoutError) { client.get_invoice("inv_stall_first") }
      assert_operator(Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 1.2)
    end

    # 3. 204 No Content with slow headers exceeds deadline -> TimeoutError; fast 204 returns {}
    slow_204 = lambda do |sock, _reqs, _mtx|
      req = TestHelpers.read_http_request(sock)
      if req[:target].include?("inv_slow_204")
        sock.write("HTTP/1.1 204 No Content\r\n")
        sock.flush
        15.times do |idx|
          sock.write("X-Wait-#{idx}: 1\r\n")
          sock.flush
          sleep 0.05
        end
        sock.write("Connection: close\r\n\r\n")
      else
        sock.write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
      end
    end

    TestHelpers.with_loopback_server(slow_204) do |base_url, _|
      client = make_payment_client(base_url, timeout_seconds: 0.20)
      assert_raises(SpreePaymos::TimeoutError) { client.get_invoice("inv_slow_204") }
      assert_equal({}, client.get_invoice("inv_fast_204"))
    end
  end

  def test_h6_inv_prefix_enforced_and_m15_simulate_invoice_payment_stage_and_l20_withdrawal_order_id
    captured = []
    mock_transport = lambda do |method, url, headers, body_bytes, _timeout, _max_bytes|
      captured << { method: method, path: URI.parse(url).path, headers: headers, body: body_bytes ? JSON.parse(body_bytes) : nil }
      SpreePaymos::Client::HttpResponse.new(
        status: 200,
        body: JSON.generate("invoice_id" => "inv_1", "status" => "paid", "withdrawal_id" => "wdr_200"),
        headers: {}
      )
    end

    pay_client = make_payment_client("https://api.paymos.io", allow_loopback_http: false, transport: mock_transport)
    payout_client = make_payout_client("https://api.paymos.io", allow_loopback_http: false, transport: mock_transport)

    # H-6: non-inv_ IDs rejected on all 4 invoice operations
    %w[abc_123 wdr_1 12345].each do |bad_id|
      assert_raises(SpreePaymos::ConfigurationError) { pay_client.get_invoice(bad_id) }
      assert_raises(SpreePaymos::ConfigurationError) { pay_client.cancel_invoice(bad_id, reason: "test") }
      assert_raises(SpreePaymos::ConfigurationError) { pay_client.confirm_invoice_payment(bad_id, network: "TRC20", currency: "USDT") }
      assert_raises(SpreePaymos::ConfigurationError) { pay_client.simulate_invoice_payment(bad_id) }
    end

    # M-15: simulate_invoice_payment sends {"stage" => "paid"} by default and validates stage allowlist
    pay_client.simulate_invoice_payment("inv_1")
    assert_equal({ "stage" => "paid" }, captured.last[:body])
    %w[overpaid underpay cancel].each do |stage|
      pay_client.simulate_invoice_payment("inv_1", stage: stage)
      assert_equal({ "stage" => stage }, captured.last[:body])
    end
    assert_raises(SpreePaymos::ConfigurationError) { pay_client.simulate_invoice_payment("inv_1", stage: "invalid") }

    # L-20: withdrawal external_order_id accepts up to 200 UTF-16 code units, rejects 201
    order_200 = "w" * 200
    payout_client.create_withdrawal(
      amount: "10.123456",
      currency: "USDT",
      network: "TRC20",
      destination_address: "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE",
      external_order_id: order_200
    )
    assert_equal order_200, captured.last[:body]["external_order_id"]

    assert_raises(SpreePaymos::ConfigurationError) do
      payout_client.create_withdrawal(
        amount: "10.123456",
        currency: "USDT",
        network: "TRC20",
        destination_address: "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE",
        external_order_id: "w" * 201
      )
    end
  end

  def test_h7_get_balances_strict_validation_and_m16_fetch_server_time_guards
    [
      '{"balances":[]}',
      '["not-an-object"]',
      '[{"currency":"","available":"10.00"}]',
      '[{"currency":" USDT ","available":"10.00"}]',
      '[{"currency":"usdt","available":"10.00"}]',
      '[{"currency":"USDT","available":"-1.00"}]',
      '[{"currency":"USDT","available":"abc"}]',
      '[{"currency":"USDT","available":""}]'
    ].each do |bad_body|
      transport = ->(*_args) { SpreePaymos::Client::HttpResponse.new(status: 200, body: bad_body, headers: {}) }
      payout = make_payout_client("https://api.paymos.io", allow_loopback_http: false, transport: transport)
      assert_raises(SpreePaymos::Error, "Expected rejection for balances body #{bad_body}") { payout.get_balances }
    end

    # M-16: fetch_server_time validates timeout_seconds & max_response_bytes and wraps transport errors
    [Float::NAN, Float::INFINITY, -Float::INFINITY, 0, -1, "10"].each do |bad_timeout|
      assert_raises(SpreePaymos::ConfigurationError) do
        SpreePaymos::Client.fetch_server_time(timeout_seconds: bad_timeout)
      end
    end
    [0, 63, -5, "1024"].each do |bad_cap|
      assert_raises(SpreePaymos::ConfigurationError) do
        SpreePaymos::Client.fetch_server_time(max_response_bytes: bad_cap)
      end
    end

    failing_transport = ->(*_args) { raise SocketError, "getaddrinfo failed" }
    err = assert_raises(SpreePaymos::Error) do
      SpreePaymos::Client.fetch_server_time(transport: failing_transport)
    end
    assert_includes err.message, "SocketError"

    # R2-M1: End-to-end client.list_invoices with benign literal '%' in external_order_id
    seen_urls = []
    ok_transport = lambda do |_method, url, _headers, _body, _timeout, _cap|
      seen_urls << url
      SpreePaymos::Client::HttpResponse.new(status: 200, body: '{"items":[]}', headers: {})
    end
    pay_client = make_payment_client("https://api.paymos.io", allow_loopback_http: false, transport: ok_transport)
    res = pay_client.list_invoices(external_order_id: "order-100%off")
    assert_equal({ "items" => [] }, res)
    assert_equal "https://api.paymos.io/v1/invoices?external_order_id=order-100%25off", seen_urls.first
  end
end
