# frozen_string_literal: true

require_relative "test_helper"

class TestSpreeGateway < Minitest::Test
  MockLineItem = Struct.new(:name, :quantity, :price, :description, keyword_init: true)
  MockOrder = Struct.new(:number, :total, :currency, :user_id, :line_items, keyword_init: true)
  MockSpreePayment = Struct.new(:number, :amount, keyword_init: true)

  def make_gateway
    SpreePaymos::Gateway.new(
      project_id: "prj_spree_1",
      api_key: "pk_test_spree_key",
      api_secret: "sk_test_spree_secret",
      webhook_secret: "whsec_spree_secret",
      previous_webhook_secret: "whsec_spree_prev",
      customer_fee_percent: 0
    )
  end

  def test_spree_gateway_conventions_and_redacted_inspect
    gw = make_gateway
    assert_equal "paymos", gw.method_type
    assert_nil gw.payment_source_class
    assert_equal false, gw.source_required?
    # C-3: auto_capture? MUST be false so Spree calls authorize! and leaves payment pending until webhook.
    assert_equal false, gw.auto_capture?
    assert_equal true, gw.test_mode?
    assert_equal "prj_spree_1", gw.preferred_project_id
    assert_equal "whsec_spree_secret", gw.preferred_webhook_secret
    assert_equal "whsec_spree_prev", gw.preferred_previous_webhook_secret

    inspected = gw.inspect
    refute_includes inspected, "sk_test_spree_secret"
    refute_includes inspected, "whsec_spree_secret"
    assert_includes inspected, "pk_test_****"
  end

  def test_create_invoice_for_order_void_cancel_and_credit_via_mock_transport
    captured = []
    invoice_status = "paid"
    mock_transport = lambda do |method, url, headers, body_bytes, _timeout, _max_bytes|
      captured << { method: method, url: url, headers: headers, body: body_bytes ? JSON.parse(body_bytes) : nil }
      case [method, URI.parse(url).path]
      when ["POST", "/v1/invoices"]
        SpreePaymos::Client::HttpResponse.new(
          status: 201,
          body: JSON.generate(
            "invoice_id" => "inv_spree_order_1",
            "project_id" => "prj_spree_1",
            "status" => "awaiting_client",
            "is_test" => true,
            "payment_url" => "https://checkout.paymos.io/invoice/inv_spree_order_1"
          ),
          headers: {}
        )
      when ["POST", "/v1/invoices/inv_spree_order_1/cancel"]
        SpreePaymos::Client::HttpResponse.new(
          status: 200,
          body: JSON.generate("invoice_id" => "inv_spree_order_1", "status" => "cancelled"),
          headers: {}
        )
      when ["GET", "/v1/invoices/inv_spree_order_1"]
        SpreePaymos::Client::HttpResponse.new(
          status: 200,
          body: JSON.generate(
            "invoice_id" => "inv_spree_order_1",
            "project_id" => "prj_spree_1",
            "status" => invoice_status,
            "is_test" => true,
            "order" => { "external_id" => "R987654321-P112233", "amount" => "59", "currency" => "USD" }
          ),
          headers: {}
        )
      when ["POST", "/v1/refunds"]
        SpreePaymos::Client::HttpResponse.new(
          status: 201,
          body: JSON.generate(
            "withdrawal_id" => "wdr_spree_ref_1",
            "invoice_id" => "inv_spree_order_1",
            "mode" => "full",
            "status" => "created",
            "is_test" => true
          ),
          headers: {}
        )
      else
        SpreePaymos::Client::HttpResponse.new(status: 404, body: "{}", headers: {})
      end
    end

    gw = make_gateway
    api_client = gw.client(transport: mock_transport, clock: -> { 1_700_000_000 })

    order = MockOrder.new(
      number: "R987654321",
      total: BigDecimal("59.00"),
      currency: "USD",
      user_id: 42,
      line_items: [
        MockLineItem.new(name: "Studio Pro", quantity: 2, price: BigDecimal("24.50"), description: "One-month access"),
        MockLineItem.new(name: "Priority Support", quantity: 1, price: BigDecimal("10.00"), description: nil)
      ]
    )
    payment = MockSpreePayment.new(number: "P112233", amount: BigDecimal("59.00"))

    invoice = gw.create_invoice_for_order(order, payment: payment, api_client: api_client)
    assert_equal "inv_spree_order_1", invoice["invoice_id"]
    assert_equal "https://checkout.paymos.io/invoice/inv_spree_order_1", invoice["payment_url"]

    req_body = captured.first[:body]
    assert_equal "prj_spree_1", req_body["project_id"]
    assert_equal "59.00", req_body["amount"]
    assert_equal "USD", req_body["currency"]
    assert_equal "R987654321-P112233", req_body["external_order_id"]
    assert_equal 0, req_body["customer_fee_percent"]
    assert_equal "spree-user-42", req_body["client_id"]
    assert_equal 2, req_body["products"].length
    assert_empty(req_body.keys - SpreePaymos::Catalog::INVOICE_CREATE_ALLOWED_FIELDS)

    # void / cancel sends POST /v1/invoices/{id}/cancel with required reason
    void_resp = gw.cancel("inv_spree_order_1", payment, api_client: api_client)
    assert void_resp.success?
    assert_equal "inv_spree_order_1", void_resp.authorization
    assert_equal({ "reason" => "Spree payment P112233 cancelled" }, captured[1][:body])

    # H-12: cancel(response_code, reason: "...") with keyword options works without payment argument
    kw_cancel_resp = gw.cancel("inv_spree_order_1", reason: "Out of stock", api_client: api_client)
    assert kw_cancel_resp.success?
    assert_equal({ "reason" => "Out of stock" }, captured[2][:body])

    # credit triggers server-calculated POST /v1/refunds WITHOUT amount/address fields
    credit_resp = gw.credit(5900, "inv_spree_order_1", external_order_id: "spree-refund-99", api_client: api_client)
    assert credit_resp.success?
    assert_equal "wdr_spree_ref_1", credit_resp.authorization
    assert_equal(
      { "invoice_id" => "inv_spree_order_1", "mode" => "full", "external_order_id" => "spree-refund-99" },
      captured.last[:body]
    )

    # Any other amount is refused: "full" would pay the buyer more than the merchant asked for.
    [1000, 5899, 5901].each do |cents|
      sent = captured.length
      partial = gw.credit(cents, "inv_spree_order_1", external_order_id: "spree-refund-100", api_client: api_client)
      refute partial.success?
      assert_match(/Nothing was refunded/, partial.message)
      assert_equal ["GET"], captured[sent..].map { |request| request[:method] }
    end

    # On an overpaid invoice "full" returns the overpayment too, so even the order amount is refused.
    invoice_status = "paid_over"
    sent = captured.length
    overpaid = gw.credit(5900, "inv_spree_order_1", external_order_id: "spree-refund-101", api_client: api_client)
    refute overpaid.success?
    assert_match(/Nothing was refunded/, overpaid.message)
    assert_equal ["GET"], captured[sent..].map { |request| request[:method] }
  end

  def test_c3_authorize_creates_pending_invoice_and_purchase_fails_closed_unless_settled
    statuses = {
      "inv_unpaid_1" => "awaiting_payment",
      "inv_paid_1" => "paid",
      "inv_over_1" => "paid_over"
    }
    mock_transport = lambda do |method, url, _headers, _body_bytes, _timeout, _max_bytes|
      path = URI.parse(url).path
      if method == "POST" && path == "/v1/invoices"
        SpreePaymos::Client::HttpResponse.new(
          status: 201,
          body: JSON.generate(
            "invoice_id" => "inv_unpaid_1",
            "project_id" => "prj_spree_1",
            "status" => "awaiting_client",
            "is_test" => true,
            "payment_url" => "https://checkout.paymos.io/invoice/inv_unpaid_1"
          ),
          headers: {}
        )
      elsif method == "GET" && path.start_with?("/v1/invoices/")
        inv_id = path.delete_prefix("/v1/invoices/")
        SpreePaymos::Client::HttpResponse.new(
          status: 200,
          body: JSON.generate(
            "invoice_id" => inv_id,
            "project_id" => "prj_spree_1",
            "status" => statuses.fetch(inv_id, "awaiting_payment"),
            "is_test" => true,
            "payment_url" => "https://checkout.paymos.io/invoice/#{inv_id}"
          ),
          headers: {}
        )
      else
        SpreePaymos::Client::HttpResponse.new(status: 404, body: "{}", headers: {})
      end
    end

    gw = make_gateway
    api_client = gw.client(transport: mock_transport, clock: -> { 1_700_000_000 })

    # authorize creates pending invoice, persists is_test, and succeeds for pending Spree authorization
    auth_resp = gw.authorize(4700, nil, currency: "USD", order_id: "R100", api_client: api_client)
    assert auth_resp.success?
    assert_equal "inv_unpaid_1", auth_resp.authorization
    assert_equal true, auth_resp.params["is_test"]
    assert_equal "prj_spree_1", auth_resp.params["project_id"]

    # purchase without an invoice_id MUST fail closed (never mark unpaid order paid!)
    purch_no_id = gw.purchase(4700, nil, currency: "USD", order_id: "R100", api_client: api_client)
    refute purch_no_id.success?

    # purchase with an unsettled invoice_id MUST fail closed
    purch_unpaid = gw.purchase(4700, nil, invoice_id: "inv_unpaid_1", api_client: api_client)
    refute purch_unpaid.success?

    # purchase succeeds ONLY when invoice is verified paid or paid_over
    assert gw.purchase(4700, nil, invoice_id: "inv_paid_1", api_client: api_client).success?
    assert gw.purchase(4700, nil, invoice_id: "inv_over_1", api_client: api_client).success?
  end

  def test_gateway_enforces_strict_is_test_and_project_id_in_authorize_purchase_and_capture
    live_gw = SpreePaymos::Gateway.new(
      project_id: "prj_live_1",
      api_key: TestHelpers.synth_live_key("pk", "spree_key"),
      api_secret: TestHelpers.synth_live_secret("spree_secret"),
      webhook_secret: "whsec_live_secret"
    )
    assert_equal false, live_gw.test_mode?

    responses = {
      "inv_sbx_paid" => {
        "invoice_id" => "inv_sbx_paid",
        "project_id" => "prj_live_1",
        "status" => "paid",
        "is_test" => true,
        "payment_url" => "https://checkout.paymos.io/invoice/inv_sbx_paid"
      },
      "inv_missing_flag" => {
        "invoice_id" => "inv_missing_flag",
        "project_id" => "prj_live_1",
        "status" => "paid",
        "payment_url" => "https://checkout.paymos.io/invoice/inv_missing_flag"
      },
      "inv_string_flag" => {
        "invoice_id" => "inv_string_flag",
        "project_id" => "prj_live_1",
        "status" => "paid",
        "is_test" => "false",
        "payment_url" => "https://checkout.paymos.io/invoice/inv_string_flag"
      },
      "inv_wrong_proj" => {
        "invoice_id" => "inv_wrong_proj",
        "project_id" => "prj_other_999",
        "status" => "paid",
        "is_test" => false,
        "payment_url" => "https://checkout.paymos.io/invoice/inv_wrong_proj"
      },
      "inv_live_paid" => {
        "invoice_id" => "inv_live_paid",
        "project_id" => "prj_live_1",
        "status" => "paid",
        "is_test" => false,
        "payment_url" => "https://checkout.paymos.io/invoice/inv_live_paid"
      }
    }

    mock_transport = lambda do |method, url, _headers, _body_bytes, _timeout, _max_bytes|
      path = URI.parse(url).path
      if method == "POST" && path == "/v1/invoices"
        SpreePaymos::Client::HttpResponse.new(
          status: 201,
          body: JSON.generate(
            "invoice_id" => "inv_live_created",
            "project_id" => "prj_live_1",
            "status" => "awaiting_client",
            "is_test" => false,
            "payment_url" => "https://checkout.paymos.io/invoice/inv_live_created"
          ),
          headers: {}
        )
      elsif method == "GET" && path.start_with?("/v1/invoices/")
        inv_id = path.delete_prefix("/v1/invoices/")
        SpreePaymos::Client::HttpResponse.new(
          status: 200,
          body: JSON.generate(responses.fetch(inv_id)),
          headers: {}
        )
      else
        SpreePaymos::Client::HttpResponse.new(status: 404, body: "{}", headers: {})
      end
    end

    api_client = live_gw.client(transport: mock_transport, clock: -> { 1_700_000_000 })

    # authorize persists strict boolean is_test: false for live gateway
    auth_created = live_gw.authorize(4700, nil, currency: "USD", order_id: "R200", api_client: api_client)
    assert auth_created.success?
    assert_equal false, auth_created.params["is_test"]
    assert_equal "prj_live_1", auth_created.params["project_id"]

    # sandbox, missing is_test, non-boolean is_test, and foreign project_id MUST fail in authorize, purchase, and capture
    %w[inv_sbx_paid inv_missing_flag inv_string_flag inv_wrong_proj].each do |bad_id|
      refute live_gw.authorize(4700, nil, invoice_id: bad_id, api_client: api_client).success?, "authorize #{bad_id}"
      refute live_gw.purchase(4700, nil, invoice_id: bad_id, api_client: api_client).success?, "purchase #{bad_id}"
      refute live_gw.capture(4700, bad_id, api_client: api_client).success?, "capture #{bad_id}"
    end

    # genuine live settled invoice matching project_id succeeds in purchase and capture
    ok_purchase = live_gw.purchase(4700, nil, invoice_id: "inv_live_paid", api_client: api_client)
    assert ok_purchase.success?
    assert_equal false, ok_purchase.params["is_test"]

    ok_capture = live_gw.capture(4700, "inv_live_paid", api_client: api_client)
    assert ok_capture.success?
    assert_equal false, ok_capture.params["is_test"]
  end

  def test_a10_06_credit_enforces_invoice_env_project_and_refund_strict_is_test
    live_gw = SpreePaymos::Gateway.new(
      project_id: "prj_live_1",
      api_key: TestHelpers.synth_live_key("pk", "spree_credit_key"),
      api_secret: TestHelpers.synth_live_secret("spree_credit_secret"),
      webhook_secret: "whsec_live_secret"
    )
    assert_equal false, live_gw.test_mode?

    refund_calls = 0
    refund_response_payload = {
      "withdrawal_id" => "wdr_live_1",
      "invoice_id" => "inv_live_ok",
      "mode" => "full",
      "status" => "created",
      "is_test" => false
    }

    invoices = {
      "inv_sbx_credit" => {
        "invoice_id" => "inv_sbx_credit",
        "project_id" => "prj_live_1",
        "status" => "paid",
        "is_test" => true,
        "order" => { "amount" => "47.00", "currency" => "USD" }
      },
      "inv_missing_flag_credit" => {
        "invoice_id" => "inv_missing_flag_credit",
        "project_id" => "prj_live_1",
        "status" => "paid",
        "order" => { "amount" => "47.00", "currency" => "USD" }
      },
      "inv_wrong_proj_credit" => {
        "invoice_id" => "inv_wrong_proj_credit",
        "project_id" => "prj_other",
        "status" => "paid",
        "is_test" => false,
        "order" => { "amount" => "47.00", "currency" => "USD" }
      },
      "inv_live_ok" => {
        "invoice_id" => "inv_live_ok",
        "project_id" => "prj_live_1",
        "status" => "paid",
        "is_test" => false,
        "order" => { "amount" => "47.00", "currency" => "USD" }
      },
      "inv_live_overpaid" => {
        "invoice_id" => "inv_live_overpaid",
        "project_id" => "prj_live_1",
        "status" => "paid_over",
        "is_test" => false,
        "order" => { "amount" => "47.00", "currency" => "USD" }
      }
    }

    mock_transport = lambda do |method, url, _headers, _body_bytes, _timeout, _max_bytes|
      path = URI.parse(url).path
      if method == "GET" && path.start_with?("/v1/invoices/")
        inv_id = path.delete_prefix("/v1/invoices/")
        SpreePaymos::Client::HttpResponse.new(status: 200, body: JSON.generate(invoices.fetch(inv_id)), headers: {})
      elsif method == "POST" && path == "/v1/refunds"
        refund_calls += 1
        SpreePaymos::Client::HttpResponse.new(status: 201, body: JSON.generate(refund_response_payload), headers: {})
      else
        SpreePaymos::Client::HttpResponse.new(status: 404, body: "{}", headers: {})
      end
    end

    api_client = live_gw.client(transport: mock_transport, clock: -> { 1_700_000_000 })

    # Both mode="full" and mode="overpayment" MUST reject sandbox/missing-flag/wrong-project invoices BEFORE POST /v1/refunds
    %w[inv_sbx_credit inv_missing_flag_credit inv_wrong_proj_credit].each do |bad_id|
      %w[full overpayment].each do |mode|
        resp = live_gw.credit(4700, bad_id, mode: mode, api_client: api_client)
        refute resp.success?, "credit #{bad_id} mode=#{mode}"
      end
    end
    assert_equal 0, refund_calls

    # Strict refund["is_test"] check rejects missing, nil, string, int, or mismatched (true) values
    [
      refund_response_payload.reject { |k, _| k == "is_test" },
      refund_response_payload.merge("is_test" => nil),
      refund_response_payload.merge("is_test" => "false"),
      refund_response_payload.merge("is_test" => 0),
      refund_response_payload.merge("is_test" => true)
    ].each do |bad_refund|
      refund_response_payload = bad_refund
      resp = live_gw.credit(4700, "inv_live_ok", mode: "full", api_client: api_client)
      refute resp.success?, "expected failure for refund payload #{bad_refund.inspect}"
      assert_match(/environment mismatch/, resp.message)
    end

    # Genuine live full & overpayment refunds with strict is_test: false succeed
    refund_response_payload = {
      "withdrawal_id" => "wdr_live_ok_full",
      "invoice_id" => "inv_live_ok",
      "mode" => "full",
      "status" => "created",
      "is_test" => false
    }
    ok_full = live_gw.credit(4700, "inv_live_ok", mode: "full", api_client: api_client)
    assert ok_full.success?
    assert_equal false, ok_full.params["is_test"]

    refund_response_payload = {
      "withdrawal_id" => "wdr_live_ok_over",
      "invoice_id" => "inv_live_overpaid",
      "mode" => "overpayment",
      "status" => "created",
      "is_test" => false
    }
    ok_over = live_gw.credit(500, "inv_live_overpaid", mode: "overpayment", api_client: api_client)
    assert ok_over.success?
    assert_equal false, ok_over.params["is_test"]
  end

  def test_m17_spree_gateway_and_payment_method_fallback_sti_naming_and_registration
    # 1. Spree::Gateway present -> const_set BEFORE preference declarations, registers in BOTH registries
    stub_spree = Module.new do
      class << self
        attr_accessor :payment_methods
      end
    end
    stub_spree.payment_methods = []

    names_during_preference = []
    stub_gateway_base = Class.new do
      define_singleton_method(:preference) do |pref_name, type, **opts|
        names_during_preference << name
        @defined_preferences ||= {}
        @defined_preferences[pref_name] = { type: type, opts: opts }
      end

      def self.defined_preferences
        @defined_preferences || {}
      end
    end
    stub_spree.const_set(:Gateway, stub_gateway_base)

    Object.const_set(:Spree, stub_spree) unless Object.const_defined?(:Spree, false)

    begin
      klass = SpreePaymos::Gateway.define_spree_gateway!
      refute_nil klass
      assert_equal Spree::Gateway::Paymos, klass
      assert klass < Spree::Gateway
      # M-17: Class name MUST already be bound when preference declarations execute
      assert(names_during_preference.all? { |n| n == "Spree::Gateway::Paymos" })

      prefs = klass.defined_preferences
      %i[project_id api_key api_secret webhook_secret previous_webhook_secret webhook_tolerance_seconds customer_fee_percent].each do |p|
        assert prefs.key?(p), "Missing Spree preference #{p}"
      end

      instance = klass.new
      assert_equal "paymos", instance.method_type
      assert_nil instance.payment_source_class
      assert_equal false, instance.auto_capture?

      app_methods = []
      spree_cfg = Struct.new(:payment_methods).new(app_methods)
      app_cfg = Struct.new(:spree).new(spree_cfg)
      fake_app = Struct.new(:config).new(app_cfg)

      SpreePaymos::EngineRegistration.register_payment_method(fake_app)
      assert_equal [Spree::Gateway::Paymos], app_methods
      assert_equal [Spree::Gateway::Paymos], Spree.payment_methods
    ensure
      Object.send(:remove_const, :Spree) if Object.const_defined?(:Spree, false) && Object.const_get(:Spree).equal?(stub_spree)
    end

    # 2. Spree 5 fallback when Spree::Gateway is absent and only Spree::PaymentMethod exists
    stub_spree_v5 = Module.new do
      class << self
        attr_accessor :payment_methods
      end
    end
    stub_spree_v5.payment_methods = []

    pm_names_during_preference = []
    stub_pm_base = Class.new do
      define_singleton_method(:preference) do |pref_name, type, **opts|
        pm_names_during_preference << name
        @defined_preferences ||= {}
        @defined_preferences[pref_name] = { type: type, opts: opts }
      end
    end
    stub_spree_v5.const_set(:PaymentMethod, stub_pm_base)
    Object.const_set(:Spree, stub_spree_v5)

    begin
      pm_klass = SpreePaymos::Gateway.define_spree_gateway!
      assert_equal Spree::PaymentMethod::Paymos, pm_klass
      assert pm_klass < Spree::PaymentMethod
      assert_equal true, pm_klass.third_party?
      assert(pm_names_during_preference.all? { |n| n == "Spree::PaymentMethod::Paymos" })

      SpreePaymos::EngineRegistration.register_payment_method(nil)
      assert_equal [Spree::PaymentMethod::Paymos], Spree.payment_methods
    ensure
      Object.send(:remove_const, :Spree) if Object.const_defined?(:Spree, false) && Object.const_get(:Spree).equal?(stub_spree_v5)
    end
  end
end
