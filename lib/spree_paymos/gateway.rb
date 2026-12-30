# frozen_string_literal: true

require "bigdecimal"
require_relative "catalog"
require_relative "checkout_url"
require_relative "client"
require_relative "errors"
require_relative "payloads"
require_relative "redactor"

module SpreePaymos
  # Lightweight ActiveMerchant::Billing::Response-compatible result object used when
  # ActiveMerchant is not loaded in standalone Ruby environments.
  class GatewayResponse
    attr_reader :message, :params, :authorization, :avs_result, :cvv_result

    def initialize(success, message, params = {}, options = {})
      @success = success == true
      @message = Redactor.redact_secrets(message.to_s)
      @params = (params || {}).freeze
      @authorization = options[:authorization]
      @test = options[:test] == true
      @avs_result = options[:avs_result] || {}
      @cvv_result = options[:cvv_result] || {}
      freeze
    end

    def success?
      @success
    end

    def test?
      @test
    end
  end

  # Reusable Spree Commerce 5 payment gateway behavior mixed into Spree::Gateway::Paymos
  # (when Spree::Gateway is loaded) and usable standalone via SpreePaymos::Gateway.
  module GatewayBehavior
    DEFAULT_VOID_REASON = "Cancelled from Spree Commerce"

    def method_type
      "paymos"
    end

    def payment_source_class
      nil
    end

    def source_required?
      false
    end

    # Crypto invoices settle asynchronously via Hosted Checkout + verified webhook.
    # Returning false ensures Spree calls authorize! (leaving payment pending) rather
    # than purchase! before funds are confirmed on-chain.
    def auto_capture?
      false
    end

    def supports?(_source)
      true
    end

    def payment_profiles_supported?
      false
    end

    def test_mode?
      key = preferred_value(:api_key)
      return true if key.nil? || key.to_s.strip.empty?

      Redactor.classify_api_key(key.to_s.strip).environment == :sandbox
    rescue ArgumentError
      true
    end

    def client(
      base_url: Catalog::API_BASE_URL,
      allow_loopback_http: false,
      timeout_seconds: Catalog::DEFAULT_TIMEOUT_SECONDS,
      transport: nil,
      clock: nil,
      monotonic: nil,
      sleep_fn: nil
    )
      api_key = preferred_value(:api_key)
      api_secret = preferred_value(:api_secret)
      project_id = preferred_value(:project_id)

      Client.new(
        api_key: api_key,
        api_secret: api_secret,
        project_id: project_id.nil? || project_id.to_s.strip.empty? ? nil : project_id.to_s.strip,
        base_url: base_url,
        allow_loopback_http: allow_loopback_http,
        timeout_seconds: timeout_seconds,
        transport: transport,
        clock: clock,
        monotonic: monotonic,
        sleep_fn: sleep_fn
      )
    end

    def provider(**kwargs)
      client(**kwargs)
    end

    # Create a Paymos Hosted Checkout invoice for a Spree Order (or order-like object).
    # Enforces Paymos's strict 8-field allowlist and validates the returned payment_url
    # against https://checkout.paymos.io/invoice/{id} and https://pay.paymos.io/i/{id}.
    def create_invoice_for_order(
      order,
      payment: nil,
      external_order_id: nil,
      network: nil,
      client_id: nil,
      customer_fee_percent: nil,
      include_line_items: true,
      api_client: nil
    )
      raise ConfigurationError, "order is required to create a Paymos invoice." if order.nil?

      amount = extract_order_amount(order, payment)
      currency = extract_order_currency(order)
      order_ref = external_order_id || build_external_order_id(order, payment)
      fee_pct = customer_fee_percent.nil? ? preferred_value(:customer_fee_percent) : customer_fee_percent
      fee_pct = fee_pct.nil? ? nil : Integer(fee_pct)
      products = include_line_items ? extract_order_products(order, currency) : nil
      resolved_client_id = client_id || extract_order_client_id(order)

      paymos = api_client || client
      invoice = paymos.create_invoice(
        amount: amount,
        currency: currency,
        external_order_id: order_ref,
        network: network,
        customer_fee_percent: fee_pct,
        client_id: resolved_client_id,
        products: products,
        validate_checkout_url: true
      )

      CheckoutUrl.validate_hosted_checkout_url(invoice["payment_url"])
      invoice
    rescue ArgumentError => e
      raise ConfigurationError, e.message
    end

    # Cancel an unpaid Paymos invoice via POST /v1/invoices/{id}/cancel with required reason.
    def cancel_invoice(invoice_id, reason: DEFAULT_VOID_REASON, api_client: nil)
      paymos = api_client || client
      paymos.cancel_invoice(invoice_id, reason: reason)
    end

    # Initiate a server-calculated Paymos refund (POST /v1/refunds).
    # Paymos calculates the refund amount and destination address server-side from the
    # original invoice deposit; client-side amount/address overrides are forbidden.
    def create_refund_for_invoice(invoice_id:, external_order_id:, mode: "full", api_client: nil)
      paymos = api_client || client
      paymos.create_refund(
        invoice_id: invoice_id,
        external_order_id: external_order_id,
        mode: mode
      )
    end

    # Spree gateway interface: authorize creates (or inspects) a Paymos Hosted Checkout invoice
    # and leaves the Spree payment pending until a verified invoice.paid / invoice.paid_over webhook arrives.
    def authorize(money_in_cents, _source, gateway_options = {})
      opts = symbolize_shallow(gateway_options)
      api_client = opts[:api_client]
      invoice_id = opts[:invoice_id] || opts[:response_code]

      if invoice_id
        invoice = (api_client || client).get_invoice(invoice_id, validate_checkout_url: true)
        binding_err = verify_invoice_environment_and_project(invoice)
        if binding_err
          return build_gateway_response(
            false,
            binding_err,
            { "invoice_id" => invoice["invoice_id"], "status" => invoice["status"].to_s }
          )
        end

        status = invoice["status"].to_s
        failed_terminal = %w[expired cancelled underpaid].include?(status)
        return build_gateway_response(
          !failed_terminal,
          failed_terminal ? "Paymos invoice is #{status}" : "Paymos invoice authorized (#{status})",
          build_invoice_response_params(invoice, include_payment_url: true),
          authorization: invoice["invoice_id"]
        )
      end

      order = opts[:order]
      if order
        invoice = create_invoice_for_order(order, payment: opts[:payment], api_client: api_client)
        binding_err = verify_invoice_environment_and_project(invoice)
        if binding_err
          return build_gateway_response(
            false,
            binding_err,
            { "invoice_id" => invoice["invoice_id"], "status" => invoice["status"].to_s }
          )
        end

        return build_gateway_response(
          true,
          "Paymos invoice created (pending payment)",
          build_invoice_response_params(invoice, include_payment_url: true),
          authorization: invoice["invoice_id"]
        )
      end

      currency = (opts[:currency] || "USD").to_s.upcase
      order_id = (opts[:order_id] || opts[:external_order_id]).to_s
      amount = minor_units_to_decimal_string(money_in_cents, currency)
      invoice = (api_client || client).create_invoice(
        amount: amount,
        currency: currency,
        external_order_id: order_id,
        validate_checkout_url: true
      )

      binding_err = verify_invoice_environment_and_project(invoice)
      if binding_err
        return build_gateway_response(
          false,
          binding_err,
          { "invoice_id" => invoice["invoice_id"], "status" => invoice["status"].to_s }
        )
      end

      build_gateway_response(
        true,
        "Paymos invoice created (pending payment)",
        build_invoice_response_params(invoice, include_payment_url: true),
        authorization: invoice["invoice_id"]
      )
    rescue Error => e
      build_gateway_response(false, e.message, {})
    end

    # Spree gateway interface: purchase MUST NEVER succeed for an unsettled invoice.
    # Succeeds ONLY when an existing invoice_id is verified settled (paid or paid_over)
    # and matches the gateway's active environment (is_test) and project_id.
    def purchase(_money_in_cents, _source, gateway_options = {})
      opts = symbolize_shallow(gateway_options)
      api_client = opts[:api_client]
      invoice_id = opts[:invoice_id] || opts[:response_code]

      if invoice_id.nil? || invoice_id.to_s.strip.empty?
        return build_gateway_response(
          false,
          "Paymos purchase requires an existing settled invoice_id; use authorize and await verified webhook confirmation.",
          {}
        )
      end

      invoice = (api_client || client).get_invoice(invoice_id, validate_checkout_url: true)
      binding_err = verify_invoice_environment_and_project(invoice)
      if binding_err
        return build_gateway_response(
          false,
          binding_err,
          { "invoice_id" => invoice["invoice_id"], "status" => invoice["status"].to_s }
        )
      end

      status = invoice["status"].to_s
      settled = status == Catalog::InvoiceStatus::PAID || status == Catalog::InvoiceStatus::PAID_OVER
      build_gateway_response(
        settled,
        settled ? "Paymos invoice settled (#{status})" : "Paymos invoice is not settled (#{status})",
        build_invoice_response_params(invoice, include_payment_url: true),
        authorization: invoice["invoice_id"]
      )
    rescue Error => e
      build_gateway_response(false, e.message, {})
    end

    def capture(_money_in_cents, response_code, gateway_options = {})
      opts = symbolize_shallow(gateway_options)
      invoice = (opts[:api_client] || client).get_invoice(response_code, validate_checkout_url: true)
      binding_err = verify_invoice_environment_and_project(invoice)
      if binding_err
        return build_gateway_response(
          false,
          binding_err,
          { "invoice_id" => invoice["invoice_id"], "status" => invoice["status"].to_s }
        )
      end

      status = invoice["status"].to_s
      settled = status == Catalog::InvoiceStatus::PAID || status == Catalog::InvoiceStatus::PAID_OVER
      build_gateway_response(
        settled,
        settled ? "Paymos invoice confirmed (#{status})" : "Paymos invoice is not settled (#{status})",
        build_invoice_response_params(invoice, include_payment_url: false),
        authorization: invoice["invoice_id"]
      )
    rescue Error => e
      build_gateway_response(false, e.message, {})
    end

    # Spree gateway interface: void/cancel cancels an unpaid Paymos invoice.
    def void(response_code, gateway_options = {})
      opts = symbolize_shallow(gateway_options)
      reason = opts[:reason] || DEFAULT_VOID_REASON
      result = cancel_invoice(response_code, reason: reason, api_client: opts[:api_client])
      build_gateway_response(
        true,
        "Paymos invoice cancelled",
        { "invoice_id" => result["invoice_id"] || response_code, "status" => result["status"] || "cancelled" },
        authorization: result["invoice_id"] || response_code
      )
    rescue Error => e
      build_gateway_response(false, e.message, {})
    end

    def cancel(response_code, payment = nil, gateway_options = {})
      if payment.is_a?(Hash) && gateway_options.empty?
        gateway_options = payment
        payment = nil
      end

      opts = symbolize_shallow(gateway_options)
      if opts[:reason].nil? && payment.respond_to?(:number) && !payment.number.to_s.strip.empty?
        opts[:reason] = "Spree payment #{payment.number} cancelled"
      end
      void(response_code, opts)
    end

    # Spree gateway interface: credit triggers Paymos server-calculated refund (POST /v1/refunds).
    # Paymos refunds the whole invoice only, so any other amount is refused before a refund is created.
    def credit(money_in_cents, response_code, gateway_options = {})
      opts = symbolize_shallow(gateway_options)
      mode = (opts[:mode] || "full").to_s
      api_client = opts[:api_client] || client

      invoice = api_client.get_invoice(response_code, validate_checkout_url: false)
      binding_err = verify_invoice_environment_and_project(invoice)
      if binding_err
        return build_gateway_response(
          false,
          binding_err,
          { "invoice_id" => invoice["invoice_id"], "status" => invoice["status"].to_s }
        )
      end

      if mode == "full"
        refusal = partial_refund_refusal(money_in_cents, response_code, api_client, invoice: invoice)
        return build_gateway_response(false, refusal, {}) if refusal
      end

      refund_ref =
        opts[:external_order_id] ||
        (opts[:originator].respond_to?(:id) ? "spree-refund-#{opts[:originator].id}" : nil) ||
        "spree-refund-#{response_code}"

      refund = create_refund_for_invoice(
        invoice_id: response_code,
        external_order_id: refund_ref,
        mode: mode,
        api_client: api_client
      )
      raw_refund_is_test = refund.is_a?(Hash) ? refund["is_test"] : nil
      unless strict_bool?(raw_refund_is_test) && raw_refund_is_test == test_mode?
        return build_gateway_response(
          false,
          "Paymos refund environment mismatch (expected is_test=#{test_mode?}, got #{raw_refund_is_test.inspect}).",
          {
            "withdrawal_id" => refund.is_a?(Hash) ? refund["withdrawal_id"] : nil,
            "invoice_id" => refund.is_a?(Hash) ? refund["invoice_id"] : response_code,
            "status" => refund.is_a?(Hash) ? refund["status"] : nil
          }
        )
      end

      build_gateway_response(
        true,
        "Paymos refund initiated",
        {
          "withdrawal_id" => refund["withdrawal_id"],
          "invoice_id" => refund["invoice_id"],
          "mode" => refund["mode"],
          "status" => refund["status"],
          "is_test" => raw_refund_is_test
        },
        authorization: refund["withdrawal_id"]
      )
    rescue Error => e
      build_gateway_response(false, e.message, {})
    end

    # Build a configured WebhookRackApp bound to this payment method's preferences.
    def webhook_rack_app(
      on_event: nil,
      payment_finder: nil,
      refund_finder: nil,
      deduplicator: nil,
      logger: nil,
      max_body_bytes: Catalog::DEFAULT_MAX_WEBHOOK_BODY_BYTES,
      clock: nil,
      expected_is_test: nil
    )
      WebhookRackApp.new(
        webhook_secret: preferred_value(:webhook_secret),
        previous_webhook_secret: preferred_value(:previous_webhook_secret),
        tolerance_seconds: preferred_value(:webhook_tolerance_seconds) || Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        project_id: preferred_value(:project_id),
        api_key: preferred_value(:api_key),
        expected_is_test: expected_is_test,
        on_event: on_event,
        payment_finder: payment_finder,
        refund_finder: refund_finder,
        deduplicator: deduplicator,
        logger: logger,
        max_body_bytes: max_body_bytes,
        clock: clock
      )
    end

    def inspect
      masked_key = Redactor.mask_key(preferred_value(:api_key).to_s)
      proj = preferred_value(:project_id)
      "#<#{self.class.name} method_type=#{method_type.inspect} project_id=#{proj.inspect} api_key=#{masked_key.inspect}>"
    end

    private

    def strict_bool?(value)
      value.is_a?(TrueClass) || value.is_a?(FalseClass)
    end

    def verify_invoice_environment_and_project(invoice)
      return "Paymos invoice response is invalid." unless invoice.is_a?(Hash)

      raw_is_test = invoice["is_test"]
      unless strict_bool?(raw_is_test)
        return "Paymos invoice is missing a boolean is_test flag."
      end

      expected_is_test = test_mode?
      if raw_is_test != expected_is_test
        return "Paymos invoice environment mismatch (expected is_test=#{expected_is_test}, got #{raw_is_test})."
      end

      expected_project = preferred_value(:project_id)
      expected_project = expected_project.is_a?(String) ? expected_project.strip : ""
      unless expected_project.empty?
        actual_project = invoice["project_id"]
        unless actual_project.is_a?(String) && !actual_project.strip.empty? && actual_project.strip == expected_project
          return "Paymos invoice project_id mismatch (expected #{expected_project})."
        end
      end

      nil
    end

    def build_invoice_response_params(invoice, include_payment_url: true)
      params = {
        "invoice_id" => invoice["invoice_id"],
        "status" => invoice["status"].to_s,
        "is_test" => invoice["is_test"]
      }
      params["payment_url"] = invoice["payment_url"] if include_payment_url
      if invoice["project_id"].is_a?(String) && !invoice["project_id"].strip.empty?
        params["project_id"] = invoice["project_id"].strip
      end
      params
    end

    def preferred_value(name)
      getter = :"preferred_#{name}"
      return public_send(getter) if respond_to?(getter)
      return @preferences[name] if defined?(@preferences) && @preferences.is_a?(Hash) && @preferences.key?(name)
      return @preferences[name.to_s] if defined?(@preferences) && @preferences.is_a?(Hash) && @preferences.key?(name.to_s)

      nil
    end

    def symbolize_shallow(hash)
      return {} unless hash.is_a?(Hash)

      hash.each_with_object({}) do |(k, v), acc|
        acc[k.is_a?(Symbol) ? k : k.to_s.to_sym] = v
      end
    end

    def extract_order_amount(order, payment)
      if !payment.nil? && payment.respond_to?(:amount) && !payment.amount.nil?
        return payment.amount
      end
      return order.total if order.respond_to?(:total) && !order.total.nil?
      return order[:total] if order.is_a?(Hash) && !order[:total].nil?
      return order["total"] if order.is_a?(Hash) && !order["total"].nil?

      raise ConfigurationError, "Spree order/payment must expose a positive total/amount."
    end

    def extract_order_currency(order)
      currency =
        if order.respond_to?(:currency)
          order.currency
        elsif order.is_a?(Hash)
          order[:currency] || order["currency"]
        end
      Payloads.require_non_empty_str(currency, "currency").upcase
    end

    def build_external_order_id(order, payment)
      order_num =
        if order.respond_to?(:number)
          order.number
        elsif order.is_a?(Hash)
          order[:number] || order["number"]
        end
      payment_num =
        if !payment.nil? && payment.respond_to?(:number)
          payment.number
        elsif payment.is_a?(Hash)
          payment[:number] || payment["number"]
        end

      parts = [order_num, payment_num].compact.map { |p| p.to_s.strip }.reject(&:empty?)
      raise ConfigurationError, "Spree order must provide a non-empty order number." if parts.empty?

      parts.join("-")
    end

    def extract_order_client_id(order)
      raw =
        if order.respond_to?(:user_id) && !order.user_id.nil?
          "spree-user-#{order.user_id}"
        elsif order.is_a?(Hash) && !order[:user_id].nil?
          "spree-user-#{order[:user_id]}"
        end
      raw
    end

    def extract_order_products(order, currency)
      items =
        if order.respond_to?(:line_items)
          order.line_items
        elsif order.is_a?(Hash)
          order[:line_items] || order["line_items"]
        end
      return nil if items.nil?

      list = items.respond_to?(:to_a) ? items.to_a : []
      return nil if list.empty? || list.length > 50

      list.map do |li|
        title =
          if li.respond_to?(:name)
            li.name
          elsif li.respond_to?(:variant) && li.variant.respond_to?(:name)
            li.variant.name
          elsif li.is_a?(Hash)
            li[:title] || li["title"] || li[:name] || li["name"]
          end
        qty =
          if li.respond_to?(:quantity)
            li.quantity
          elsif li.is_a?(Hash)
            li[:quantity] || li["quantity"]
          end
        price =
          if li.respond_to?(:price)
            li.price
          elsif li.is_a?(Hash)
            li[:unit_amount] || li["unit_amount"] || li[:price] || li["price"]
          end
        desc =
          if li.respond_to?(:description)
            li.description
          elsif li.is_a?(Hash)
            li[:description] || li["description"]
          end

        formatted_unit = format_non_negative_unit_amount(price, currency)
        entry = {
          "title" => title.to_s.strip[0, 200],
          "quantity" => Integer(qty),
          "unit_amount" => formatted_unit
        }
        entry["description"] = desc.to_s[0, 2_000] if desc.is_a?(String) && !desc.empty?
        entry
      end
    end

    def format_non_negative_unit_amount(price, currency)
      minor_units = Catalog.currency_minor_units(currency)
      raise ConfigurationError, "Unsupported currency #{currency.inspect}." if minor_units.nil?

      dec =
        if price.is_a?(BigDecimal)
          price
        elsif price.is_a?(Integer)
          BigDecimal(price)
        elsif price.is_a?(String) && Payloads.valid_non_negative_decimal_amount?(price)
          BigDecimal(price)
        else
          raise ConfigurationError, "Line item price must be a non-negative BigDecimal, Integer, or decimal string."
        end

      raise ConfigurationError, "Line item price must be finite and non-negative." unless dec.finite? && dec >= 0
      return "0" if dec == 0 && minor_units == 0
      return "0.#{"0" * minor_units}" if dec == 0

      Payloads.format_amount_for_currency(dec, currency)
    end

    def partial_refund_refusal(money_in_cents, invoice_id, api_client, invoice: nil)
      invoice ||= api_client.get_invoice(invoice_id, validate_checkout_url: false)
      binding_err = verify_invoice_environment_and_project(invoice)
      return binding_err if binding_err

      # "full" returns everything the buyer sent, so on an overpaid invoice it is more than the order amount.
      unless invoice["status"] == Catalog::InvoiceStatus::PAID
        return "Paymos invoice #{invoice_id} is #{invoice["status"]}, so its refund would differ from the order amount. " \
               "Nothing was refunded. Refund it in the Paymos dashboard."
      end

      order = invoice["order"]
      unless order.is_a?(Hash) && order["amount"] && order["currency"]
        return "Paymos did not return the invoice amount. Nothing was refunded."
      end

      requested = minor_units_to_decimal_string(money_in_cents, order["currency"])
      return if BigDecimal(requested) == BigDecimal(order["amount"].to_s)

      "Paymos can only refund the full #{order["amount"]} #{order["currency"]}. " \
        "Nothing was refunded for the requested #{requested} #{order["currency"]}."
    end

    def minor_units_to_decimal_string(money_in_minor, currency)
      unless money_in_minor.is_a?(Integer) && money_in_minor > 0
        raise ConfigurationError, "Payment amount in minor units must be a positive integer."
      end

      minor_units = Catalog.currency_minor_units(currency)
      raise ConfigurationError, "Unsupported currency #{currency.inspect}." if minor_units.nil?

      dec = BigDecimal(money_in_minor) / (BigDecimal(10)**minor_units)
      Payloads.format_amount_for_currency(dec, currency)
    end

    def build_gateway_response(success, message, params, authorization: nil)
      options = { authorization: authorization, test: test_mode? }
      if defined?(::ActiveMerchant::Billing::Response)
        ::ActiveMerchant::Billing::Response.new(success, Redactor.redact_secrets(message.to_s), params, options)
      else
        GatewayResponse.new(success, message, params, options)
      end
    end
  end

  # Standalone Paymos gateway adapter mirroring Spree::Gateway preferences and methods
  # without requiring ActiveRecord, Rails, or Spree at runtime.
  class Gateway
    include GatewayBehavior

    PREFERENCE_DEFAULTS = {
      project_id: nil,
      api_key: nil,
      api_secret: nil,
      webhook_secret: nil,
      previous_webhook_secret: nil,
      webhook_tolerance_seconds: Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
      customer_fee_percent: 0
    }.freeze

    attr_reader :preferences

    def initialize(preferences = {})
      @preferences = PREFERENCE_DEFAULTS.dup
      if preferences.is_a?(Hash)
        preferences.each do |key, val|
          sym = key.is_a?(Symbol) ? key : key.to_s.to_sym
          @preferences[sym] = val if PREFERENCE_DEFAULTS.key?(sym)
        end
      end
    end

    PREFERENCE_DEFAULTS.each_key do |pref_name|
      define_method(:"preferred_#{pref_name}") { @preferences[pref_name] }
      define_method(:"preferred_#{pref_name}=") { |val| @preferences[pref_name] = val }
    end

    # Dynamically define Spree::Gateway::Paymos (when Spree::Gateway is loaded) or
    # Spree::PaymentMethod::Paymos (Spree 5 fallback when Spree::Gateway is absent).
    # Always assigns the constant BEFORE evaluating preference declarations so Rails STI
    # and preference keys bind to the real class name.
    def self.define_spree_gateway!
      if defined?(::Spree::Gateway)
        return ::Spree::Gateway::Paymos if ::Spree::Gateway.const_defined?(:Paymos, false)

        klass = Class.new(::Spree::Gateway)
        ::Spree::Gateway.const_set(:Paymos, klass)
        configure_spree_payment_class!(klass, third_party: false)
        return klass
      end

      if defined?(::Spree::PaymentMethod)
        return ::Spree::PaymentMethod::Paymos if ::Spree::PaymentMethod.const_defined?(:Paymos, false)

        klass = Class.new(::Spree::PaymentMethod)
        ::Spree::PaymentMethod.const_set(:Paymos, klass)
        configure_spree_payment_class!(klass, third_party: true)
        return klass
      end

      nil
    end

    def self.configure_spree_payment_class!(klass, third_party:)
      klass.class_eval do
        include ::SpreePaymos::GatewayBehavior

        if respond_to?(:preference)
          preference :project_id, :string
          preference :api_key, :string
          preference :api_secret, :password
          preference :webhook_secret, :password
          preference :previous_webhook_secret, :password
          preference :webhook_tolerance_seconds, :integer, default: ::SpreePaymos::Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS
          preference :customer_fee_percent, :integer, default: 0
        end

        def provider_class
          ::SpreePaymos::Client
        end

        if third_party
          def self.third_party?
            true
          end
        end
      end
      klass
    end
  end
end
