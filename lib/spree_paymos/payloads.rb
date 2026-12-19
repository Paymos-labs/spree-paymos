# frozen_string_literal: true

require "bigdecimal"
require_relative "catalog"
require_relative "checkout_url"
require_relative "errors"
require_relative "redactor"
require_relative "signer"

module SpreePaymos
  # Strict request payload validators and builders matching Paymos Merchant API v1 wire contracts.
  module Payloads
    MAX_INT32 = 2_147_483_647
    MAX_CLIENT_ID_UTF16 = 200
    MAX_PRODUCT_TITLE_SCALARS = 200
    MAX_PRODUCT_DESCRIPTION_SCALARS = 2_000
    MAX_CANCEL_REASON_CODEPOINTS = 500
    MAX_INVOICE_ORDER_ID_UTF16 = 128
    MAX_REFUND_ORDER_ID_UTF16 = 200
    MAX_WITHDRAWAL_ORDER_ID_UTF16 = 200
    MAX_DESTINATION_ADDRESS_LENGTH = 256

    PRODUCT_ALLOWED_FIELDS = %w[title quantity unit_amount description].freeze
    NON_NEGATIVE_DECIMAL_RE = /\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/
    POSITIVE_DIGIT_RE = /[1-9]/

    module_function

    def valid_non_negative_decimal_amount?(value)
      value.is_a?(String) && NON_NEGATIVE_DECIMAL_RE.match?(value)
    end

    def valid_decimal_amount?(value)
      valid_non_negative_decimal_amount?(value) && POSITIVE_DIGIT_RE.match?(value)
    end

    def require_non_empty_str(value, field_name)
      if !value.is_a?(String) ||
         !Redactor.valid_utf8_string?(value) ||
         value.strip.empty? ||
         value.include?("\x00") ||
         Redactor.contains_control_char?(value)
        raise ConfigurationError, "Parameter '#{field_name}' must be a non-empty valid string."
      end

      value.strip
    end

    def optional_str_filter(value, field_name)
      return nil if value.nil?

      require_non_empty_str(value, field_name)
    end

    # Parse an exact positive BigDecimal from BigDecimal, String, or Integer (never Float or Boolean).
    def parse_exact_positive_decimal(amount, field_name: "amount")
      if amount.is_a?(String)
        if amount.empty? || amount != amount.strip || !valid_decimal_amount?(amount)
          raise ConfigurationError, "#{field_name} must be a strictly positive decimal string."
        end
        dec = BigDecimal(amount)
      elsif amount.is_a?(BigDecimal)
        raise ConfigurationError, "#{field_name} must be finite." unless amount.finite?

        dec = amount
      elsif amount.is_a?(Integer)
        dec = BigDecimal(amount)
      else
        raise ConfigurationError, "#{field_name} must be a BigDecimal, String, or Integer."
      end

      raise ConfigurationError, "#{field_name} must be strictly greater than zero." unless dec.finite? && dec > 0

      dec
    rescue ArgumentError
      raise ConfigurationError, "#{field_name} is not a valid decimal number."
    end

    def format_bigdecimal_plain(dec)
      str = dec.to_s("F")
      str.sub(/\.0+\z/, "").sub(/(\.[0-9]*[1-9])0+\z/, '\1')
    end

    # Format and validate a positive invoice amount to the exact minor units of currency.
    # Rejects excess precision silently rounding money amounts.
    def format_amount_for_currency(amount, currency)
      unless currency.is_a?(String) && Catalog.supported_currency?(currency.strip.upcase)
        raise ConfigurationError,
              "Unsupported currency: must be one of Paymos's 45 ISO 4217 fiats, " \
              "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
      end

      clean_currency = currency.strip.upcase
      minor_units = Catalog::SUPPORTED_CURRENCY_MINOR_UNITS[clean_currency]
      dec = parse_exact_positive_decimal(amount)

      plain = format_bigdecimal_plain(dec)
      frac_digits = plain.include?(".") ? plain.split(".", 2)[1].length : 0
      if frac_digits > minor_units
        raise ConfigurationError,
              "amount exceeds maximum #{minor_units} decimal places for #{clean_currency}."
      end

      formatted =
        if minor_units == 0
          dec.to_i.to_s
        else
          int_part, frac_part = plain.split(".", 2)
          frac_part = (frac_part || "").ljust(minor_units, "0")
          "#{int_part}.#{frac_part}"
        end

      unless valid_decimal_amount?(formatted)
        raise ConfigurationError, "Formatted amount is not a valid positive decimal string."
      end

      formatted
    end

    # Format a withdrawal amount allowing full token decimals (>2dp, up to 18 decimal places).
    def format_withdrawal_amount(amount)
      if amount.is_a?(String)
        if amount.empty? || amount != amount.strip || !valid_decimal_amount?(amount)
          raise ConfigurationError,
                "Withdrawal amount must be a strictly positive decimal string with up to 18 decimal places."
        end
        return amount
      end

      dec = parse_exact_positive_decimal(amount, field_name: "amount")
      plain = format_bigdecimal_plain(dec)
      unless valid_decimal_amount?(plain)
        raise ConfigurationError,
              "Withdrawal amount must be a strictly positive decimal with up to 18 decimal places."
      end

      plain
    end

    def normalize_invoice_product(item)
      raise ConfigurationError, "Each invoice product item must be a Hash." unless item.is_a?(Hash)

      normalized = {}
      item.each do |k, v|
        key_str = k.is_a?(Symbol) ? k.to_s : k
        unless key_str.is_a?(String) && PRODUCT_ALLOWED_FIELDS.include?(key_str)
          raise ConfigurationError, "Unexpected invoice product field: #{key_str.inspect}."
        end
        normalized[key_str] = v
      end

      raw_title = normalized["title"]
      if !raw_title.is_a?(String) ||
         !Redactor.valid_utf8_string?(raw_title) ||
         raw_title.include?("\x00") ||
         raw_title.strip.empty?
        raise ConfigurationError, "products[].title must be a non-empty UTF-8 string."
      end

      clean_title = raw_title.strip
      if clean_title.length > MAX_PRODUCT_TITLE_SCALARS
        raise ConfigurationError, "products[].title must be at most #{MAX_PRODUCT_TITLE_SCALARS} characters."
      end

      quantity = normalized["quantity"]
      unless quantity.is_a?(Integer) && quantity >= 1 && quantity <= MAX_INT32
        raise ConfigurationError, "products[].quantity must be an integer between 1 and #{MAX_INT32}."
      end

      unit_amount = normalized["unit_amount"]
      unless valid_non_negative_decimal_amount?(unit_amount)
        raise ConfigurationError, "products[].unit_amount must be a non-negative decimal string without whitespace."
      end

      serialized = {
        "title" => clean_title,
        "quantity" => quantity,
        "unit_amount" => unit_amount
      }

      description = normalized["description"]
      unless description.nil?
        if !description.is_a?(String) || !Redactor.valid_utf8_string?(description) || description.include?("\x00")
          raise ConfigurationError, "products[].description must be a valid UTF-8 string."
        end
        if description.length > MAX_PRODUCT_DESCRIPTION_SCALARS
          raise ConfigurationError,
                "products[].description must be at most #{MAX_PRODUCT_DESCRIPTION_SCALARS} characters."
        end
        serialized["description"] = description
      end

      serialized
    end

    def validate_external_order_id(external_order_id, max_utf16: 128, field_name: "external_order_id")
      if !external_order_id.is_a?(String) ||
         !Redactor.valid_utf8_string?(external_order_id) ||
         external_order_id.include?("\x00") ||
         Redactor.contains_control_char?(external_order_id) ||
         external_order_id.strip.empty? ||
         Signer.utf16_len(external_order_id.strip) > max_utf16
        raise ConfigurationError,
              "#{field_name} must be 1..#{max_utf16} UTF-16 code units without control characters."
      end

      clean = external_order_id.strip
      if clean.downcase.start_with?("wgt_")
        raise ConfigurationError, "#{field_name} must not start with the reserved 'wgt_' prefix."
      end

      clean
    end

    # Validate and assemble a strict 8-field allowlisted POST /v1/invoices payload.
    def build_invoice_payload(
      project_id:,
      amount:,
      currency:,
      external_order_id:,
      network: nil,
      customer_fee_percent: nil,
      client_id: nil,
      products: nil,
      **extra
    )
      unless extra.empty?
        bad = extra.keys.map(&:to_s).sort.join(", ")
        raise ConfigurationError,
              "POST /v1/invoices rejected disallowed field(s): #{bad}. " \
              "Only the 8 canonical invoice fields are permitted."
      end

      clean_project = begin
        CheckoutUrl.validate_project_id(require_non_empty_str(project_id, "project_id"))
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      clean_currency = require_non_empty_str(currency, "currency").upcase
      unless Catalog.supported_currency?(clean_currency)
        raise ConfigurationError,
              "currency must be one of Paymos's 45 ISO 4217 fiats, " \
              "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
      end

      formatted_amount = format_amount_for_currency(amount, clean_currency)
      clean_order_id = validate_external_order_id(external_order_id, max_utf16: MAX_INVOICE_ORDER_ID_UTF16)

      body = {
        "project_id" => clean_project,
        "amount" => formatted_amount,
        "currency" => clean_currency,
        "external_order_id" => clean_order_id
      }

      if !network.nil? && network != ""
        clean_network = require_non_empty_str(network, "network").upcase
        unless Catalog.crypto_currency?(clean_currency)
          raise ConfigurationError,
                "network must be omitted for fiat-priced invoices; it is only valid for crypto currencies."
        end
        unless Catalog.deposit_network?(clean_network)
          raise ConfigurationError, "network must be one of the 13 supported Paymos deposit networks."
        end
        body["network"] = clean_network
      end

      unless customer_fee_percent.nil?
        unless customer_fee_percent.is_a?(Integer) && customer_fee_percent >= 0 && customer_fee_percent <= 100
          raise ConfigurationError, "customer_fee_percent must be an integer between 0 and 100."
        end
        body["customer_fee_percent"] = customer_fee_percent
      end

      if !client_id.nil? && client_id != ""
        if !client_id.is_a?(String) ||
           !Redactor.valid_utf8_string?(client_id) ||
           client_id.include?("\x00") ||
           Redactor.contains_control_char?(client_id)
          raise ConfigurationError, "client_id must be a valid UTF-8 string without controls."
        end

        clean_client_id = client_id.strip
        unless clean_client_id.empty?
          if Signer.utf16_len(clean_client_id) > MAX_CLIENT_ID_UTF16
            raise ConfigurationError, "client_id must be at most #{MAX_CLIENT_ID_UTF16} UTF-16 code units."
          end
          body["client_id"] = clean_client_id
        end
      end

      unless products.nil?
        raise ConfigurationError, "products must be an Array of product Hashes." unless products.is_a?(Array)
        unless products.length >= 1 && products.length <= 50
          raise ConfigurationError, "products must contain between 1 and 50 items."
        end
        body["products"] = products.map { |item| normalize_invoice_product(item) }
      end

      unless (body.keys - Catalog::INVOICE_CREATE_ALLOWED_FIELDS).empty?
        raise ConfigurationError, "Invoice payload exceeded strict 8-field allowlist."
      end

      body
    end

    # Convenience builder accepting a string- or symbol-keyed Hash while enforcing the strict 8-field allowlist.
    def build_invoice_payload_from_hash(hash)
      raise ConfigurationError, "Invoice payload must be a Hash." unless hash.is_a?(Hash)

      kwargs = {}
      hash.each do |k, v|
        key_str = k.is_a?(Symbol) ? k.to_s : k
        unless key_str.is_a?(String) && Catalog::INVOICE_CREATE_ALLOWED_FIELDS.include?(key_str)
          raise ConfigurationError,
                "POST /v1/invoices rejected disallowed field: #{key_str.inspect}."
        end
        kwargs[key_str.to_sym] = v
      end

      %i[project_id amount currency external_order_id].each do |req_key|
        unless kwargs.key?(req_key)
          raise ConfigurationError, "POST /v1/invoices requires '#{req_key}'."
        end
      end

      build_invoice_payload(**kwargs)
    end

    # Required JSON body {"reason": "..."} (1..500 Unicode codepoints) for POST /v1/invoices/{id}/cancel.
    def build_cancel_invoice_payload(reason:)
      if !reason.is_a?(String) ||
         !Redactor.valid_utf8_string?(reason) ||
         reason.include?("\x00") ||
         Redactor.contains_control_char?(reason) ||
         reason.strip.empty?
        raise ConfigurationError,
              "reason is required and must be 1..#{MAX_CANCEL_REASON_CODEPOINTS} Unicode codepoints."
      end

      clean = reason.strip
      if clean.length > MAX_CANCEL_REASON_CODEPOINTS
        raise ConfigurationError,
              "reason must be at most #{MAX_CANCEL_REASON_CODEPOINTS} Unicode codepoints."
      end

      { "reason" => clean }
    end

    # Payload for POST /v1/invoices/{id}/confirm-payment.
    def build_confirm_payment_payload(network:, currency:)
      clean_currency = require_non_empty_str(currency, "currency").upcase
      unless Catalog.crypto_currency?(clean_currency)
        raise ConfigurationError,
              "confirm-payment currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT."
      end

      clean_network = require_non_empty_str(network, "network").upcase
      unless Catalog.deposit_network?(clean_network)
        raise ConfigurationError, "confirm-payment network must be one of the 13 supported deposit networks."
      end

      { "network" => clean_network, "currency" => clean_currency }
    end

    # Strict 2-field payload for POST /v1/payment-channels: project_id + external_id ONLY (NO network).
    def build_payment_channel_payload(project_id:, external_id:, **extra)
      unless extra.empty?
        bad = extra.keys.map(&:to_s).sort.join(", ")
        raise ConfigurationError,
              "POST /v1/payment-channels accepts ONLY project_id and external_id (disallowed: #{bad})."
      end

      clean_project = begin
        CheckoutUrl.validate_project_id(require_non_empty_str(project_id, "project_id"))
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      clean_external = validate_external_order_id(external_id, max_utf16: 128, field_name: "external_id")
      {
        "project_id" => clean_project,
        "external_id" => clean_external
      }
    end

    # Strict server-calculated payload for POST /v1/refunds (rejects amount/currency/network/address/parts).
    def build_refund_payload(invoice_id:, external_order_id:, mode: "full", **extra)
      unless extra.empty?
        bad = extra.keys.map(&:to_s).sort.join(", ")
        raise ConfigurationError,
              "POST /v1/refunds calculates amount and destination server-side; disallowed field(s): #{bad}."
      end

      clean_invoice_id = begin
        CheckoutUrl.validate_prefixed_invoice_id(invoice_id)
      rescue ArgumentError => e
        raise ConfigurationError, e.message
      end

      unless mode.is_a?(String) && Catalog::REFUND_MODES.include?(mode)
        raise ConfigurationError, "mode must be 'full' or 'overpayment'."
      end

      clean_order_id = validate_external_order_id(
        external_order_id,
        max_utf16: MAX_REFUND_ORDER_ID_UTF16,
        field_name: "external_order_id"
      )

      {
        "invoice_id" => clean_invoice_id,
        "mode" => mode,
        "external_order_id" => clean_order_id
      }
    end

    # Payload for POST /v1/withdrawals (allows full token decimals >2dp; rejects deposit-only NEAR and SUI).
    def build_withdrawal_payload(amount:, currency:, network:, destination_address:, external_order_id:, **extra)
      unless extra.empty?
        bad = extra.keys.map(&:to_s).sort.join(", ")
        raise ConfigurationError, "POST /v1/withdrawals rejected unexpected field(s): #{bad}."
      end

      clean_currency = require_non_empty_str(currency, "currency").upcase
      unless Catalog.crypto_currency?(clean_currency)
        raise ConfigurationError,
              "Withdrawal currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT."
      end

      clean_network = require_non_empty_str(network, "network").upcase
      if Catalog.deposit_only_network?(clean_network)
        raise ConfigurationError,
              "Network #{clean_network} is deposit-only and cannot be used for withdrawals."
      end
      unless Catalog.withdrawal_network?(clean_network)
        raise ConfigurationError,
              "Withdrawal network must be one of the 11 supported Paymos withdrawal networks."
      end

      formatted_amount = format_withdrawal_amount(amount)

      clean_address = require_non_empty_str(destination_address, "destination_address")
      if clean_address.length > MAX_DESTINATION_ADDRESS_LENGTH ||
         Redactor.contains_whitespace_or_control?(clean_address)
        raise ConfigurationError, "destination_address must be 1..#{MAX_DESTINATION_ADDRESS_LENGTH} non-whitespace characters."
      end

      clean_order_id = validate_external_order_id(external_order_id, max_utf16: MAX_WITHDRAWAL_ORDER_ID_UTF16)

      {
        "amount" => formatted_amount,
        "currency" => clean_currency,
        "network" => clean_network,
        "destination_address" => clean_address,
        "external_order_id" => clean_order_id
      }
    end
  end
end
