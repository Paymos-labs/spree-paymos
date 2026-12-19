# frozen_string_literal: true

require "base64"
require "digest"
require "openssl"
require_relative "catalog"
require_relative "checkout_url"
require_relative "redactor"

module SpreePaymos
  # Canonical Paymos Merchant API v1 HMAC-SHA256 request signer and route/role validator.
  #
  # Implements the exact Paymos wire contract:
  # - Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
  # - X-Request-Timestamp: {unix_seconds}
  # - Canonical 5-line string: "{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}"
  # - body_hash: lowercase hex SHA-256 of exact UTF-8 body bytes, or "" when empty
  #   (NEVER sha256("")).
  # - Centralized route-vs-role and environment validation on raw AND multi-pass
  #   percent-decoded lowercase paths (up to 6 passes, rejecting ';' matrix params).
  module Signer
    ASCII_METHOD_RE = /\A[A-Za-z]+\z/
    CANONICAL_POSITIVE_INT_RE = /\A[1-9][0-9]*\z/
    BAD_PERCENT_ESCAPE_RE = /%(?![0-9A-Fa-f]{2})/
    ENCODED_CONTROL_RE = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i
    INVALID_QUERY_RE = /[\u0000-\u001f\u007f-\u009f\s#]/

    # Immutable signed request with redacted inspect/to_s.
    class SignedRequest
      attr_reader :timestamp, :body_hash, :string_to_sign, :signature, :authorization, :headers

      def initialize(timestamp:, body_hash:, string_to_sign:, signature:, authorization:, headers:)
        @timestamp = timestamp.dup.freeze
        @body_hash = body_hash.dup.freeze
        @string_to_sign = string_to_sign.dup.freeze
        @signature = signature.dup.freeze
        @authorization = authorization.dup.freeze
        @headers = headers.transform_keys(&:dup).transform_values(&:dup).freeze
        freeze
      end

      def inspect
        safe_headers = @headers.each_with_object({}) do |(k, v), acc|
          acc[k] = k.downcase == "authorization" ? "#{Catalog::AUTHORIZATION_SCHEME_PREFIX}[REDACTED]" : Redactor.redact_secrets(v)
        end
        "#<SpreePaymos::Signer::SignedRequest timestamp=#{@timestamp.inspect} " \
          "body_hash=#{@body_hash.inspect} signature=\"[REDACTED]\" " \
          "authorization=\"#{Catalog::AUTHORIZATION_SCHEME_PREFIX}[REDACTED]\" " \
          "headers=#{safe_headers.inspect}>"
      end
      alias to_s inspect
    end

    module_function

    def utf16_len(value)
      value.encode(Encoding::UTF_16LE).bytesize / 2
    end

    def to_optional_bytes(body)
      return "".b if body.nil?
      raise TypeError, "Request body must be a String or nil." unless body.is_a?(String)

      if body.encoding == Encoding::ASCII_8BIT
        body
      else
        raise ArgumentError, "Request body string must be valid UTF-8." unless Redactor.valid_utf8_string?(body)

        body.encode(Encoding::UTF_8).b
      end
    end

    def sha256_body_hash(body = nil)
      raw = to_optional_bytes(body)
      return "" if raw.bytesize == 0

      Digest::SHA256.hexdigest(raw)
    end

    def normalize_signing_timestamp(timestamp)
      if timestamp.is_a?(Integer)
        if timestamp <= 0 || timestamp > Catalog::MAX_UNIX_TIMESTAMP
          raise ArgumentError, "Request timestamp must be between 1 and #{Catalog::MAX_UNIX_TIMESTAMP}."
        end
        return timestamp.to_s
      end

      if timestamp.is_a?(String)
        if !CANONICAL_POSITIVE_INT_RE.match?(timestamp) || timestamp.length > 12
          raise ArgumentError, "Request timestamp must be a canonical positive Unix integer string."
        end
        parsed = timestamp.to_i
        if parsed <= 0 || parsed > Catalog::MAX_UNIX_TIMESTAMP
          raise ArgumentError, "Request timestamp must be between 1 and #{Catalog::MAX_UNIX_TIMESTAMP}."
        end
        return timestamp
      end

      raise TypeError, "Request timestamp must be an Integer or String."
    end

    def reject_credential_prefix_in_value(value, label)
      return if value.nil? || value.empty?

      raise ArgumentError, "#{label} must not contain control characters." if Redactor.contains_control_char?(value)
      if Redactor.contains_anchored_secret_prefix?(value)
        raise ArgumentError, "#{label} must not contain Paymos credential prefixes."
      end

      views, exceeded = Redactor.build_mapped_views(value)
      raise ArgumentError, "#{label} contains excessive nested percent-encoding." if exceeded

      views.each do |view|
        text = view.text
        raise ArgumentError, "#{label} must not contain control characters." if Redactor.contains_control_char?(text)
        if Redactor.contains_anchored_secret_prefix?(text)
          raise ArgumentError, "#{label} must not contain Paymos credential prefixes."
        end
      end
    end

    def reject_active_secret_in_component(component, api_secret, label)
      return if component.nil? || component.empty? || api_secret.nil? || api_secret.empty?

      encoded_upper = CheckoutUrl.rfc3986_encode(api_secret)
      encoded_lower = encoded_upper.downcase
      if component.include?(api_secret) || component.include?(encoded_upper) || component.include?(encoded_lower)
        raise ArgumentError, "#{label} must not contain the API signing secret."
      end

      views, exceeded = Redactor.build_mapped_views(component)
      raise ArgumentError, "#{label} contains excessive nested percent-encoding." if exceeded

      views.each do |view|
        item = view.text
        if item.include?(api_secret) || item.include?(encoded_upper) || item.include?(encoded_lower)
          raise ArgumentError, "#{label} must not contain an encoded API signing secret."
        end
      end
    end

    # Build a canonical Paymos query string (RFC 3986 encode-before-sort, leading '?').
    def canonicalize_query(params)
      return "" if params.nil? || params == ""
      raise ArgumentError, "Query string must not be a bare '?'." if params == "?"

      if params.is_a?(String)
        if !params.ascii_only? || INVALID_QUERY_RE.match?(params)
          raise ArgumentError, "Query string must be printable ASCII without '#', whitespace, or controls."
        end

        raw_query = params.start_with?("?") ? params[1..] : params
        raise ArgumentError, "Query string must not be a bare '?'." if raw_query.empty?
        raise ArgumentError, "Query string must not contain multiple '?' characters." if raw_query.include?("?")

        encoded_pairs = []
        raw_query.split("&", -1).each do |pair|
          raise ArgumentError, "Each query parameter must be formatted as key=value." if pair.empty? || !pair.include?("=")

          raw_key, raw_val = pair.split("=", 2)
          raise ArgumentError, "Query parameters must have non-empty keys and values." if raw_key.empty? || raw_val.empty?

          if BAD_PERCENT_ESCAPE_RE.match?(raw_key) ||
             BAD_PERCENT_ESCAPE_RE.match?(raw_val) ||
             ENCODED_CONTROL_RE.match?(raw_key) ||
             ENCODED_CONTROL_RE.match?(raw_val)
            raise ArgumentError, "Query string contains malformed or disallowed percent-encoding."
          end

          dec_key = CheckoutUrl.strict_percent_decode(raw_key)
          dec_val = CheckoutUrl.strict_percent_decode(raw_val)
          if dec_key.nil? || dec_val.nil? || dec_key.empty? || dec_val.empty? ||
             Redactor.contains_control_char?(dec_key) || Redactor.contains_control_char?(dec_val)
            raise ArgumentError, "Query parameters contain invalid UTF-8 or control characters."
          end

          reject_credential_prefix_in_value(raw_key, "Query parameter key")
          reject_credential_prefix_in_value(dec_key, "Query parameter key")
          reject_credential_prefix_in_value(raw_val, "Query parameter value")
          reject_credential_prefix_in_value(dec_val, "Query parameter value")
          encoded_pairs << [CheckoutUrl.rfc3986_encode(dec_key), CheckoutUrl.rfc3986_encode(dec_val)]
        end

        encoded_pairs.sort!
        return "?#{encoded_pairs.map { |k, v| "#{k}=#{v}" }.join("&")}"
      end

      raise TypeError, "Query parameters must be a Hash, String, or nil." unless params.is_a?(Hash)

      encoded_pairs = []
      params.each do |raw_key, raw_value|
        key = raw_key.is_a?(Symbol) ? raw_key.to_s : raw_key
        if !key.is_a?(String) || key.empty? ||
           !Redactor.valid_utf8_string?(key) || Redactor.contains_control_char?(key)
          raise ArgumentError, "Query parameter keys must be non-empty strings without controls."
        end

        reject_credential_prefix_in_value(key, "Query parameter key")
        next if raw_value.nil?

        enc_key = CheckoutUrl.rfc3986_encode(key)
        if raw_value.is_a?(Array)
          raise ArgumentError, "Query filter '#{key}' cannot be empty." if raw_value.empty?

          raw_value.each do |item|
            unless item.is_a?(String) || item.is_a?(Integer)
              raise ArgumentError, "Invalid query filter value for '#{key}'."
            end

            item_str = item.to_s
            if item_str.empty? || !Redactor.valid_utf8_string?(item_str) || Redactor.contains_control_char?(item_str)
              raise ArgumentError, "Invalid query filter value for '#{key}'."
            end

            reject_credential_prefix_in_value(item_str, "Query parameter value")
            encoded_pairs << [enc_key, CheckoutUrl.rfc3986_encode(item_str)]
          end
        else
          unless raw_value.is_a?(String) || raw_value.is_a?(Integer)
            raise ArgumentError, "Invalid query filter value for '#{key}'."
          end

          val_str = raw_value.to_s
          if val_str.empty? || !Redactor.valid_utf8_string?(val_str) || Redactor.contains_control_char?(val_str)
            raise ArgumentError, "Invalid query filter value for '#{key}'."
          end

          reject_credential_prefix_in_value(val_str, "Query parameter value")
          encoded_pairs << [enc_key, CheckoutUrl.rfc3986_encode(val_str)]
        end
      end

      return "" if encoded_pairs.empty?

      encoded_pairs.sort!
      "?#{encoded_pairs.map { |k, v| "#{k}=#{v}" }.join("&")}"
    end

    def matches_route_prefix?(normalized_lower_path, prefix)
      normalized_lower_path == prefix || normalized_lower_path.start_with?("#{prefix}/")
    end

    def normalize_route_candidate(path)
      lowered = path.downcase
      lowered.length > 1 && lowered.end_with?("/") ? lowered[0...-1] : lowered
    end

    # Return true iff path (raw or multi-pass percent-decoded lowercase) targets /v1/time.
    def unsigned_route?(path)
      clean_path = CheckoutUrl.validate_api_path(path)
      passes, exceeded = CheckoutUrl.inspect_multi_pass_percent(clean_path)
      raise ArgumentError, "API request path contains excessive nested percent-encoding." if exceeded

      passes.any? do |candidate|
        matches_route_prefix?(normalize_route_candidate(candidate), "/v1/time")
      end
    end

    def validate_single_route_pass(key_meta, candidate_path)
      normalized = normalize_route_candidate(candidate_path)

      if matches_route_prefix?(normalized, "/v1/time")
        raise ArgumentError,
              "GET /v1/time is an unsigned anonymous endpoint and must not be signed with an API key."
      end

      if matches_route_prefix?(normalized, "/v1/sandbox")
        if key_meta.environment != :sandbox
          raise ArgumentError,
                "Sandbox routes (/v1/sandbox/...) require a Sandbox (*_test_*) API key and secret."
        end

        if matches_route_prefix?(normalized, "/v1/sandbox/withdrawals")
          if key_meta.role != :payout
            raise ArgumentError, "Sandbox withdrawal routes require a Payout key (rk_test_*)."
          end
        elsif matches_route_prefix?(normalized, "/v1/sandbox/invoices") ||
              matches_route_prefix?(normalized, "/v1/sandbox/payment-channels") ||
              matches_route_prefix?(normalized, "/v1/sandbox/payment-channel-deposits") ||
              matches_route_prefix?(normalized, "/v1/sandbox/refunds")
          if key_meta.role != :payment
            raise ArgumentError,
                  "Sandbox invoice, payment channel, and refund routes require a Payment key (pk_test_*)."
          end
        end
        return
      end

      if matches_route_prefix?(normalized, "/v1/balances") ||
         matches_route_prefix?(normalized, "/v1/withdrawals")
        if key_meta.role != :payout
          raise ArgumentError,
                "Balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*)."
        end
        return
      end

      if matches_route_prefix?(normalized, "/v1/invoices") ||
         matches_route_prefix?(normalized, "/v1/payment-channels") ||
         matches_route_prefix?(normalized, "/v1/payment-channel-deposits") ||
         matches_route_prefix?(normalized, "/v1/refunds")
        if key_meta.role != :payment
          raise ArgumentError,
                "Invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*)."
        end
      end
    end

    # Enforce Paymos route-vs-role and environment policy on raw AND multi-pass percent-decoded lowercase paths.
    def validate_key_for_route(key_meta, path)
      clean_path = CheckoutUrl.validate_api_path(path)
      passes, exceeded = CheckoutUrl.inspect_multi_pass_percent(clean_path)
      raise ArgumentError, "API request path contains excessive nested percent-encoding." if exceeded

      passes.each do |candidate|
        validate_single_route_pass(key_meta, candidate)
      end
      true
    end

    def build_string_to_sign(timestamp:, method:, path:, query: "", body: nil)
      ts_str = normalize_signing_timestamp(timestamp)
      unless method.is_a?(String) && ASCII_METHOD_RE.match?(method)
        raise ArgumentError, "HTTP method must be a non-empty ASCII alphabetic token."
      end

      upper_method = method.upcase
      clean_path = CheckoutUrl.validate_api_path(path)
      query_str = canonicalize_query(query)
      body_hash = sha256_body_hash(body)
      "#{ts_str}\n#{upper_method}\n#{clean_path}\n#{query_str}\n#{body_hash}"
    end

    def sign_request(api_key:, api_secret:, timestamp:, method:, path:, query: "", body: nil)
      key_meta = Redactor.validate_credential_pair(api_key, api_secret)
      ts_str = normalize_signing_timestamp(timestamp)
      unless method.is_a?(String) && ASCII_METHOD_RE.match?(method)
        raise ArgumentError, "HTTP method must be a non-empty ASCII alphabetic token."
      end

      upper_method = method.upcase
      clean_path = CheckoutUrl.validate_api_path(path)
      validate_key_for_route(key_meta, clean_path)
      query_str = canonicalize_query(query)
      reject_active_secret_in_component(clean_path, api_secret, "Request path")
      reject_active_secret_in_component(query_str, api_secret, "Query string")

      body_hash = sha256_body_hash(body)
      canonical = "#{ts_str}\n#{upper_method}\n#{clean_path}\n#{query_str}\n#{body_hash}"
      digest = OpenSSL::HMAC.digest("SHA256", api_secret.encode(Encoding::UTF_8).b, canonical.encode(Encoding::UTF_8).b)
      signature = Base64.strict_encode64(digest)
      authorization = "#{Catalog::AUTHORIZATION_SCHEME_PREFIX}#{api_key}:#{signature}"
      headers = {
        Catalog::AUTHORIZATION_HEADER => authorization,
        Catalog::REQUEST_TIMESTAMP_HEADER => ts_str
      }

      SignedRequest.new(
        timestamp: ts_str,
        body_hash: body_hash,
        string_to_sign: canonical,
        signature: signature,
        authorization: authorization,
        headers: headers
      )
    end
  end
end
