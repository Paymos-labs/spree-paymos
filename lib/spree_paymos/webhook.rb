# frozen_string_literal: true

require "json"
require "openssl"
require_relative "catalog"
require_relative "errors"
require_relative "problem_details"
require_relative "redactor"

module SpreePaymos
  # Constant-time Paymos X-Webhook-Signature verification, RFC 9110 header validation,
  # strict depth/duplicate-key-checked JSON envelope parsing, and bounded LRU+TTL
  # event_id deduplication.
  module Webhook
    MAX_WEBHOOK_HEADER_LENGTH = 8_192
    MAX_WEBHOOK_SIGNATURES = 16
    MAX_WEBHOOK_SECRETS = 8
    MAX_WEBHOOK_JSON_DEPTH = 32

    NON_VISIBLE_ASCII_RE = /[^\x21-\x7e]/
    CANONICAL_POSITIVE_INT_RE = /\A[1-9][0-9]*\z/
    LOWER_HEX_64_RE = /\A[0-9a-f]{64}\z/
    RFC9110_HEADER_NAME_RE = /\A[A-Za-z0-9!#$%&'*+\-.^_`|~]+\z/
    RACK_HTTP_HEADER_KEY_RE = /\AHTTP_[A-Z0-9_]+\z/

    ParsedHeader = Struct.new(:timestamp, :timestamp_str, :signatures, keyword_init: true)

    VerificationResult = Struct.new(
      :valid,
      :reason,
      :message,
      :timestamp,
      :matched_index,
      :matched_secret_index,
      :signature_count,
      :skew_seconds,
      keyword_init: true
    ) do
      def valid?
        valid == true
      end
    end

    # Thread-safe bounded LRU+TTL event_id deduplication store.
    class EventDeduplicator
      def initialize(max_entries: 10_000, ttl_seconds: 86_400.0, clock: nil)
        unless max_entries.is_a?(Integer) && max_entries >= 1
          raise ArgumentError, "max_entries must be a positive integer."
        end
        unless (ttl_seconds.is_a?(Integer) || ttl_seconds.is_a?(Float)) && ttl_seconds.to_f.finite? && ttl_seconds > 0
          raise ArgumentError, "ttl_seconds must be a positive finite number."
        end

        @max_entries = max_entries
        @ttl_seconds = ttl_seconds.to_f
        @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        @entries = {}
        @mutex = Mutex.new
      end

      def seen?(event_id)
        now = @clock.call.to_f
        @mutex.synchronize do
          evict_expired_locked(now)
          ts = @entries[event_id]
          return false if ts.nil?

          if (now - ts) > @ttl_seconds
            @entries.delete(event_id)
            return false
          end

          # Refresh LRU position.
          @entries.delete(event_id)
          @entries[event_id] = ts
          true
        end
      end

      def mark(event_id)
        now = @clock.call.to_f
        @mutex.synchronize do
          evict_expired_locked(now)
          @entries.delete(event_id)
          @entries[event_id] = now
          @entries.shift while @entries.size > @max_entries
        end
      end

      def unmark(event_id)
        @mutex.synchronize do
          @entries.delete(event_id)
        end
      end

      # Atomically record event_id if unseen; return true if newly acquired.
      def try_acquire(event_id)
        now = @clock.call.to_f
        @mutex.synchronize do
          evict_expired_locked(now)
          ts = @entries[event_id]
          if !ts.nil? && (now - ts) <= @ttl_seconds
            @entries.delete(event_id)
            @entries[event_id] = ts
            return false
          end

          @entries.delete(event_id)
          @entries[event_id] = now
          @entries.shift while @entries.size > @max_entries
          true
        end
      end

      private

      def evict_expired_locked(now)
        cutoff = now - @ttl_seconds
        loop do
          first_pair = @entries.first
          break if first_pair.nil? || first_pair[1] > cutoff

          @entries.delete(first_pair[0])
        end
      end
    end

    module_function

    def to_required_bytes(body)
      return nil unless body.is_a?(String)

      if body.encoding == Encoding::ASCII_8BIT
        body
      else
        return nil unless Redactor.valid_utf8_string?(body)

        body.encode(Encoding::UTF_8).b
      end
    end

    def normalize_webhook_secrets(secret, previous_secret: nil)
      return nil if secret.nil?

      candidates = []
      if secret.is_a?(String)
        candidates << secret
      elsif secret.is_a?(Array)
        candidates.concat(secret)
      else
        return nil
      end

      unless previous_secret.nil?
        return nil unless previous_secret.is_a?(String)

        candidates << previous_secret unless previous_secret.empty?
      end

      return nil if candidates.empty? || candidates.length > MAX_WEBHOOK_SECRETS

      encoded = []
      seen = {}
      candidates.each do |item|
        clean = Redactor.validate_webhook_secret(item)
        key_bytes = clean.encode(Encoding::UTF_8).b
        next if seen.key?(key_bytes)

        seen[key_bytes] = true
        encoded << key_bytes
      rescue ArgumentError
        return nil
      end

      encoded.empty? ? nil : encoded
    end

    # Extract X-Webhook-Signature strictly from an HTTP headers Hash or Rack env Hash.
    # Validates RFC 9110 header names, rejects alias headers (e.g. X-Paymos-*), and
    # rejects duplicate X-Webhook-Signature headers.
    #
    # Returns [header_value, error_reason]. error_reason is nil on success.
    def extract_signature_header(headers, rack_env: false)
      return [nil, "missing_signature"] unless headers.is_a?(Hash)

      found_values = []
      alias_present = false

      headers.each do |raw_key, raw_val|
        if rack_env
          next unless raw_key.is_a?(String)
          next unless raw_key.start_with?("HTTP_")

          return [nil, "malformed_header_name"] unless RACK_HTTP_HEADER_KEY_RE.match?(raw_key)

          normalized_name = raw_key.delete_prefix("HTTP_").tr("_", "-").downcase
        else
          return [nil, "malformed_header_name"] unless raw_key.is_a?(String) && RFC9110_HEADER_NAME_RE.match?(raw_key)

          normalized_name = raw_key.downcase
        end

        if normalized_name.start_with?("x-paymos-") &&
           (normalized_name.end_with?("signature") || normalized_name.end_with?("webhook"))
          alias_present = true
          next
        end

        next unless normalized_name == "x-webhook-signature"

        if raw_val.is_a?(Array)
          return [nil, "duplicate_signature_header"] if raw_val.length > 1

          found_values << raw_val.first unless raw_val.empty?
        elsif !raw_val.nil?
          found_values << raw_val
        end
      end

      return [nil, "duplicate_signature_header"] if found_values.length > 1
      return [nil, "alias_header_rejected"] if alias_present && found_values.empty?
      return [nil, "alias_header_rejected"] if alias_present

      return [nil, "missing_signature"] if found_values.empty?

      val = found_values.first
      return [nil, "malformed_header"] unless val.is_a?(String) && !val.empty?

      [val, nil]
    end

    # Strictly parse X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...].
    def parse_signature_header(header)
      if !header.is_a?(String) || header.empty? ||
         header.length > MAX_WEBHOOK_HEADER_LENGTH ||
         !header.ascii_only? ||
         NON_VISIBLE_ASCII_RE.match?(header)
        return nil
      end

      timestamp = nil
      timestamp_str = ""
      timestamp_count = 0
      signatures = []

      header.split(",", -1).each do |part|
        return nil if part.empty?

        eq_idx = part.index("=")
        return nil if eq_idx.nil? || eq_idx == 0 || eq_idx == part.length - 1

        key = part[0...eq_idx]
        value = part[(eq_idx + 1)..]
        return nil if value.include?("=")

        if key == "t"
          timestamp_count += 1
          return nil if timestamp_count > 1 || !CANONICAL_POSITIVE_INT_RE.match?(value)
          return nil if value.length > 12

          parsed_ts = value.to_i
          return nil if parsed_ts <= 0 || parsed_ts > Catalog::MAX_UNIX_TIMESTAMP

          timestamp = parsed_ts
          timestamp_str = value
        elsif key == "v1"
          return nil if !LOWER_HEX_64_RE.match?(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES

          signatures << value
        else
          return nil
        end
      end

      return nil if timestamp.nil? || timestamp_count != 1 || signatures.empty?

      ParsedHeader.new(
        timestamp: timestamp,
        timestamp_str: timestamp_str.freeze,
        signatures: signatures.freeze
      ).freeze
    end

    def sign_payload(secret:, timestamp:, raw_body:)
      clean_secret = Redactor.validate_webhook_secret(secret)
      unless timestamp.is_a?(Integer) && timestamp > 0 && timestamp <= Catalog::MAX_UNIX_TIMESTAMP
        raise ArgumentError, "Webhook timestamp must be an integer between 1 and #{Catalog::MAX_UNIX_TIMESTAMP}."
      end

      raw_bytes = to_required_bytes(raw_body)
      raise ArgumentError, "Webhook raw_body must be valid bytes or UTF-8 string." if raw_bytes.nil?

      payload = "#{timestamp}.".b + raw_bytes
      OpenSSL::HMAC.hexdigest("SHA256", clean_secret.encode(Encoding::UTF_8).b, payload)
    end

    def build_signature_header(secret:, timestamp:, raw_body:, secondary_secret: nil)
      primary = sign_payload(secret: secret, timestamp: timestamp, raw_body: raw_body)
      parts = ["t=#{timestamp}", "v1=#{primary}"]
      if !secondary_secret.nil? && !secondary_secret.empty?
        secondary = sign_payload(secret: secondary_secret, timestamp: timestamp, raw_body: raw_body)
        parts << "v1=#{secondary}"
      end
      parts.join(",")
    end

    # Verify X-Webhook-Signature in non-short-circuiting constant time across ALL (secret, v1) pairs.
    def verify_signature_detailed(
      raw_body:,
      signature_header:,
      secret:,
      previous_secret: nil,
      tolerance_seconds: Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
      now_seconds: nil
    )
      secret_bytes_list = normalize_webhook_secrets(secret, previous_secret: previous_secret)
      if secret_bytes_list.nil?
        return VerificationResult.new(
          valid: false,
          reason: "invalid_secret",
          message: "At least one valid whsec_* webhook signing secret is required.",
          signature_count: 0
        )
      end

      raw_bytes = to_required_bytes(raw_body)
      if raw_bytes.nil?
        return VerificationResult.new(
          valid: false,
          reason: "invalid_body",
          message: "Webhook body must be bytes or valid UTF-8 string.",
          signature_count: 0
        )
      end

      unless tolerance_seconds.is_a?(Integer) &&
             tolerance_seconds >= Catalog::MIN_WEBHOOK_TOLERANCE_SECONDS &&
             tolerance_seconds <= Catalog::MAX_WEBHOOK_TOLERANCE_SECONDS
        return VerificationResult.new(
          valid: false,
          reason: "invalid_tolerance",
          message: "Webhook tolerance must be an integer between #{Catalog::MIN_WEBHOOK_TOLERANCE_SECONDS} " \
                   "and #{Catalog::MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.",
          signature_count: 0
        )
      end

      current =
        if now_seconds.nil?
          Time.now.to_i
        else
          unless now_seconds.is_a?(Integer) && now_seconds > 0 && now_seconds <= Catalog::MAX_UNIX_TIMESTAMP
            return VerificationResult.new(
              valid: false,
              reason: "invalid_timestamp",
              message: "Reference Unix timestamp must be a positive integer.",
              signature_count: 0
            )
          end
          now_seconds
        end

      if !signature_header.is_a?(String) || signature_header.empty?
        return VerificationResult.new(
          valid: false,
          reason: "missing_signature",
          message: "Missing #{Catalog::WEBHOOK_SIGNATURE_HEADER} header.",
          signature_count: 0
        )
      end

      parsed = parse_signature_header(signature_header)
      if parsed.nil?
        return VerificationResult.new(
          valid: false,
          reason: "malformed_header",
          message: "Malformed #{Catalog::WEBHOOK_SIGNATURE_HEADER} header.",
          signature_count: 0
        )
      end

      skew = (current - parsed.timestamp).abs
      if skew > tolerance_seconds
        return VerificationResult.new(
          valid: false,
          reason: "timestamp_skew",
          message: "Webhook timestamp is outside the allowed replay tolerance window.",
          timestamp: parsed.timestamp,
          signature_count: parsed.signatures.length,
          skew_seconds: skew
        )
      end

      signed_payload = "#{parsed.timestamp_str}.".b + raw_bytes
      expected_digests = secret_bytes_list.map { |key_bytes| OpenSSL::HMAC.digest("SHA256", key_bytes, signed_payload) }
      candidate_digests = parsed.signatures.map { |sig_hex| [sig_hex].pack("H*") }

      # Non-short-circuiting constant-time comparison across ALL (secret, v1) pairs.
      matched = 0
      matched_index = nil
      matched_secret_index = nil
      expected_digests.each_with_index do |expected_digest, secret_idx|
        candidate_digests.each_with_index do |candidate_digest, sig_idx|
          if OpenSSL.fixed_length_secure_compare(candidate_digest, expected_digest)
            matched |= 1
            if matched_index.nil?
              matched_index = sig_idx
              matched_secret_index = secret_idx
            end
          end
        end
      end

      if matched == 1 && !matched_index.nil?
        return VerificationResult.new(
          valid: true,
          timestamp: parsed.timestamp,
          matched_index: matched_index,
          matched_secret_index: matched_secret_index,
          signature_count: parsed.signatures.length,
          skew_seconds: skew
        )
      end

      VerificationResult.new(
        valid: false,
        reason: "signature_mismatch",
        message: "Webhook signature did not match payload.",
        timestamp: parsed.timestamp,
        signature_count: parsed.signatures.length,
        skew_seconds: skew
      )
    end

    def verify_signature(
      raw_body:,
      signature_header:,
      secret:,
      previous_secret: nil,
      tolerance_seconds: Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
      now_seconds: nil
    )
      verify_signature_detailed(
        raw_body: raw_body,
        signature_header: signature_header,
        secret: secret,
        previous_secret: previous_secret,
        tolerance_seconds: tolerance_seconds,
        now_seconds: now_seconds
      ).valid?
    end

    # O(N) strict JSON validator enforcing max nesting depth and rejecting duplicate object keys
    # (including Unicode-escaped duplicate keys).
    def validate_strict_json_structure!(text, max_depth: MAX_WEBHOOK_JSON_DEPTH)
      chars = text.chars
      len = chars.length
      pos = 0
      # Stack frames: [:object, seen_keys_hash, expect_key_or_end] or [:array]
      stack = []

      skip_ws = lambda do
        while pos < len
          c = chars[pos]
          break unless c == " " || c == "\t" || c == "\n" || c == "\r"

          pos += 1
        end
      end

      read_json_string = lambda do
        start_pos = pos
        pos += 1 # skip opening '"'
        while pos < len
          c = chars[pos]
          if c == "\\"
            pos += 2
          elsif c == '"'
            raw_literal = chars[start_pos..pos].join
            pos += 1
            return JSON.parse(raw_literal)
          else
            pos += 1
          end
        end
        raise WebhookPayloadError.new("Unterminated JSON string.", reason: "invalid_json")
      end

      while pos < len
        skip_ws.call
        break if pos >= len

        c = chars[pos]
        if c == "{"
          if stack.length + 1 > max_depth
            raise WebhookPayloadError.new("JSON nesting depth exceeded.", reason: "invalid_json")
          end
          stack << [:object, {}, true]
          pos += 1
        elsif c == "["
          if stack.length + 1 > max_depth
            raise WebhookPayloadError.new("JSON nesting depth exceeded.", reason: "invalid_json")
          end
          stack << [:array]
          pos += 1
        elsif c == "}"
          frame = stack.pop
          if frame.nil? || frame[0] != :object
            raise WebhookPayloadError.new("Malformed JSON object.", reason: "invalid_json")
          end
          pos += 1
        elsif c == "]"
          frame = stack.pop
          if frame.nil? || frame[0] != :array
            raise WebhookPayloadError.new("Malformed JSON array.", reason: "invalid_json")
          end
          pos += 1
        elsif c == '"'
          top = stack[-1]
          if top && top[0] == :object && top[2]
            key = read_json_string.call
            if top[1].key?(key)
              raise WebhookPayloadError.new("Duplicate JSON object key.", reason: "invalid_json")
            end
            top[1][key] = true
            top[2] = false
          else
            read_json_string.call
          end
        elsif c == ","
          top = stack[-1]
          top[2] = true if top && top[0] == :object
          pos += 1
        else
          pos += 1
        end
      end

      true
    rescue JSON::ParserError
      raise WebhookPayloadError.new("Webhook body is not valid JSON.", reason: "invalid_json")
    end

    def strict_json_parse(text, max_depth: MAX_WEBHOOK_JSON_DEPTH)
      unless text.is_a?(String) && Redactor.valid_utf8_string?(text)
        raise WebhookPayloadError.new("Webhook body is not valid UTF-8 JSON.", reason: "invalid_json")
      end

      validate_strict_json_structure!(text, max_depth: max_depth)
      JSON.parse(text, max_nesting: max_depth, allow_nan: false)
    rescue JSON::ParserError, JSON::NestingError
      raise WebhookPayloadError.new("Webhook body is not valid JSON.", reason: "invalid_json")
    end

    def validate_envelope(parsed, require_known_event_type: false)
      unless parsed.is_a?(Hash)
        raise WebhookPayloadError.new("Webhook payload must be a JSON object.", reason: "invalid_payload")
      end

      event_id = parsed["event_id"]
      event_type = parsed["event_type"]
      version = parsed["version"]
      occurred_at = parsed["occurred_at"]
      data = parsed["data"]

      if !event_id.is_a?(String) || event_id.strip.empty? ||
         event_id.length > 256 || Redactor.contains_control_char?(event_id)
        raise WebhookPayloadError.new("Webhook event_id must be a non-empty string without controls.")
      end

      if !event_type.is_a?(String) || event_type.strip.empty? ||
         event_type.length > 128 || Redactor.contains_control_char?(event_type)
        raise WebhookPayloadError.new("Webhook event_type must be a non-empty string without controls.")
      end

      if require_known_event_type && !Catalog.webhook_event?(event_type)
        raise WebhookPayloadError.new("Unsupported Paymos webhook event_type.")
      end

      unless version.is_a?(Integer) && version >= 1
        raise WebhookPayloadError.new("Webhook version must be a positive integer.")
      end

      unless occurred_at.is_a?(Integer) && occurred_at > 0 && occurred_at <= Catalog::MAX_UNIX_TIMESTAMP
        raise WebhookPayloadError.new("Webhook occurred_at must be a positive Unix timestamp.")
      end

      unless data.is_a?(Hash)
        raise WebhookPayloadError.new("Webhook data must be a JSON object.")
      end

      parsed
    end

    def parse_event(
      raw_body:,
      signature_header:,
      secret:,
      previous_secret: nil,
      tolerance_seconds: Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
      now_seconds: nil,
      require_known_event_type: false
    )
      result = verify_signature_detailed(
        raw_body: raw_body,
        signature_header: signature_header,
        secret: secret,
        previous_secret: previous_secret,
        tolerance_seconds: tolerance_seconds,
        now_seconds: now_seconds
      )

      unless result.valid?
        raise WebhookVerificationError.new(
          result.message || "Webhook signature verification failed.",
          reason: result.reason || "invalid_signature"
        )
      end

      raw_bytes = to_required_bytes(raw_body)
      if raw_bytes.nil?
        raise WebhookPayloadError.new("Webhook body must be valid UTF-8.", reason: "invalid_utf8")
      end

      body_text = raw_bytes.dup.force_encoding(Encoding::UTF_8)
      unless body_text.valid_encoding? && Redactor.valid_utf8_string?(body_text)
        raise WebhookPayloadError.new("Webhook body is not valid UTF-8.", reason: "invalid_utf8")
      end

      json_text = body_text.start_with?("\uFEFF") ? body_text.delete_prefix("\uFEFF") : body_text
      parsed = strict_json_parse(json_text, max_depth: MAX_WEBHOOK_JSON_DEPTH)
      validate_envelope(parsed, require_known_event_type: require_known_event_type)
    end
  end
end
