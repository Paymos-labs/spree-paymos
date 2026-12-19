# frozen_string_literal: true

require "json"
require "uri"
require_relative "catalog"
require_relative "checkout_url"
require_relative "redactor"

module SpreePaymos
  # Canonical RFC 9457 Problem Details representation, parser, and HTTP response helper.
  #
  # Always keeps top-level detail, code, and field strictly separate from the
  # per-field errors list (never promotes an individual field error into top-level
  # attributes) and emits mandatory security headers:
  # - Content-Type: application/problem+json; charset=utf-8
  # - X-Content-Type-Options: nosniff
  # - Cache-Control: no-store
  class ProblemDetails
    MAX_FIELD_ERRORS = 50
    MAX_TEXT_LENGTH = 512
    MAX_PROBLEM_BODY_BYTES = Catalog::DEFAULT_MAX_WEBHOOK_BODY_BYTES

    VALID_CODE_RE = /\A[a-z0-9][a-z0-9_.-]{0,63}\z/
    SAFE_FRAGMENT_RE = /\A[A-Za-z0-9_.-]{1,128}\z/
    RFC9110_HEADER_NAME_RE = /\A[A-Za-z0-9!#$%&'*+\-.^_`|~]+\z/
    HEADER_VALUE_FORBIDDEN_RE = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/
    SENSITIVE_HEADER_RE = /\A(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key|signature))\z/i

    # Individual field validation error inside an RFC 9457 errors array.
    class FieldError
      attr_reader :code, :message, :field

      def initialize(code:, message:, field: nil, secrets: [])
        unless ProblemDetails.safe_code?(code, secrets: secrets)
          raise ArgumentError, "FieldError.code must match ^[a-z0-9][a-z0-9_.-]{0,63}$ without secrets."
        end
        unless Redactor.valid_utf8_string?(message) && (field.nil? || Redactor.valid_utf8_string?(field))
          raise ArgumentError, "FieldError text fields must be valid UTF-8."
        end

        cleaned_msg = Redactor.redact_and_truncate(message, 240, secrets: secrets)
        raise ArgumentError, "FieldError.message must not be blank." if cleaned_msg.empty?

        @code = code.dup.freeze
        @message = cleaned_msg.freeze
        cleaned_field = field.nil? ? "" : Redactor.redact_and_truncate(field, 128, secrets: secrets)
        @field = cleaned_field.empty? ? nil : cleaned_field.freeze
        freeze
      end

      def to_h
        result = { "code" => @code }
        result["field"] = @field unless @field.nil?
        result["message"] = @message
        result
      end

      def ==(other)
        other.is_a?(FieldError) &&
          @code == other.code &&
          @field == other.field &&
          @message == other.message
      end
      alias eql? ==
    end

    attr_reader :type, :title, :status, :detail, :code, :field, :instance, :trace_id, :errors

    def initialize(
      type:,
      title:,
      status:,
      detail:,
      code: nil,
      field: nil,
      instance: nil,
      trace_id: nil,
      errors: [],
      secrets: []
    )
      unless status.is_a?(Integer) && status >= 400 && status <= 599
        raise ArgumentError, "ProblemDetails.status must be an integer between 400 and 599."
      end
      unless self.class.valid_type_uri?(type, secrets: secrets)
        raise ArgumentError, "ProblemDetails.type must be 'about:blank' or a safe https://paymos.io/... URI."
      end
      if !code.nil? && !self.class.safe_code?(code, secrets: secrets)
        raise ArgumentError, "ProblemDetails.code is invalid or contains credentials."
      end

      [title, detail, field, instance, trace_id].each do |candidate|
        next if candidate.nil?
        raise ArgumentError, "ProblemDetails text fields must be valid UTF-8." unless Redactor.valid_utf8_string?(candidate)
      end

      safe_title = Redactor.redact_and_truncate(title.to_s, 160, secrets: secrets)
      safe_title = self.class.default_title_for_status(status) if safe_title.empty?
      safe_detail = Redactor.redact_and_truncate(detail.to_s, MAX_TEXT_LENGTH, secrets: secrets)
      safe_detail = safe_title if safe_detail.empty?

      safe_field = field.nil? ? "" : Redactor.redact_and_truncate(field, 128, secrets: secrets)
      safe_instance = instance.nil? ? "" : Redactor.redact_and_truncate(instance, 256, secrets: secrets)
      safe_trace_id = trace_id.nil? ? "" : Redactor.redact_and_truncate(trace_id, 128, secrets: secrets)

      error_list = Array(errors)
      if error_list.length > MAX_FIELD_ERRORS
        raise ArgumentError, "ProblemDetails.errors cannot exceed #{MAX_FIELD_ERRORS} entries."
      end
      error_list.each do |entry|
        raise TypeError, "Each entry in ProblemDetails.errors must be a FieldError." unless entry.is_a?(FieldError)
      end

      @type = type.dup.freeze
      @title = safe_title.freeze
      @status = status
      @detail = safe_detail.freeze
      @code = code.nil? ? nil : code.dup.freeze
      @field = safe_field.empty? ? nil : safe_field.freeze
      @instance = safe_instance.empty? ? nil : safe_instance.freeze
      @trace_id = safe_trace_id.empty? ? nil : safe_trace_id.freeze
      @errors = error_list.dup.freeze
      freeze
    end

    def to_h
      payload = {
        "type" => @type,
        "title" => @title,
        "status" => @status,
        "detail" => @detail
      }
      payload["code"] = @code unless @code.nil?
      payload["field"] = @field unless @field.nil?
      payload["instance"] = @instance unless @instance.nil?
      payload["trace_id"] = @trace_id unless @trace_id.nil?
      payload["errors"] = @errors.map(&:to_h) unless @errors.empty?
      payload
    end

    def to_json(*_args)
      JSON.generate(to_h)
    end

    def to_http_response(extra_headers: nil, rack: false)
      [to_json, @status, self.class.response_headers(extra_headers: extra_headers, rack: rack)]
    end

    def to_rack_response(extra_headers: nil)
      body = to_json
      headers = self.class.response_headers(extra_headers: extra_headers, rack: true)
      [@status, headers, [body]]
    end

    def to_safe_summary
      parts = ["HTTP #{@status}"]
      parts << "[#{@code}]" unless @code.nil?
      parts << (@detail.empty? ? @title : @detail)
      summary = parts.join(" ")
      if !@field.nil?
        summary = "#{summary} (field: #{@field})"
      elsif !@errors.empty?
        count = @errors.length
        noun = count == 1 ? "field error" : "field errors"
        summary = "#{summary} (#{count} #{noun})"
      end
      summary
    end

    class << self
      def safe_code?(code, secrets: [])
        return false unless code.is_a?(String) && VALID_CODE_RE.match?(code)
        return false if Redactor.contains_anchored_secret_prefix?(code)

        Redactor.redact_secrets(code, secrets: secrets) == code
      end

      def valid_type_uri?(uri, secrets: [])
        return false unless uri.is_a?(String) && !uri.empty? && uri.length <= MAX_TEXT_LENGTH
        return true if uri == "about:blank"
        return false if !uri.ascii_only? || Redactor.contains_control_char?(uri)
        return false if uri.include?("\\") || uri.include?("@") || uri.include?("?") || uri.include?(" ") || uri.include?("\t")
        return false unless uri.start_with?("https://paymos.io")

        rest = uri.delete_prefix("https://paymos.io")
        if rest.empty?
          path_part = "/"
          fragment_part = nil
        elsif rest.start_with?("/")
          if rest.include?("#")
            path_part, fragment_part = rest.split("#", 2)
          else
            path_part = rest
            fragment_part = nil
          end
        elsif rest.start_with?("#")
          path_part = "/"
          fragment_part = rest[1..]
        else
          return false
        end

        parsed = URI.parse(uri)
        if parsed.scheme != "https" ||
           parsed.host != "paymos.io" ||
           parsed.port != 443 ||
           uri.include?(":443") ||
           !parsed.userinfo.nil? ||
           !parsed.query.nil?
          return false
        end

        CheckoutUrl.validate_api_path(path_part)
        return false if !fragment_part.nil? && !SAFE_FRAGMENT_RE.match?(fragment_part)

        passes, exceeded = CheckoutUrl.inspect_multi_pass_percent(uri)
        return false if exceeded

        passes.each do |candidate|
          if Redactor.contains_control_char?(candidate) ||
             Redactor.contains_anchored_secret_prefix?(candidate) ||
             Redactor.redact_secrets(candidate, secrets: secrets) != candidate
            return false
          end
        end

        true
      rescue ArgumentError, URI::InvalidURIError
        false
      end

      def type_uri(code)
        return "#{Catalog::PROBLEM_TYPE_PREFIX}#{code}" if !code.nil? && safe_code?(code)

        Catalog::ERROR_CODES_DOCS_URL
      end

      def default_code_for_status(status)
        mapped = Catalog.http_error_category(status)
        return mapped unless mapped.nil?

        {
          405 => "method_not_allowed",
          413 => "payload_too_large",
          415 => "unsupported_media_type",
          422 => "validation",
          502 => "bad_gateway",
          504 => "request_timeout"
        }.fetch(status, "api_error")
      end

      def default_title_for_status(status)
        Catalog::HTTP_STATUS_TITLES.fetch(status, "Paymos API Error")
      end

      def response_headers(extra_headers: nil, rack: false)
        headers =
          if rack
            {
              "content-type" => Catalog::PROBLEM_CONTENT_TYPE,
              "x-content-type-options" => "nosniff",
              "cache-control" => "no-store"
            }
          else
            {
              "Content-Type" => Catalog::PROBLEM_CONTENT_TYPE,
              "X-Content-Type-Options" => "nosniff",
              "Cache-Control" => "no-store"
            }
          end

        if extra_headers.is_a?(Hash)
          extra_headers.each do |key, value|
            next unless key.is_a?(String) && value.is_a?(String)
            next unless RFC9110_HEADER_NAME_RE.match?(key)
            next if HEADER_VALUE_FORBIDDEN_RE.match?(value) || !Redactor.valid_utf8_string?(value)

            lower = key.downcase
            next if lower == "content-type" || lower == "x-content-type-options" || lower == "cache-control"
            next if SENSITIVE_HEADER_RE.match?(lower)

            out_key = rack ? lower : key
            headers[out_key] = Redactor.redact_secrets(value)
          end
        end

        headers
      end

      def build(status:, code:, detail:, title: nil, field: nil, instance: nil, trace_id: nil, errors: [], secrets: [])
        unless status.is_a?(Integer) && status >= 400 && status <= 599
          raise ArgumentError, "ProblemDetails status must be between 400 and 599."
        end

        safe_code = safe_code?(code, secrets: secrets) ? code : default_code_for_status(status)
        safe_title = Redactor.redact_and_truncate((title || default_title_for_status(status)).to_s, 160, secrets: secrets)
        safe_detail = Redactor.redact_and_truncate(detail.to_s, MAX_TEXT_LENGTH, secrets: secrets)
        safe_detail = safe_title if safe_detail.empty?

        new(
          type: type_uri(safe_code),
          title: safe_title,
          status: status,
          detail: safe_detail,
          code: safe_code,
          field: field.nil? ? nil : Redactor.redact_and_truncate(field, 128, secrets: secrets),
          instance: instance.nil? ? nil : Redactor.redact_and_truncate(instance, 256, secrets: secrets),
          trace_id: trace_id.nil? ? nil : Redactor.redact_and_truncate(trace_id, 128, secrets: secrets),
          errors: errors,
          secrets: secrets
        )
      end

      def parse(raw_body, expected_status: nil, secrets: [])
        return nil unless raw_body.is_a?(String) && !raw_body.strip.empty?
        return nil unless Redactor.valid_utf8_string?(raw_body)
        return nil if raw_body.bytesize > MAX_PROBLEM_BODY_BYTES

        if !expected_status.nil? && !(expected_status.is_a?(Integer) && expected_status >= 400 && expected_status <= 599)
          return nil
        end

        parsed = strict_json_parse_object(raw_body)
        return nil unless parsed.is_a?(Hash)

        raw_status = parsed["status"]
        body_status = nil
        unless raw_status.nil?
          return nil unless raw_status.is_a?(Integer) && raw_status >= 400 && raw_status <= 599

          body_status = raw_status
          return nil if !expected_status.nil? && body_status != expected_status
        end

        resolved_status = body_status || expected_status
        return nil if resolved_status.nil? || resolved_status < 400 || resolved_status > 599

        raw_type = parsed["type"]
        resolved_type =
          if raw_type.nil?
            "about:blank"
          elsif raw_type.is_a?(String) && valid_type_uri?(raw_type, secrets: secrets)
            raw_type
          else
            return nil
          end

        raw_code = parsed["code"]
        resolved_code =
          if raw_code.nil?
            nil
          elsif raw_code.is_a?(String) && safe_code?(raw_code, secrets: secrets)
            raw_code
          else
            return nil
          end

        raw_title = parsed["title"]
        raw_detail = parsed["detail"]
        raw_field = parsed["field"]
        raw_instance = parsed["instance"]
        raw_trace_id = parsed["trace_id"]

        [raw_title, raw_detail, raw_field, raw_instance, raw_trace_id].each do |opt|
          return nil if !opt.nil? && !opt.is_a?(String)
        end

        cleaned_title = raw_title.nil? ? "" : Redactor.redact_and_truncate(raw_title, 160, secrets: secrets)
        cleaned_detail = raw_detail.nil? ? "" : Redactor.redact_and_truncate(raw_detail, MAX_TEXT_LENGTH, secrets: secrets)
        cleaned_field = raw_field.nil? ? "" : Redactor.redact_and_truncate(raw_field, 128, secrets: secrets)
        cleaned_instance = raw_instance.nil? ? "" : Redactor.redact_and_truncate(raw_instance, 256, secrets: secrets)
        cleaned_trace_id = raw_trace_id.nil? ? "" : Redactor.redact_and_truncate(raw_trace_id, 128, secrets: secrets)

        raw_errors = parsed["errors"]
        field_errors = []
        unless raw_errors.nil?
          return nil unless raw_errors.is_a?(Array)

          raw_errors.each do |item|
            break if field_errors.length >= MAX_FIELD_ERRORS
            return nil unless item.is_a?(Hash)

            e_code = item["code"]
            e_msg = item["message"]
            e_field = item["field"]
            return nil unless e_code.is_a?(String) && e_msg.is_a?(String)
            return nil if !e_field.nil? && !e_field.is_a?(String)
            return nil unless safe_code?(e_code, secrets: secrets)

            cleaned_msg = Redactor.redact_and_truncate(e_msg, 240, secrets: secrets)
            return nil if cleaned_msg.empty?

            cleaned_efield = e_field.nil? ? "" : Redactor.redact_and_truncate(e_field, 128, secrets: secrets)
            field_errors << FieldError.new(
              code: e_code,
              field: cleaned_efield.empty? ? nil : cleaned_efield,
              message: cleaned_msg,
              secrets: secrets
            )
          end
        end

        has_marker = !cleaned_title.empty? || !cleaned_detail.empty? || !resolved_code.nil? || !field_errors.empty?
        return nil unless has_marker

        # Keep top-level title, detail, code, and field independent from per-field errors.
        safe_title = cleaned_title.empty? ? default_title_for_status(resolved_status) : cleaned_title
        safe_detail = cleaned_detail.empty? ? safe_title : cleaned_detail
        new(
          type: resolved_type,
          title: safe_title,
          status: resolved_status,
          detail: safe_detail,
          code: resolved_code,
          field: cleaned_field.empty? ? nil : cleaned_field,
          instance: cleaned_instance.empty? ? nil : cleaned_instance,
          trace_id: cleaned_trace_id.empty? ? nil : cleaned_trace_id,
          errors: field_errors,
          secrets: secrets
        )
      end

      def parse_or_fallback(http_status, raw_body, secrets: [])
        base_status = http_status.is_a?(Integer) && http_status >= 400 && http_status <= 599 ? http_status : 502
        strict = parse(raw_body, expected_status: base_status, secrets: secrets)
        return strict unless strict.nil?

        if raw_body.is_a?(String) && !raw_body.strip.empty? && raw_body.bytesize <= MAX_PROBLEM_BODY_BYTES
          parsed = strict_json_parse_object(raw_body)
          if parsed.is_a?(Hash)
            raw_title = parsed["title"].is_a?(String) ? parsed["title"] : nil
            raw_detail = parsed["detail"].is_a?(String) ? parsed["detail"] : nil
            raw_code = parsed["code"].is_a?(String) ? parsed["code"] : nil
            raw_type = parsed["type"].is_a?(String) ? parsed["type"] : nil
            raw_field = parsed["field"].is_a?(String) ? parsed["field"] : nil
            raw_trace_id = parsed["trace_id"].is_a?(String) ? parsed["trace_id"] : nil

            cleaned_title = raw_title ? Redactor.redact_and_truncate(raw_title, 160, secrets: secrets) : ""
            cleaned_detail = raw_detail ? Redactor.redact_and_truncate(raw_detail, MAX_TEXT_LENGTH, secrets: secrets) : ""
            cleaned_field = raw_field ? Redactor.redact_and_truncate(raw_field, 128, secrets: secrets) : ""
            cleaned_trace_id = raw_trace_id ? Redactor.redact_and_truncate(raw_trace_id, 128, secrets: secrets) : ""

            field_errors = []
            if parsed["errors"].is_a?(Array)
              parsed["errors"].each do |item|
                break if field_errors.length >= MAX_FIELD_ERRORS
                next unless item.is_a?(Hash)

                e_code = item["code"]
                e_msg = item["message"]
                e_field = item["field"]
                next unless e_code.is_a?(String) && e_msg.is_a?(String)

                cleaned_msg = Redactor.redact_and_truncate(e_msg, 240, secrets: secrets)
                next if cleaned_msg.empty?

                safe_e_code = safe_code?(e_code, secrets: secrets) ? e_code : default_code_for_status(base_status)
                cleaned_efield = e_field.is_a?(String) ? Redactor.redact_and_truncate(e_field, 128, secrets: secrets) : ""
                field_errors << FieldError.new(
                  code: safe_e_code,
                  field: cleaned_efield.empty? ? nil : cleaned_efield,
                  message: cleaned_msg,
                  secrets: secrets
                )
              end
            end

            if !cleaned_title.empty? || !cleaned_detail.empty? || safe_code?(raw_code, secrets: secrets) || !field_errors.empty?
              safe_code = safe_code?(raw_code, secrets: secrets) ? raw_code : default_code_for_status(base_status)
              safe_type = valid_type_uri?(raw_type, secrets: secrets) ? raw_type : type_uri(safe_code)
              safe_title = cleaned_title.empty? ? default_title_for_status(base_status) : cleaned_title
              safe_detail = cleaned_detail.empty? ? safe_title : cleaned_detail
              return new(
                type: safe_type,
                title: safe_title,
                status: base_status,
                detail: safe_detail,
                code: safe_code,
                field: cleaned_field.empty? ? nil : cleaned_field,
                trace_id: cleaned_trace_id.empty? ? nil : cleaned_trace_id,
                errors: field_errors,
                secrets: secrets
              )
            end
          end
        end

        fallback_code = default_code_for_status(base_status)
        fallback_title = default_title_for_status(base_status)
        new(
          type: type_uri(fallback_code),
          title: fallback_title,
          status: base_status,
          detail: "Paymos API returned HTTP #{base_status} (#{fallback_title}).",
          code: fallback_code
        )
      end

      private

      def strict_json_parse_object(raw_body)
        JSON.parse(raw_body, max_nesting: 32, allow_nan: false)
      rescue JSON::ParserError, JSON::NestingError, ArgumentError
        nil
      end
    end
  end
end
