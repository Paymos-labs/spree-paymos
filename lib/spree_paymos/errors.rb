# frozen_string_literal: true

require "time"
require_relative "redactor"

module SpreePaymos
  # Base exception for all spree_paymos errors (always secret-redacted).
  class Error < StandardError
    def initialize(message = nil, secrets: [])
      super(Redactor.redact_secrets(message.to_s, secrets: secrets))
    end
  end

  # Raised when credentials, API origin, route policy, or request arguments are invalid.
  class ConfigurationError < Error; end

  # Raised when a Paymos API request exceeds its monotonic wall-clock deadline.
  class TimeoutError < Error; end

  # Raised when the upstream endpoint returns an HTTP 3xx redirect (never followed).
  class RedirectError < Error
    attr_reader :status

    def initialize(status)
      @status = status
      super("Paymos API rejected unexpected HTTP redirect (#{status}).")
    end
  end

  # Raised when an upstream HTTP response exceeds max_response_bytes.
  class ResponseTooLargeError < Error; end

  # Raised when X-Webhook-Signature cryptographic or replay verification fails.
  class WebhookVerificationError < Error
    attr_reader :reason

    def initialize(message, reason: "invalid_signature", secrets: [])
      @reason = reason
      super(message, secrets: secrets)
    end
  end

  # Raised when a verified webhook payload fails UTF-8, JSON, or envelope validation.
  class WebhookPayloadError < Error
    attr_reader :reason

    def initialize(message, reason: "invalid_payload", secrets: [])
      @reason = reason
      super(message, secrets: secrets)
    end
  end

  # Represents a non-2xx HTTP response returned by the Paymos Merchant API.
  class ApiError < Error
    MAX_RETRY_DELAY_SECONDS = 30.0

    attr_reader :status, :headers, :problem, :code, :field, :title, :detail, :trace_id, :field_errors

    def initialize(status, raw_body, headers = {}, secrets: [])
      @status = status
      @headers = (headers || {}).each_with_object({}) { |(k, v), acc| acc[k.to_s.downcase] = v.to_s }
      @problem = ProblemDetails.parse_or_fallback(status, raw_body, secrets: secrets)
      @code = @problem.code
      @field = @problem.field
      @title = @problem.title
      @detail = @problem.detail
      @trace_id = @problem.trace_id
      @field_errors = @problem.errors
      super(@problem.to_safe_summary, secrets: secrets)
    end

    def errors
      @field_errors
    end

    def retry_after_seconds
      secs = self.class.parse_retry_after_seconds(@headers)
      secs.nil? ? nil : secs.ceil
    end

    def self.parse_retry_after_seconds(headers)
      return nil unless headers.is_a?(Hash)

      value = nil
      headers.each do |key, raw|
        if key.to_s.downcase == "retry-after"
          value = raw.to_s.strip
          break
        end
      end
      return nil if value.nil? || value.empty?

      if value.ascii_only? && value.match?(/\A[0-9]+\z/)
        significant = value.sub(/\A0+/, "")
        significant = "0" if significant.empty?
        return MAX_RETRY_DELAY_SECONDS if significant.length > 10

        return significant.to_i.to_f
      end

      dt = Time.httpdate(value)
      diff = dt.to_f - Time.now.utc.to_f
      diff.positive? ? diff : 0.0
    rescue ArgumentError
      nil
    end
  end
end
