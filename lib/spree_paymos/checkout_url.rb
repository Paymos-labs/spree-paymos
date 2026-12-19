# frozen_string_literal: true

require "json"
require "uri"
require_relative "catalog"
require_relative "redactor"

module SpreePaymos
  # Strict Hosted Checkout URL allowlist, locked API origin validator, and API path validator.
  module CheckoutUrl
    MAX_URL_LENGTH = 2048

    CHECKOUT_URL_RE = %r{\Ahttps://(?:checkout\.paymos\.io/invoice|pay\.paymos\.io/i)/([A-Za-z0-9_-]{1,128})\z}
    INVOICE_ID_RE = /\A[A-Za-z0-9_-]{1,128}\z/
    PREFIXED_INVOICE_ID_RE = /\Ainv_[A-Za-z0-9_-]{1,124}\z/
    PROJECT_ID_RE = /\Aprj_[A-Za-z0-9_-]{1,124}\z/
    PRINTABLE_ASCII_PATH_RE = %r{\A/[\x21-\x7e]*\z}
    BAD_PERCENT_ESCAPE_RE = /%(?![0-9A-Fa-f]{2})/
    ENCODED_FORBIDDEN_PATH_RE = /%(?:2e|2f|3b|5c|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)/i
    LOOPBACK_HTTP_RE = %r{\Ahttp://(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})/?\z}

    EMBEDDED_KEY_PREFIXES = %w[pk_ rk_ sk_ rs_ whsec_ wgt_].freeze

    RFC3986_UNRESERVED = /\A[A-Za-z0-9\-._~]\z/

    module_function

    def contains_embedded_key_prefix?(text)
      lower = text.downcase
      EMBEDDED_KEY_PREFIXES.any? { |prefix| lower.include?(prefix) }
    end

    def strict_percent_decode(value)
      return nil unless value.is_a?(String) && value.valid_encoding?
      return nil if BAD_PERCENT_ESCAPE_RE.match?(value)

      bytes = +""
      bytes.force_encoding(Encoding::ASCII_8BIT)
      i = 0
      raw = value.b
      len = raw.bytesize
      while i < len
        b = raw.getbyte(i)
        if b == 0x25 # '%'
          hi = Redactor.hex_value(raw.getbyte(i + 1).chr)
          lo = Redactor.hex_value(raw.getbyte(i + 2).chr)
          return nil if hi < 0 || lo < 0

          bytes << ((hi << 4) | lo).chr(Encoding::ASCII_8BIT)
          i += 3
        else
          bytes << b.chr(Encoding::ASCII_8BIT)
          i += 1
        end
      end

      decoded = bytes.force_encoding(Encoding::UTF_8)
      return nil unless decoded.valid_encoding?
      return nil unless Redactor.valid_utf8_string?(decoded)

      decoded
    end

    # Decode percent-encoding up to max_passes rounds, returning [passes, exceeded].
    # Raises ArgumentError on malformed percent escapes or invalid UTF-8.
    def inspect_multi_pass_percent(value, max_passes: Redactor::MAX_DECODE_PASSES)
      raise ArgumentError, "Value must be a valid UTF-8 string." unless Redactor.valid_utf8_string?(value)

      passes = [value]
      return [passes.freeze, false] unless value.include?("%")

      current = value
      max_passes.times do
        raise ArgumentError, "Malformed percent-encoding sequence." if BAD_PERCENT_ESCAPE_RE.match?(current)

        decoded = strict_percent_decode(current)
        raise ArgumentError, "Invalid UTF-8 sequence in percent-encoding." if decoded.nil?
        return [passes.freeze, false] if decoded == current

        passes << decoded
        current = decoded
      end

      if current.include?("%")
        raise ArgumentError, "Malformed percent-encoding sequence." if BAD_PERCENT_ESCAPE_RE.match?(current)

        probe = strict_percent_decode(current)
        raise ArgumentError, "Invalid UTF-8 sequence in percent-encoding." if probe.nil?
        return [passes.freeze, true] if probe != current
      end

      [passes.freeze, false]
    end

    # RFC 3986 percent-encode leaving only unreserved [A-Za-z0-9-._~] unescaped.
    def rfc3986_encode(value)
      raise TypeError, "URI component must be a String." unless value.is_a?(String)
      raise ArgumentError, "URI component must be valid UTF-8." unless Redactor.valid_utf8_string?(value)

      utf8 = value.encoding == Encoding::UTF_8 ? value : value.encode(Encoding::UTF_8)
      out = +""
      utf8.each_byte do |byte|
        ch = byte.chr(Encoding::US_ASCII)
        if RFC3986_UNRESERVED.match?(ch)
          out << ch
        else
          out << format("%%%02X", byte)
        end
      end
      out
    end

    def encode_path_segment(segment)
      unless segment.is_a?(String) && Redactor.valid_utf8_string?(segment) && !segment.strip.empty?
        raise ArgumentError, "Path segment must be a non-empty valid UTF-8 string."
      end

      clean = segment.strip
      if clean == "." || clean == ".." ||
         clean.include?("/") || clean.include?("\\") ||
         clean.include?("?") || clean.include?("#") || clean.include?(";") ||
         Redactor.contains_control_char?(clean)
        raise ArgumentError, "Path segment contains disallowed characters."
      end

      if Redactor.contains_anchored_secret_prefix?(clean) || contains_embedded_key_prefix?(clean)
        raise ArgumentError, "Path segment must not contain Paymos credentials."
      end

      rfc3986_encode(clean)
    end

    def validate_invoice_id(invoice_id)
      unless invoice_id.is_a?(String) && INVOICE_ID_RE.match?(invoice_id)
        raise ArgumentError,
              "invoice_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens."
      end

      if contains_embedded_key_prefix?(invoice_id) || Redactor.redact_secrets(invoice_id) != invoice_id
        raise ArgumentError, "invoice_id must never contain Paymos API or webhook keys."
      end

      invoice_id
    end

    def validate_prefixed_invoice_id(invoice_id)
      clean = validate_invoice_id(invoice_id)
      unless PREFIXED_INVOICE_ID_RE.match?(clean)
        raise ArgumentError, "invoice_id must start with 'inv_' followed by 1..124 identifier characters."
      end

      clean
    end

    def validate_project_id(project_id)
      unless project_id.is_a?(String) && PROJECT_ID_RE.match?(project_id)
        raise ArgumentError, "project_id must match prj_<1..124 ASCII letters, digits, underscores, or hyphens>."
      end

      if contains_embedded_key_prefix?(project_id) || Redactor.redact_secrets(project_id) != project_id
        raise ArgumentError, "project_id must never contain Paymos API or webhook keys."
      end

      project_id
    end

    def build_hosted_checkout_url(invoice_id, short: false)
      clean_id = validate_invoice_id(invoice_id)
      prefix = short ? Catalog::PAY_INVOICE_PREFIX : Catalog::CHECKOUT_INVOICE_PREFIX
      "#{prefix}#{clean_id}"
    end

    # Strictly allowlist Paymos Hosted Checkout redirect URLs:
    # ONLY https://checkout.paymos.io/invoice/{id} and https://pay.paymos.io/i/{id}.
    def validate_hosted_checkout_url(url)
      if !url.is_a?(String) || url.empty? || url.length > MAX_URL_LENGTH
        raise ArgumentError,
              "Checkout payment_url must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}."
      end

      if !url.ascii_only? || Redactor.contains_control_char?(url)
        raise ArgumentError, "Checkout payment_url must be printable ASCII without controls."
      end

      match = CHECKOUT_URL_RE.match(url)
      unless match
        raise ArgumentError,
              "Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} " \
              "or https://pay.paymos.io/i/{id} with lowercase scheme/host and no query, fragment, " \
              "port, userinfo, trailing dot, percent-encoding, or path traversal."
      end

      validate_invoice_id(match[1])

      parsed = URI.parse(url)
      if parsed.scheme != "https" ||
         !Catalog::CHECKOUT_HOSTS.include?(parsed.host) ||
         !parsed.userinfo.nil? ||
         parsed.port != 443 ||
         url.include?(":443") ||
         !parsed.query.nil? ||
         !parsed.fragment.nil?
        raise ArgumentError, "Checkout payment_url failed structural Hosted Checkout host validation."
      end

      url
    rescue URI::InvalidURIError
      raise ArgumentError, "Checkout payment_url is not a valid URI."
    end

    def valid_hosted_checkout_url?(url)
      validate_hosted_checkout_url(url)
      true
    rescue ArgumentError
      false
    end

    # Single locked production/sandbox origin: https://api.paymos.io.
    # Loopback HTTP requires explicit allow_loopback_http: true (tests only).
    def validate_api_base_url(base_url = Catalog::API_BASE_URL, allow_loopback_http: false)
      if !base_url.is_a?(String) || base_url.empty? || base_url.length > MAX_URL_LENGTH
        raise ArgumentError, "base_url must be https://api.paymos.io."
      end

      if !base_url.ascii_only? || base_url != base_url.strip || Redactor.contains_control_char?(base_url)
        raise ArgumentError, "base_url must be printable ASCII without whitespace or controls."
      end

      if base_url.include?("?") || base_url.include?("#") || base_url.include?("\\") || base_url.include?("@")
        raise ArgumentError, "base_url must not contain userinfo, query, fragment, or backslashes."
      end

      return Catalog::API_BASE_URL if base_url == Catalog::API_BASE_URL || base_url == "#{Catalog::API_BASE_URL}/"

      if allow_loopback_http == true
        match = LOOPBACK_HTTP_RE.match(base_url)
        if match
          host = match[1]
          port = match[2].to_i
          return "http://#{host}:#{port}" if port >= 1 && port <= 65_535
        end
      end

      raise ArgumentError,
            "Untrusted API base_url rejected: Paymos Merchant API requests are strictly locked " \
            "to https://api.paymos.io (loopback HTTP requires explicit allow_loopback_http: true)."
    end

    # Validate API path against traversal, matrix params ';', delimiter smuggling, and >6 decode passes.
    def validate_api_path(path)
      if !path.is_a?(String) || path.empty? || path.length > MAX_URL_LENGTH ||
         !PRINTABLE_ASCII_PATH_RE.match?(path) ||
         path.include?("//") ||
         path.include?("?") || path.include?("#") || path.include?("\\") || path.include?(";") ||
         BAD_PERCENT_ESCAPE_RE.match?(path) ||
         ENCODED_FORBIDDEN_PATH_RE.match?(path)
        raise ArgumentError,
              "Request path must start with '/' and contain printable ASCII without duplicate " \
              "slashes, dot traversal, matrix parameters ';', backslashes, '?', '#', whitespace, or encoded controls."
      end

      path.split("/", -1).each do |segment|
        raise ArgumentError, "Request path must not contain dot traversal segments." if segment == "." || segment == ".."

        passes, exceeded = inspect_multi_pass_percent(segment)
        raise ArgumentError, "Request path contains excessive nested percent-encoding." if exceeded

        passes.each do |decoded|
          if decoded == "." || decoded == ".." ||
             decoded.include?("/") || decoded.include?("\\") ||
             decoded.include?("?") || decoded.include?("#") || decoded.include?(";") ||
             Redactor.contains_control_char?(decoded)
            raise ArgumentError, "Request path contains disallowed percent-encoded characters."
          end
        end
      end

      full_passes, full_exceeded = inspect_multi_pass_percent(path)
      raise ArgumentError, "Request path contains excessive nested percent-encoding." if full_exceeded

      full_passes.each do |decoded_path|
        if decoded_path.include?("//") || decoded_path.include?("\\") ||
           decoded_path.include?("?") || decoded_path.include?("#") || decoded_path.include?(";") ||
           Redactor.contains_control_char?(decoded_path)
          raise ArgumentError, "Request path contains disallowed percent-encoded delimiters."
        end
        decoded_path.split("/", -1).each do |seg|
          if seg == "." || seg == ".."
            raise ArgumentError, "Request path contains percent-encoded dot traversal."
          end
        end
      end

      path
    end
  end
end
