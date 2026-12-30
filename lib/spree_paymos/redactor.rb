# frozen_string_literal: true

require "json"
require "uri"

module SpreePaymos
  # Strictly linear O(N) fail-closed secret redactor and Paymos credential validator.
  #
  # Guarantees:
  # - Zero regex backtracking; all scanners operate in strict O(N) worst-case time
  #   over pre-split character arrays (O(1) indexing even on multibyte UTF-8).
  # - Defeats Pass-0 prefix blinding by building mapped decode views (raw + up to 6
  #   bounded passes of %XX, JSON \uXXXX / surrogate pairs, braced \u{000...HEX}
  #   with unbounded leading zeros, \xXX, \/, \", control escapes, and double-escaped
  #   backslashes) BEFORE mutating, collecting all spans across every view, merging,
  #   and replacing in one pass.
  # - Defeats adjacent/mixed auth-scheme smuggling (HMAC-SHA256, Bearer, Basic),
  #   quadratic Basic+/Basic+foo+ DoS via O(N) watermark memoization, underscore-preceded
  #   secrets, printable ASCII symbol secrets (#!@$%~), and case-insensitive / quoted /
  #   percent-encoded v1=<16+ hex> signatures.
  # - Fails closed to "[REDACTED]" on >6 decode passes or residual post-check hits.
  module Redactor
    REDACTED = "[REDACTED]"
    REDACTED_UPPER = REDACTED.upcase
    MIN_EXPLICIT_SECRET_LENGTH = 6
    MAX_CREDENTIAL_LENGTH = 256
    MAX_DECODE_PASSES = 6

    CREDENTIAL_PREFIXES = %w[
      pk_live_
      pk_test_
      rk_live_
      rk_test_
      sk_live_
      sk_test_
      rs_live_
      rs_test_
      whsec_
      wgt_
    ].freeze

    KeyMetadata = Struct.new(:role, :environment, :masked_key, keyword_init: true)
    MappedView = Struct.new(:text, :chars, :orig_starts, :orig_ends, keyword_init: true)

    API_KEY_RE = /\A(pk|rk)_(live|test)_([!-9;-~]+)\z/
    API_SECRET_RE = /\Ask_(live|test)_([\x21-\x7e]+)\z/
    WEBHOOK_SECRET_RE = /\Awhsec_[\x21-\x7e]+\z/
    ANCHORED_SECRET_PREFIX_RE = /(?:^|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)/i

    CREDENTIAL_DELIMITERS = {
      '"' => true, "'" => true, "`" => true, "<" => true, ">" => true,
      "," => true, ";" => true, "(" => true, ")" => true, "[" => true,
      "]" => true, "{" => true, "}" => true, "\\" => true, "&" => true
    }.freeze

    AUTH_TOKEN_DELIMITERS = CREDENTIAL_DELIMITERS

    AUTH_PROSE_STOPWORDS = %w[
      authentication authorization basic bearer credentials credential
      token tokens header headers scheme signature signing secret
      verification digest validation setup mode access auth request
      payload mismatch missing invalid required failed error paymos
      expired revoked refreshed issued rotated type value format
      grant scope exchange endpoint length limit
    ].each_with_object({}) { |w, h| h[w] = true }.freeze

    CHALLENGE_PARAM_NAMES = %w[
      realm charset scope error error_description error_uri
      nonce qop opaque algorithm domain stale title
    ].each_with_object({}) { |w, h| h[w] = true }.freeze
    MAX_CHALLENGE_PARAM_LEN = CHALLENGE_PARAM_NAMES.keys.map(&:length).max

    AUTH_SEPARATORS = {
      " " => true, "\t" => true, "\n" => true, "\r" => true,
      "\v" => true, "\f" => true, "+" => true
    }.freeze

    V1_WHITESPACE = {
      " " => true, "\t" => true, "\n" => true, "\r" => true,
      "\v" => true, "\f" => true
    }.freeze

    JSON_CONTROL_ESCAPES = {
      "n" => "\n", "r" => "\r", "t" => "\t", "b" => "\b", "f" => "\f"
    }.freeze

    DOUBLE_TARGET_SINGLES = {
      "/" => true, '"' => true, "n" => true, "r" => true, "t" => true, "b" => true, "f" => true
    }.freeze

    module_function

    def hex_code?(code)
      (code >= 0x30 && code <= 0x39) ||
        (code >= 0x41 && code <= 0x46) ||
        (code >= 0x61 && code <= 0x66)
    end

    def hex_value(ch)
      code = ch.ord
      return code - 0x30 if code >= 0x30 && code <= 0x39
      return code - 0x41 + 10 if code >= 0x41 && code <= 0x46
      return code - 0x61 + 10 if code >= 0x61 && code <= 0x66

      -1
    end

    def ascii_alnum?(ch)
      code = ch.ord
      (code >= 0x30 && code <= 0x39) ||
        (code >= 0x41 && code <= 0x5A) ||
        (code >= 0x61 && code <= 0x7A)
    end

    def ascii_lower?(ch)
      code = ch.ord
      code >= 0x61 && code <= 0x7A
    end

    def ascii_upper?(ch)
      code = ch.ord
      code >= 0x41 && code <= 0x5A
    end

    def ascii_digit?(ch)
      code = ch.ord
      code >= 0x30 && code <= 0x39
    end

    def ascii_alpha?(ch)
      ascii_upper?(ch) || ascii_lower?(ch)
    end

    def ascii_space?(ch)
      code = ch.ord
      code == 0x20 || (code >= 0x09 && code <= 0x0D)
    end

    def printable_ascii_only?(value)
      return false unless value.is_a?(String) && value.valid_encoding?

      value.each_codepoint do |cp|
        return false if cp < 0x21 || cp > 0x7E
      end
      true
    end

    def disallowed_control_code?(code)
      code <= 0x1F || (code >= 0x7F && code <= 0x9F) || code == 0x2028 || code == 0x2029
    end

    def valid_utf8_string?(value)
      return false unless value.is_a?(String)
      return false unless value.valid_encoding?

      utf8 = value.encoding == Encoding::UTF_8 ? value : value.encode(Encoding::UTF_8)
      utf8.each_codepoint do |cp|
        return false if cp >= 0xD800 && cp <= 0xDFFF
      end
      true
    rescue Encoding::UndefinedConversionError, Encoding::InvalidByteSequenceError
      false
    end

    def safe_utf8(value)
      return "" if value.nil?

      str = value.is_a?(String) ? value : value.to_s
      if str.encoding == Encoding::UTF_8
        str.valid_encoding? ? str : str.scrub("\uFFFD")
      elsif str.encoding == Encoding::ASCII_8BIT || str.encoding == Encoding::US_ASCII
        copy = str.dup.force_encoding(Encoding::UTF_8)
        copy.valid_encoding? ? copy : copy.scrub("\uFFFD")
      else
        str.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: "\uFFFD")
      end
    end

    def contains_control_char?(value)
      return false unless value.is_a?(String) && value.valid_encoding?

      value.each_codepoint do |cp|
        return true if disallowed_control_code?(cp)
      end
      false
    end

    def contains_whitespace_or_control?(value)
      return false unless value.is_a?(String) && value.valid_encoding?

      value.each_codepoint do |cp|
        return true if disallowed_control_code?(cp) || cp == 0x20 || cp == 0xA0 || cp == 0xFEFF
        if cp > 0x7F
          ch = cp.chr(Encoding::UTF_8)
          return true if ch.match?(/\A[[:space:]]\z/)
        end
      end
      false
    end

    def contains_anchored_secret_prefix?(value)
      return false unless value.is_a?(String) && !value.empty? && value.valid_encoding?

      ANCHORED_SECRET_PREFIX_RE.match?(value)
    end

    def starts_with_ascii_ci?(chars, offset, target_lower)
      t_len = target_lower.length
      return false if offset < 0 || offset + t_len > chars.length

      k = 0
      while k < t_len
        c = chars[offset + k].ord
        c += 0x20 if c >= 0x41 && c <= 0x5A
        return false if c != target_lower.getbyte(k)

        k += 1
      end
      true
    end

    # Strip ANSI CSI/OSC escape sequences and neutralize C0/DEL/C1/U+2028/U+2029 in O(N) time.
    def scrub_control_chars(text)
      return "" unless text.is_a?(String) && !text.empty?

      chars = safe_utf8(text).chars
      len = chars.length
      out = []
      i = 0

      while i < len
        ch = chars[i]
        code = ch.ord
        if code == 0x1B && i + 1 < len
          nxt = chars[i + 1]
          if nxt == "["
            j = i + 2
            j += 1 while j < len && chars[j].ord >= 0x30 && chars[j].ord <= 0x3F
            j += 1 while j < len && chars[j].ord >= 0x20 && chars[j].ord <= 0x2F
            if j < len && chars[j].ord >= 0x40 && chars[j].ord <= 0x7E
              i = j + 1
              next
            end
          elsif nxt == "]"
            j = i + 2
            while j < len
              oc = chars[j].ord
              if oc == 0x07
                j += 1
                break
              end
              if oc == 0x1B && j + 1 < len && chars[j + 1] == "\\"
                j += 2
                break
              end
              j += 1
            end
            i = j
            next
          end
        end

        if ch == "\r" || ch == "\n" || ch == "\t" || code == 0x2028 || code == 0x2029
          out << " "
        elsif !disallowed_control_code?(code)
          out << ch
        end
        i += 1
      end

      out.join
    end

    def mask_key(key)
      return "(not configured)" unless key.is_a?(String) && !key.strip.empty?
      return "(invalid)" if !valid_utf8_string?(key) || contains_control_char?(key)

      scrubbed = scrub_control_chars(key).strip
      return "(not configured)" if scrubbed.empty?

      chars = scrubbed.chars
      CREDENTIAL_PREFIXES.each do |prefix|
        return "#{scrubbed[0, prefix.length]}****" if starts_with_ascii_ci?(chars, 0, prefix)
      end
      prefix_len = [4, scrubbed.length].min
      "#{scrubbed[0, prefix_len]}****"
    end

    def classify_api_key(api_key)
      raise ArgumentError, "API key is required." unless api_key.is_a?(String) && !api_key.empty?
      raise ArgumentError, "API key exceeds maximum allowed length." if api_key.length > MAX_CREDENTIAL_LENGTH

      if !valid_utf8_string?(api_key) ||
         contains_whitespace_or_control?(api_key) ||
         !printable_ascii_only?(api_key) ||
         api_key.include?(":")
        raise ArgumentError,
              "API key must contain printable ASCII characters without ':', whitespace, or controls."
      end

      if starts_with_ascii_ci?(api_key.chars, 0, "wgt_")
        raise ArgumentError,
              "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
      end

      match = API_KEY_RE.match(api_key)
      unless match
        raise ArgumentError,
              "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_."
      end

      role = match[1] == "pk" ? :payment : :payout
      environment = match[2] == "live" ? :live : :sandbox
      KeyMetadata.new(role: role, environment: environment, masked_key: mask_key(api_key))
    end

    def validate_api_secret(api_secret)
      raise ArgumentError, "API secret is required." unless api_secret.is_a?(String) && !api_secret.empty?
      raise ArgumentError, "API secret exceeds maximum allowed length." if api_secret.length > MAX_CREDENTIAL_LENGTH

      if !valid_utf8_string?(api_secret) ||
         contains_whitespace_or_control?(api_secret) ||
         !printable_ascii_only?(api_secret)
        raise ArgumentError,
              "API secret must contain printable non-whitespace ASCII characters without controls."
      end

      match = API_SECRET_RE.match(api_secret)
      unless match
        raise ArgumentError, "API secret must use a strict lowercase prefix: sk_live_ or sk_test_."
      end

      match[1] == "live" ? :live : :sandbox
    end

    def validate_credential_pair(api_key, api_secret)
      meta = classify_api_key(api_key)
      secret_env = validate_api_secret(api_secret)
      if meta.environment != secret_env
        raise ArgumentError,
              "API key and API secret environments must match (live with sk_live_, test with sk_test_)."
      end
      meta
    end

    def validate_webhook_secret(secret)
      raise ArgumentError, "Webhook secret is required." unless secret.is_a?(String) && !secret.empty?
      raise ArgumentError, "Webhook secret exceeds maximum allowed length." if secret.length > MAX_CREDENTIAL_LENGTH

      if !valid_utf8_string?(secret) ||
         contains_whitespace_or_control?(secret) ||
         !WEBHOOK_SECRET_RE.match?(secret)
        raise ArgumentError,
              "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
      end

      secret
    end

    def webhook_secret_environment(secret)
      return nil unless secret.is_a?(String)

      return :live if secret.start_with?("whsec_live_")
      return :sandbox if secret.start_with?("whsec_test_")

      nil
    end

    def validate_webhook_secret_environment(secret, expected_environment)
      validate_webhook_secret(secret)
      return secret if expected_environment.nil?

      secret_env = webhook_secret_environment(secret)
      if !secret_env.nil? && secret_env != expected_environment
        raise ArgumentError,
              "Webhook secret prefix (whsec_live_/whsec_test_) does not match the configured Paymos environment."
      end

      secret
    end

    def webhook_secrets_match_environment?(secret, previous_secret: nil, expected_is_test:)
      return true if expected_is_test.nil?

      expected_env = expected_is_test ? :sandbox : :live
      candidates = []
      if secret.is_a?(String)
        candidates << secret unless secret.empty?
      elsif secret.is_a?(Array)
        secret.each { |item| candidates << item if item.is_a?(String) && !item.empty? }
      end
      if previous_secret.is_a?(String) && !previous_secret.empty?
        candidates << previous_secret
      end

      candidates.all? do |candidate|
        secret_env = webhook_secret_environment(candidate)
        secret_env.nil? || secret_env == expected_env
      end
    end

    # -----------------------------------------------------------------------
    # Multi-pass O(N) escape decoder with exact original-character span maps
    # -----------------------------------------------------------------------

    def valid_percent_at?(chars, idx)
      idx + 2 < chars.length &&
        chars[idx] == "%" &&
        hex_code?(chars[idx + 1].ord) &&
        hex_code?(chars[idx + 2].ord)
    end

    def n_hex_at?(chars, start_idx, count)
      return false if start_idx + count > chars.length

      k = start_idx
      limit = start_idx + count
      while k < limit
        return false unless hex_code?(chars[k].ord)

        k += 1
      end
      true
    end

    def parse_braced_unicode(chars, brace_idx)
      len = chars.length
      return nil if brace_idx >= len || chars[brace_idx] != "{"

      p_idx = brace_idx + 1
      saw_zero = false
      while p_idx < len && chars[p_idx] == "0"
        saw_zero = true
        p_idx += 1
      end

      sig_start = p_idx
      sig_digits = 0
      while p_idx < len && sig_digits < 6 && hex_code?(chars[p_idx].ord)
        p_idx += 1
        sig_digits += 1
      end

      return nil if (!saw_zero && sig_digits == 0) || p_idx >= len || chars[p_idx] != "}"

      cp = sig_digits == 0 ? 0 : chars[sig_start...p_idx].join.to_i(16)
      return nil if cp > 0x10FFFF

      [p_idx, cp]
    end

    def has_decodable_escape?(chars)
      len = chars.length
      i = 0
      while i < len
        ch = chars[i]
        return true if ch == "%" && valid_percent_at?(chars, i)

        if ch == "\\" && i + 1 < len
          nxt = chars[i + 1]
          return true if DOUBLE_TARGET_SINGLES.key?(nxt)
          return true if (nxt == "x" || nxt == "X") && n_hex_at?(chars, i + 2, 2)
          if (nxt == "u" || nxt == "U") &&
             (n_hex_at?(chars, i + 2, 4) || !parse_braced_unicode(chars, i + 2).nil?)
            return true
          end
          if nxt == "\\" && i + 2 < len
            n2 = chars[i + 2]
            return true if DOUBLE_TARGET_SINGLES.key?(n2)
            return true if (n2 == "x" || n2 == "X") && n_hex_at?(chars, i + 3, 2)
            if (n2 == "u" || n2 == "U") &&
               (n_hex_at?(chars, i + 3, 4) || !parse_braced_unicode(chars, i + 3).nil?)
              return true
            end
          end
        end
        i += 1
      end
      false
    end

    def decode_one_mapped_pass(view)
      chars = view.chars
      in_starts = view.orig_starts
      in_ends = view.orig_ends
      len = chars.length

      out_chars = []
      out_starts = []
      out_ends = []
      changed = false
      i = 0

      while i < len
        ch = chars[i]

        # 1. Double-escaped backslash before escape target
        if ch == "\\" && i + 2 < len && chars[i + 1] == "\\"
          n2 = chars[i + 2]
          is_double_target =
            DOUBLE_TARGET_SINGLES.key?(n2) ||
            ((n2 == "x" || n2 == "X") && n_hex_at?(chars, i + 3, 2)) ||
            ((n2 == "u" || n2 == "U") &&
              (n_hex_at?(chars, i + 3, 4) || !parse_braced_unicode(chars, i + 3).nil?))
          if is_double_target
            out_chars << "\\"
            out_starts << in_starts[i]
            out_ends << in_ends[i + 1]
            changed = true
            i += 2
            next
          end
        end

        # 2. Braced Unicode escape \u{000...HEX}
        if ch == "\\" && i + 1 < len && (chars[i + 1] == "u" || chars[i + 1] == "U")
          braced = parse_braced_unicode(chars, i + 2)
          if braced
            close_brace, cp = braced
            emitted = (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) ? "\uFFFD" : cp.chr(Encoding::UTF_8)
            out_chars << emitted
            out_starts << in_starts[i]
            out_ends << in_ends[close_brace]
            changed = true
            i = close_brace + 1
            next
          end
        end

        # 3. 4-hex Unicode escape \uXXXX (with UTF-16 surrogate pair combining)
        if ch == "\\" && i + 1 < len && (chars[i + 1] == "u" || chars[i + 1] == "U") && n_hex_at?(chars, i + 2, 4)
          code_unit = chars[(i + 2)...(i + 6)].join.to_i(16)
          if code_unit >= 0xD800 && code_unit <= 0xDBFF &&
             i + 11 < len &&
             chars[i + 6] == "\\" &&
             (chars[i + 7] == "u" || chars[i + 7] == "U") &&
             n_hex_at?(chars, i + 8, 4)
            low_unit = chars[(i + 8)...(i + 12)].join.to_i(16)
            if low_unit >= 0xDC00 && low_unit <= 0xDFFF
              combined = 0x10000 + ((code_unit - 0xD800) << 10) + (low_unit - 0xDC00)
              out_chars << combined.chr(Encoding::UTF_8)
              out_starts << in_starts[i]
              out_ends << in_ends[i + 11]
              changed = true
              i += 12
              next
            end
          end

          emitted = (code_unit >= 0xD800 && code_unit <= 0xDFFF) ? "\uFFFD" : code_unit.chr(Encoding::UTF_8)
          out_chars << emitted
          out_starts << in_starts[i]
          out_ends << in_ends[i + 5]
          changed = true
          i += 6
          next
        end

        # 4. 2-hex escape \xXX
        if ch == "\\" && i + 1 < len && (chars[i + 1] == "x" || chars[i + 1] == "X") && n_hex_at?(chars, i + 2, 2)
          cp = chars[(i + 2)...(i + 4)].join.to_i(16)
          out_chars << cp.chr(Encoding::UTF_8)
          out_starts << in_starts[i]
          out_ends << in_ends[i + 3]
          changed = true
          i += 4
          next
        end

        # 5. JSON escaped slash \/, escaped quote \", and single-char control escapes
        if ch == "\\" && i + 1 < len
          nxt = chars[i + 1]
          if nxt == "/" || nxt == '"'
            out_chars << nxt
            out_starts << in_starts[i]
            out_ends << in_ends[i + 1]
            changed = true
            i += 2
            next
          end
          ctrl = JSON_CONTROL_ESCAPES[nxt]
          if ctrl
            out_chars << ctrl
            out_starts << in_starts[i]
            out_ends << in_ends[i + 1]
            changed = true
            i += 2
            next
          end
        end

        # 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte sequence)
        if ch == "%" && valid_percent_at?(chars, i)
          byte_val = (hex_value(chars[i + 1]) << 4) | hex_value(chars[i + 2])
          if byte_val < 0x80
            out_chars << byte_val.chr(Encoding::UTF_8)
            out_starts << in_starts[i]
            out_ends << in_ends[i + 2]
            changed = true
            i += 3
          else
            run_start = i
            raw_bytes = []
            while i < len && valid_percent_at?(chars, i)
              b = (hex_value(chars[i + 1]) << 4) | hex_value(chars[i + 2])
              break if b < 0x80

              raw_bytes << b
              i += 3
            end
            decoded_run = raw_bytes.pack("C*").force_encoding(Encoding::UTF_8)
            decoded_run = decoded_run.scrub("\uFFFD") unless decoded_run.valid_encoding?
            span_s = in_starts[run_start]
            span_e = in_ends[i - 1]
            decoded_run.each_char do |dec_ch|
              out_chars << dec_ch
              out_starts << span_s
              out_ends << span_e
            end
            changed = true
          end
          next
        end

        out_chars << ch
        out_starts << in_starts[i]
        out_ends << in_ends[i]
        i += 1
      end

      [
        MappedView.new(
          text: out_chars.join,
          chars: out_chars,
          orig_starts: out_starts,
          orig_ends: out_ends
        ),
        changed
      ]
    end

    def build_mapped_views(text)
      chars = text.chars
      len = chars.length
      initial = MappedView.new(
        text: text,
        chars: chars,
        orig_starts: (0...len).to_a,
        orig_ends: (1..len).to_a
      )
      views = [initial]
      return [views, false] unless text.include?("\\") || text.include?("%")

      current = initial
      MAX_DECODE_PASSES.times do
        return [views, false] unless has_decodable_escape?(current.chars)

        nxt, changed = decode_one_mapped_pass(current)
        return [views, false] if !changed || nxt.text == current.text

        views << nxt
        current = nxt
      end

      if has_decodable_escape?(current.chars)
        probe, probe_changed = decode_one_mapped_pass(current)
        return [views, true] if probe_changed && probe.text != current.text
      end

      [views, false]
    end

    def decode_escaped_variants(text)
      return [] unless text.is_a?(String) && !text.empty?

      views, = build_mapped_views(safe_utf8(text))
      views.map(&:text)
    end

    # -----------------------------------------------------------------------
    # Linear-time span scanners (executed uniformly over EVERY mapped view)
    # -----------------------------------------------------------------------

    def rfc3986_percent_encode_all(str)
      str.b.each_byte.map { |b| format("%%%02X", b) }.join
    end

    def expand_explicit_secrets(secrets)
      return [] if secrets.nil? || secrets.empty?

      variants = {}
      add = lambda do |candidate|
        return unless candidate.is_a?(String) && candidate.length >= MIN_EXPLICIT_SECRET_LENGTH
        return if REDACTED_UPPER.include?(candidate.upcase)

        variants[candidate] = true
      end

      expand_one = lambda do |base|
        return if base.length < MIN_EXPLICIT_SECRET_LENGTH || REDACTED_UPPER.include?(base.upcase)

        add.call(base)
        json_str = JSON.generate(base)[1..-2]
        add.call(json_str)
        add.call(json_str.gsub("/", "\\/")) if json_str.include?("/")
        add.call(base.gsub("/", "\\/")) if base.include?("/")

        pct = URI.encode_uri_component(base)
        add.call(pct)
        add.call(pct.downcase)
        add.call(URI.encode_uri_component(pct))
        pct_all = rfc3986_percent_encode_all(base)
        add.call(pct_all)
        add.call(pct_all.downcase)
      rescue StandardError
        nil
      end

      secrets.each do |item|
        next unless item.is_a?(String) && !item.empty?

        clean = safe_utf8(item)
        expand_one.call(clean)
        stripped = clean.strip
        expand_one.call(stripped) if stripped != clean
      end

      variants.keys.sort_by { |s| -s.length }
    end

    def credential_body_char?(ch)
      code = ch.ord
      return false if code <= 0x20 || code >= 0x7F

      !CREDENTIAL_DELIMITERS.key?(ch)
    end

    def auth_token_char?(ch)
      code = ch.ord
      return false if code <= 0x20 || code >= 0x7F

      !AUTH_TOKEN_DELIMITERS.key?(ch)
    end

    def match_prefix_at(chars, offset)
      CREDENTIAL_PREFIXES.each do |prefix|
        return prefix if starts_with_ascii_ci?(chars, offset, prefix)
      end
      nil
    end

    def redacted_placeholder_token?(token)
      token == REDACTED || token == "#{REDACTED}."
    end

    def auth_prose_word?(token)
      return false unless token.ascii_only? && token.match?(/\A[A-Za-z]+\z/)

      lower = token.downcase
      return false unless AUTH_PROSE_STOPWORDS.key?(lower)

      token == lower || token == token.upcase || token == lower.capitalize
    end

    def looks_like_bearer_token?(token)
      return false if token.length < 4 || redacted_placeholder_token?(token) || auth_prose_word?(token)
      return true if token.length >= 6

      token.each_char.any? { |ch| !ascii_lower?(ch) }
    end

    def basic_token_char?(ch)
      ascii_upper?(ch) || ascii_lower?(ch) || ascii_digit?(ch) ||
        ch == "+" || ch == "/" || ch == "=" || ch == ":" || ch == "-" || ch == "_"
    end

    def looks_like_basic_token?(token)
      return false if token.length < 4 || redacted_placeholder_token?(token) || auth_prose_word?(token)

      has_upper = false
      has_lower = false
      has_special = false
      token.each_char do |ch|
        if ascii_upper?(ch)
          has_upper = true
        elsif ascii_lower?(ch)
          has_lower = true
        elsif ascii_digit?(ch) || ch == "+" || ch == "/" || ch == "=" || ch == ":" || ch == "-" || ch == "_"
          has_special = true
        else
          return false
        end
      end
      return true if token.length >= 8

      (has_upper && has_lower) || has_special
    end

    def match_auth_scheme_at(chars, offset)
      return [:hmac, 11] if starts_with_ascii_ci?(chars, offset, "hmac-sha256")
      return [:bearer, 6] if starts_with_ascii_ci?(chars, offset, "bearer")
      return [:basic, 5] if starts_with_ascii_ci?(chars, offset, "basic")
      return [:token, 5] if starts_with_ascii_ci?(chars, offset, "token")

      nil
    end

    def adjacent_auth_scheme?(chars, pos, len)
      matched = match_auth_scheme_at(chars, pos)
      return false unless matched

      after = pos + matched[1]
      return true if after >= len

      ch = chars[after]
      AUTH_SEPARATORS.key?(ch) || ch == ":" || !auth_token_char?(ch)
    end

    def starts_with_redacted?(chars, pos)
      return false if pos + REDACTED.length > chars.length

      k = 0
      while k < REDACTED.length
        return false if chars[pos + k].ord != REDACTED.getbyte(k)

        k += 1
      end
      true
    end

    def collect_auth_scheme_spans(view, out_spans)
      chars = view.chars
      os = view.orig_starts
      oe = view.orig_ends
      len = chars.length
      i = 0

      # Watermark cache over maximal contiguous token runs to guarantee O(N)
      # even on adversarial inputs such as ("Basic+foo+" * N) + "!".
      cached_run_start = -1
      cached_run_end = -1
      cached_core_end = -1
      cached_basic_last_bad = -2
      cached_basic_checked_from = -1

      while i < len
        if i > 0 && (ascii_alnum?(chars[i - 1]) || chars[i - 1] == "_")
          i += 1
          next
        end

        matched = match_auth_scheme_at(chars, i)
        unless matched
          i += 1
          next
        end
        scheme, scheme_len = matched

        ws_start = i + scheme_len
        ws_end = ws_start
        ws_end += 1 while ws_end < len && AUTH_SEPARATORS.key?(chars[ws_end])
        if ws_end < len && chars[ws_end] == ":"
          ws_end += 1
          ws_end += 1 while ws_end < len && AUTH_SEPARATORS.key?(chars[ws_end])
        end

        if ws_end == ws_start || ws_end >= len
          i = ws_end > i + 1 ? ws_end : i + 1
          next
        end

        quote_char = nil
        tok_start = ws_end
        if chars[tok_start] == '"' || chars[tok_start] == "'"
          quote_char = chars[tok_start]
          tok_start += 1
          if tok_start >= len
            i = ws_end + 1
            next
          end
        end

        # Never consume an adjacent auth-scheme keyword (e.g. "Bearer Bearer <jwt>",
        # "Basic Basic <b64>", "Token Token <tok>", "HMAC-SHA256:HMAC-SHA256:<key:sig>") as the token.
        if adjacent_auth_scheme?(chars, tok_start, len)
          i = tok_start
          next
        end

        if quote_char.nil? && cached_run_start <= tok_start && tok_start < cached_run_end
          tok_end = cached_run_end
          core_end = cached_core_end
        else
          tok_end = tok_start
          while tok_end < len
            break if !quote_char.nil? && chars[tok_end] == quote_char

            if starts_with_redacted?(chars, tok_end)
              tok_end += REDACTED.length
            elsif auth_token_char?(chars[tok_end])
              tok_end += 1
            elsif chars[tok_end] == "\\" && tok_end + 1 < len && chars[tok_end + 1] == "/"
              tok_end += 2
            else
              break
            end
          end

          core_end = tok_end
          if quote_char.nil?
            while core_end > tok_start && chars[core_end - 1] == "." &&
                  (core_end == len || ascii_space?(chars[core_end]))
              core_end -= 1
            end

            cached_run_start = tok_start
            cached_run_end = tok_end
            cached_core_end = core_end
            cached_basic_last_bad = -2
            cached_basic_checked_from = core_end
          end
        end

        if core_end > tok_start
          # Preserve explicit RFC 9110 auth challenge parameters like Basic realm="Paymos"
          # without ever skipping Base64-padded credentials (e.g. {"Authorization":"Basic dXNlcg=="}).
          is_challenge_param =
            quote_char.nil? &&
            core_end > tok_start + 1 &&
            (core_end - 1 - tok_start) <= MAX_CHALLENGE_PARAM_LEN &&
            chars[core_end - 1] == "=" &&
            tok_end < len &&
            (chars[tok_end] == '"' || chars[tok_end] == "'") &&
            CHALLENGE_PARAM_NAMES.key?(chars[tok_start...(core_end - 1)].join.downcase)

          if is_challenge_param
            i = tok_end + 1
            next
          end

          should_redact = false
          if scheme == :basic
            if quote_char.nil?
              if cached_basic_last_bad == -2
                found_bad = -1
                idx = core_end - 1
                while idx >= tok_start
                  unless basic_token_char?(chars[idx])
                    found_bad = idx
                    break
                  end
                  idx -= 1
                end
                cached_basic_last_bad = found_bad
                cached_basic_checked_from = found_bad == -1 ? tok_start : found_bad
              elsif cached_basic_last_bad == -1 && tok_start < cached_basic_checked_from
                idx = cached_basic_checked_from - 1
                while idx >= tok_start
                  unless basic_token_char?(chars[idx])
                    cached_basic_last_bad = idx
                    break
                  end
                  idx -= 1
                end
                cached_basic_checked_from = tok_start
              end

              if cached_basic_last_bad >= tok_start
                i = ws_end > i + 1 ? ws_end : i + 1
                next
              end
            end

            token = chars[tok_start...core_end].join
            should_redact = looks_like_basic_token?(token)
          elsif scheme == :hmac
            token = chars[tok_start...core_end].join
            should_redact =
              !redacted_placeholder_token?(token) &&
              !auth_prose_word?(token) &&
              (token.include?(":") || token.length >= 6)
          else
            # :bearer and :token
            token = chars[tok_start...core_end].join
            should_redact = looks_like_bearer_token?(token)
          end

          if should_redact
            out_spans << [os[tok_start], oe[core_end - 1]]
            i = !quote_char.nil? && tok_end < len && chars[tok_end] == quote_char ? tok_end + 1 : tok_end
            next
          end
        end

        i = ws_end > i + 1 ? ws_end : i + 1
      end
    end

    # Scan unbounded case-insensitive v1=<16+ hex>, v1="<16+ hex>", "v1":"<16+ hex>" in O(N) time.
    def collect_v1_hex_spans(view, out_spans)
      chars = view.chars
      os = view.orig_starts
      oe = view.orig_ends
      len = chars.length
      return if len < 19

      i = 0
      while i <= len - 3
        c0 = chars[i]
        if (c0 != "v" && c0 != "V") || chars[i + 1] != "1"
          i += 1
          next
        end
        if i > 0 && ascii_alnum?(chars[i - 1])
          i += 2
          next
        end

        p_idx = i + 2
        # Allow closing quote on quoted JSON/key form ("v1":"<hex>" or 'v1':'<hex>')
        if i > 0 && (chars[i - 1] == '"' || chars[i - 1] == "'") && p_idx < len && chars[p_idx] == chars[i - 1]
          p_idx += 1
        end
        p_idx += 1 while p_idx < len && V1_WHITESPACE.key?(chars[p_idx])

        if p_idx >= len || (chars[p_idx] != "=" && chars[p_idx] != ":")
          i += 2
          next
        end
        p_idx += 1
        p_idx += 1 while p_idx < len && V1_WHITESPACE.key?(chars[p_idx])

        quote_char = nil
        if p_idx < len && (chars[p_idx] == '"' || chars[p_idx] == "'")
          quote_char = chars[p_idx]
          p_idx += 1
        end

        hex_start = p_idx
        p_idx += 1 while p_idx < len && hex_code?(chars[p_idx].ord)
        hex_len = p_idx - hex_start

        right_ok =
          if quote_char
            p_idx == len || chars[p_idx] == quote_char
          else
            p_idx == len || !ascii_alnum?(chars[p_idx])
          end

        if hex_len >= 16 && right_ok
          out_spans << [os[hex_start], oe[p_idx - 1]]
          i = quote_char && p_idx < len ? p_idx + 1 : p_idx
        else
          i = p_idx > i + 2 ? p_idx : i + 2
        end
      end
    end

    # Scan Paymos credential prefixes including underscore-preceded secrets and #!@$%~ in O(N) time.
    def collect_credential_prefix_spans(view, out_spans)
      chars = view.chars
      os = view.orig_starts
      oe = view.orig_ends
      len = chars.length
      return if len < 5

      i = 0
      while i < len
        # Note: underscore '_' is NOT alnum, so _sk_live_... and my_whsec_... ARE caught.
        if i > 0 && ascii_alnum?(chars[i - 1])
          i += 1
          next
        end

        matched_prefix = match_prefix_at(chars, i)
        unless matched_prefix
          i += 1
          next
        end

        body_start = i + matched_prefix.length
        body_end = body_start
        while body_end < len
          ch = chars[body_end]
          if ch == "%"
            if valid_percent_at?(chars, body_end)
              byte_val = (hex_value(chars[body_end + 1]) << 4) | hex_value(chars[body_end + 2])
              break if byte_val <= 0x20 || byte_val == 0x7F ||
                       (byte_val < 0x80 && CREDENTIAL_DELIMITERS.key?(byte_val.chr))
            end

            body_end += 1
          elsif credential_body_char?(ch)
            body_end += 1
          elsif ch == "\\" && body_end + 1 < len && chars[body_end + 1] == "/"
            body_end += 2
          else
            break
          end
        end

        core_end = body_end
        if core_end > body_start &&
           chars[core_end - 1] == "." &&
           (core_end == len || ascii_space?(chars[core_end]))
          core_end -= 1
        end

        # Preserve pure-asterisk masked placeholders (e.g. "pk_test_****" or "pk_live_*").
        stars_start = core_end
        stars_start -= 1 while stars_start > body_start && chars[stars_start - 1] == "*"
        if stars_start == body_start
          i = body_end > body_start ? body_end : body_start
          next
        end

        out_spans << [os[i], oe[core_end - 1]]
        i = body_end
      end
    end

    def collect_explicit_secret_spans(view, expanded_secrets, out_spans)
      return if expanded_secrets.empty?

      text = view.text
      os = view.orig_starts
      oe = view.orig_ends
      t_len = view.chars.length

      expanded_secrets.each do |variant|
        v_len = variant.length
        next if v_len == 0 || v_len > t_len

        pos = 0
        while pos <= t_len - v_len
          idx = text.index(variant, pos)
          break unless idx

          out_spans << [os[idx], oe[idx + v_len - 1]]
          pos = idx + v_len
        end
      end
    end

    def merge_spans(spans, text_len)
      valid = spans.select { |s, e| s >= 0 && s < e && e <= text_len }
      return valid if valid.length <= 1

      valid.sort_by! { |s, e| [s, e] }
      merged = [valid[0]]
      valid[1..].each do |start_idx, end_idx|
        last_start, last_end = merged[-1]
        if start_idx <= last_end
          merged[-1] = [last_start, end_idx] if end_idx > last_end
        else
          merged << [start_idx, end_idx]
        end
      end
      merged
    end

    def apply_spans(chars, spans)
      merged = merge_spans(spans, chars.length)
      return chars.join if merged.empty?

      parts = []
      cursor = 0
      merged.each do |start_idx, end_idx|
        parts << chars[cursor...start_idx].join if start_idx > cursor
        parts << REDACTED
        cursor = end_idx
      end
      parts << chars[cursor..].join if cursor < chars.length
      parts.join
    end

    def collect_all_spans_across_views(views, expanded_secrets)
      spans = []
      views.each do |view|
        collect_explicit_secret_spans(view, expanded_secrets, spans)
        collect_auth_scheme_spans(view, spans)
        collect_v1_hex_spans(view, spans)
        collect_credential_prefix_spans(view, spans)
      end
      spans
    end

    def redact_secrets(text, secrets: [])
      return "" unless text.is_a?(String) && !text.empty?

      clean = safe_utf8(text)
      expanded = expand_explicit_secrets(secrets)
      views, exceeded_depth = build_mapped_views(clean)
      return REDACTED if exceeded_depth

      spans = collect_all_spans_across_views(views, expanded)
      result = spans.empty? ? clean : apply_spans(views[0].chars, spans)

      # Fail-closed post-check against second-order splice evasion.
      check_views, check_exceeded = build_mapped_views(result)
      return REDACTED if check_exceeded

      residual = collect_all_spans_across_views(check_views, expanded)
      return REDACTED unless residual.empty?

      result
    end

    def sanitize_for_display(text, secrets: [])
      scrub_control_chars(redact_secrets(text, secrets: secrets)).strip
    end

    def redact_and_truncate(text, max_len, secrets: [], ellipsis: "...")
      unless max_len.is_a?(Integer) && max_len >= 0
        raise ArgumentError, "max_len must be a non-negative integer."
      end
      raise TypeError, "ellipsis must be a String." unless ellipsis.is_a?(String)
      return "" if max_len == 0 || !text.is_a?(String) || text.empty?

      sanitized = sanitize_for_display(text, secrets: secrets)
      return sanitized if sanitized.length <= max_len

      eff_ellipsis = ellipsis.length <= max_len ? ellipsis : ""
      cut = max_len - eff_ellipsis.length

      # Never cut through any [REDACTED] placeholder.
      marker_len = REDACTED.length
      search_pos = 0
      loop do
        found = sanitized.index(REDACTED, search_pos)
        break if found.nil? || found >= cut

        if found < cut && cut < found + marker_len
          cut = found
          break
        end
        search_pos = found + marker_len
      end

      unless eff_ellipsis.empty?
        cut -= 1 while cut > 0 && sanitized[cut - 1] == " "
      end

      "#{sanitized[0, cut]}#{eff_ellipsis}"
    end
  end
end
