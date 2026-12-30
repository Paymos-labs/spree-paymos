# frozen_string_literal: true

require "bigdecimal"
require "json"
require_relative "catalog"
require_relative "errors"
require_relative "problem_details"
require_relative "redactor"
require_relative "webhook"

module SpreePaymos
  # Canonical Paymos webhook state machine and anti-confusion binding processor
  # for Spree Commerce 5 payments and refunds.
  module WebhookProcessor
    MAX_PROCESSED_EVENT_IDS = 50

    EXPECTED_STATUS_BY_EVENT = {
      "invoice.paid" => %w[paid].freeze,
      "invoice.paid_over" => %w[paid_over].freeze,
      "invoice.expired" => %w[expired].freeze,
      "invoice.cancelled" => %w[cancelled].freeze,
      "invoice.underpaid" => %w[underpaid].freeze,
      "withdrawal.completed" => %w[completed].freeze,
      "withdrawal.failed" => %w[failed].freeze,
      "withdrawal.cancelled" => %w[cancelled].freeze,
      "withdrawal.completion_rewound" => %w[signed].freeze
    }.freeze

    TERMINAL_PAYMENT_STATES = %w[completed void invalid].freeze
    TERMINAL_REFUND_STATES = %w[completed failed cancelled].freeze
    LOCAL_SPREE_INVOICE_ORDER_ID_RE = /\A(?:R[0-9][0-9A-Za-z_-]*|spree-[0-9A-Za-z_-]+)\z/
    LOCAL_SPREE_REFUND_PREFIX = "spree-refund-"
    IGNORED_FOREIGN_ACTIONS = %w[ignored_foreign_invoice ignored_foreign_refund observed_external_refund].freeze
    ENVIRONMENT_FAILURE_REASONS = %w[
      environment_mismatch
      unconfigured_environment
      invalid_api_key_environment
      invalid_expected_is_test
      invalid_metadata_is_test
    ].freeze

    module_function

    def strict_bool?(value)
      value.is_a?(TrueClass) || value.is_a?(FalseClass)
    end

    def extract_invoice_identifiers(data)
      raw_invoice_id = data["invoice_id"]
      invoice_id = raw_invoice_id.is_a?(String) && !raw_invoice_id.strip.empty? ? raw_invoice_id.strip : nil

      external_order_id = nil
      order_obj = data["order"]
      if order_obj.is_a?(Hash)
        raw_ext = order_obj["external_id"]
        external_order_id = raw_ext.strip if raw_ext.is_a?(String) && !raw_ext.strip.empty?
      end
      if external_order_id.nil?
        raw_top_ext = data["external_order_id"]
        external_order_id = raw_top_ext.strip if raw_top_ext.is_a?(String) && !raw_top_ext.strip.empty?
      end

      [invoice_id, external_order_id]
    end

    def refund_withdrawal_event?(data)
      raw_inv = data["invoice_id"]
      data["type"] == "refund" || (raw_inv.is_a?(String) && !raw_inv.strip.empty?)
    end

    def configured_env_is_test(api_key)
      return nil unless api_key.is_a?(String) && !api_key.strip.empty?

      Redactor.classify_api_key(api_key.strip).environment == :sandbox
    rescue ArgumentError
      nil
    end

    def read_metadata(record)
      if record.respond_to?(:paymos_metadata) && record.paymos_metadata.is_a?(Hash)
        record.paymos_metadata.dup
      elsif record.is_a?(Hash)
        (record[:paymos_metadata] || record["paymos_metadata"] || {}).dup
      else
        {}
      end
    end

    def write_metadata(record, meta)
      if record.respond_to?(:paymos_metadata=)
        record.paymos_metadata = meta
      elsif record.is_a?(Hash)
        record[:paymos_metadata] = meta
      end
    end

    def processed_event?(meta, event_id)
      seen = meta["processed_event_ids"]
      seen.is_a?(Array) && seen.include?(event_id)
    end

    def record_processed_event(meta, event_id)
      seen = meta["processed_event_ids"]
      entries = seen.is_a?(Array) ? seen.select { |item| item.is_a?(String) } : []
      entries << event_id unless entries.include?(event_id)
      entries = entries.last(MAX_PROCESSED_EVENT_IDS) if entries.length > MAX_PROCESSED_EVENT_IDS
      meta["processed_event_ids"] = entries
      meta["last_event_id"] = event_id
    end

    def verify_common_bindings(record, event_type, data, project_id:, api_key:, expected_is_test: nil)
      raw_project_id = data["project_id"]
      configured_project_id = project_id.is_a?(String) ? project_id.strip : ""
      if raw_project_id.nil?
        return "project_mismatch" unless configured_project_id.empty?
      else
        return "invalid_project_id" unless raw_project_id.is_a?(String) && !raw_project_id.strip.empty?

        if !configured_project_id.empty? && raw_project_id.strip != configured_project_id
          return "project_mismatch"
        end
      end

      expected_statuses = EXPECTED_STATUS_BY_EVENT[event_type]
      if !expected_statuses.nil? && data.key?("status") && !data["status"].nil?
        raw_status = data["status"]
        return "status_mismatch" unless raw_status.is_a?(String) && expected_statuses.include?(raw_status)
      end

      return "missing_is_test" unless data.key?("is_test") && !data["is_test"].nil?

      webhook_is_test = data["is_test"]
      return "invalid_is_test" unless strict_bool?(webhook_is_test)

      meta = read_metadata(record)
      expected_test_flags = []

      if meta.key?("is_test") && !meta["is_test"].nil?
        return "invalid_metadata_is_test" unless strict_bool?(meta["is_test"])

        expected_test_flags << meta["is_test"]
      end

      unless expected_is_test.nil?
        return "invalid_expected_is_test" unless strict_bool?(expected_is_test)

        expected_test_flags << expected_is_test
      end

      if !api_key.nil? && !(api_key.is_a?(String) && api_key.strip.empty?)
        cfg_is_test = configured_env_is_test(api_key)
        return "invalid_api_key_environment" if cfg_is_test.nil?

        expected_test_flags << cfg_is_test
      end

      return "unconfigured_environment" if expected_test_flags.empty?
      return "environment_mismatch" if expected_test_flags.uniq.length > 1
      return "environment_mismatch" if webhook_is_test != expected_test_flags.first

      nil
    end

    def verify_payment_bindings(
      payment,
      event_type,
      data,
      project_id:,
      api_key:,
      expected_is_test: nil,
      check_amount_and_currency: false
    )
      common_err = verify_common_bindings(
        payment,
        event_type,
        data,
        project_id: project_id,
        api_key: api_key,
        expected_is_test: expected_is_test
      )
      return common_err unless common_err.nil?

      meta = read_metadata(payment)
      invoice_id, ext_id = extract_invoice_identifiers(data)
      stored_inv = meta["invoice_id"] || (payment.respond_to?(:response_code) ? payment.response_code : nil)
      stored_ext = meta["external_order_id"]

      return "invoice_id_mismatch" if invoice_id && stored_inv && !stored_inv.empty? && stored_inv != invoice_id
      return "external_order_id_mismatch" if ext_id && stored_ext && !stored_ext.empty? && stored_ext != ext_id

      if check_amount_and_currency && data["order"].is_a?(Hash)
        order_data = data["order"]
        raw_curr = order_data["currency"]
        unless raw_curr.nil?
          return "invalid_currency" unless raw_curr.is_a?(String) && !raw_curr.strip.empty?

          webhook_curr = raw_curr.strip.upcase
          stored_curr = meta["currency"] || (payment.respond_to?(:currency) ? payment.currency : nil)
          if stored_curr.is_a?(String) && !stored_curr.strip.empty? && webhook_curr != stored_curr.strip.upcase
            return "currency_mismatch"
          end
        end

        raw_amt = order_data["amount"]
        unless raw_amt.nil?
          payment_amt_raw = payment.respond_to?(:amount) ? payment.amount : meta["amount"]
          unless payment_amt_raw.nil?
            begin
              webhook_amt = BigDecimal(raw_amt.to_s)
              payment_amt = BigDecimal(payment_amt_raw.to_s)
            rescue ArgumentError
              return "invalid_amount"
            end
            return "amount_mismatch" if !webhook_amt.finite? || webhook_amt != payment_amt
          end
        end
      end

      nil
    end

    def verify_refund_bindings(refund, event_type, data, project_id:, api_key:, expected_is_test: nil)
      common_err = verify_common_bindings(
        refund,
        event_type,
        data,
        project_id: project_id,
        api_key: api_key,
        expected_is_test: expected_is_test
      )
      return common_err unless common_err.nil?

      meta = read_metadata(refund)
      wdr_id = data["withdrawal_id"].is_a?(String) && !data["withdrawal_id"].strip.empty? ? data["withdrawal_id"].strip : nil
      inv_id = data["invoice_id"].is_a?(String) && !data["invoice_id"].strip.empty? ? data["invoice_id"].strip : nil
      ext_id = data["external_order_id"].is_a?(String) && !data["external_order_id"].strip.empty? ? data["external_order_id"].strip : nil

      stored_wdr = meta["withdrawal_id"] || (refund.respond_to?(:transaction_id) ? refund.transaction_id : nil)
      stored_inv = meta["invoice_id"]
      stored_ext = meta["external_order_id"]

      return "withdrawal_id_mismatch" if wdr_id && stored_wdr && !stored_wdr.empty? && stored_wdr != wdr_id
      return "invoice_id_mismatch" if inv_id && stored_inv && !stored_inv.empty? && stored_inv != inv_id
      return "external_order_id_mismatch" if ext_id && stored_ext && !stored_ext.empty? && stored_ext != ext_id

      nil
    end

    def payment_state(payment)
      return payment.state.to_s if payment.respond_to?(:state) && !payment.state.nil?
      return payment[:state].to_s if payment.is_a?(Hash) && !payment[:state].nil?

      ""
    end

    def refund_state(refund)
      return refund.state.to_s.strip.downcase if refund.respond_to?(:state) && !refund.state.nil?
      return refund[:state].to_s.strip.downcase if refund.is_a?(Hash) && !refund[:state].nil?

      ""
    end

    def foreign_project?(data, project_id)
      configured_project_id = project_id.is_a?(String) ? project_id.strip : ""
      return false if configured_project_id.empty?

      raw_project_id = data["project_id"]
      raw_project_id.is_a?(String) && !raw_project_id.strip.empty? && raw_project_id.strip != configured_project_id
    end

    def foreign_invoice_event?(data, ext_id, project_id:)
      return true if foreign_project?(data, project_id)
      return false if ext_id.nil? || ext_id.empty?

      !LOCAL_SPREE_INVOICE_ORDER_ID_RE.match?(ext_id)
    end

    def classify_missing_refund(data, ext_id, project_id:)
      return "ignored_foreign_refund" if foreign_project?(data, project_id)

      mode = data["mode"].is_a?(String) ? data["mode"].strip.downcase : ""
      return "observed_external_refund" if mode == "overpayment"

      if !ext_id.nil? && ext_id.start_with?(LOCAL_SPREE_REFUND_PREFIX)
        return "refund_not_found"
      end

      configured_project_id = project_id.is_a?(String) ? project_id.strip : ""
      raw_project_id = data["project_id"]
      same_project = !configured_project_id.empty? &&
                     raw_project_id.is_a?(String) &&
                     raw_project_id.strip == configured_project_id
      same_project ? "observed_external_refund" : "ignored_foreign_refund"
    end

    def persist_record(record)
      record.save! if record.respond_to?(:save!)
    end

    def check_configured_environment(data, api_key:, expected_is_test: nil)
      return [false, "missing_is_test"] unless data.key?("is_test") && !data["is_test"].nil?

      webhook_is_test = data["is_test"]
      return [false, "invalid_is_test"] unless strict_bool?(webhook_is_test)

      cfg_flags = []
      unless expected_is_test.nil?
        return [false, "invalid_expected_is_test"] unless strict_bool?(expected_is_test)

        cfg_flags << expected_is_test
      end

      if !api_key.nil? && !(api_key.is_a?(String) && api_key.strip.empty?)
        cfg_is_test = configured_env_is_test(api_key)
        return [false, "invalid_api_key_environment"] if cfg_is_test.nil?

        cfg_flags << cfg_is_test
      end

      return [false, "environment_mismatch"] if cfg_flags.uniq.length > 1
      unless cfg_flags.empty?
        return [false, "environment_mismatch"] if webhook_is_test != cfg_flags.first

        return [true, nil]
      end

      [false, nil]
    end

    # Apply a cryptographically verified canonical Paymos webhook event to Spree payment/refund models.
    def process(
      event_payload,
      project_id: nil,
      api_key: nil,
      expected_is_test: nil,
      payment_finder: nil,
      refund_finder: nil,
      on_event: nil
    )
      event_id = event_payload["event_id"].to_s
      event_type = event_payload["event_type"].to_s
      data = event_payload["data"].is_a?(Hash) ? event_payload["data"] : {}

      cfg_env_verified, cfg_env_err = check_configured_environment(
        data,
        api_key: api_key,
        expected_is_test: expected_is_test
      )
      unless cfg_env_err.nil?
        return {
          "handled" => false,
          "action" => "binding_mismatch",
          "reason" => cfg_env_err,
          "event_type" => event_type
        }
      end

      result =
        case event_type
        when "invoice.paid", "invoice.paid_over"
          handle_invoice_settled(
            event_id, event_type, data,
            project_id: project_id, api_key: api_key, expected_is_test: expected_is_test, payment_finder: payment_finder
          )
        when "invoice.expired", "invoice.underpaid"
          handle_invoice_failed(
            event_id, event_type, data,
            project_id: project_id, api_key: api_key, expected_is_test: expected_is_test, payment_finder: payment_finder
          )
        when "invoice.cancelled"
          handle_invoice_cancelled(
            event_id, event_type, data,
            project_id: project_id, api_key: api_key, expected_is_test: expected_is_test, payment_finder: payment_finder
          )
        when "invoice.paid_late"
          handle_invoice_paid_late(
            event_id, event_type, data,
            project_id: project_id, api_key: api_key, expected_is_test: expected_is_test, payment_finder: payment_finder
          )
        when "invoice.awaiting_payment", "invoice.confirming", "invoice.underpaid_waiting"
          { "handled" => true, "action" => "invoice_in_progress", "event_type" => event_type }
        when "withdrawal.completed", "withdrawal.failed", "withdrawal.cancelled", "withdrawal.completion_rewound"
          handle_withdrawal_terminal(
            event_id, event_type, data,
            project_id: project_id, api_key: api_key, expected_is_test: expected_is_test, refund_finder: refund_finder
          )
        else
          { "handled" => true, "action" => "acknowledged", "event_type" => event_type }
        end

      record_env_verified = result.delete("env_verified") == true
      env_verified = cfg_env_verified || record_env_verified
      not_found = result["action"] == "payment_not_found" || result["action"] == "refund_not_found"
      ignored_foreign = IGNORED_FOREIGN_ACTIONS.include?(result["action"])

      if !env_verified && !not_found && !ignored_foreign && result["action"] != "binding_mismatch"
        result = {
          "handled" => false,
          "action" => "binding_mismatch",
          "reason" => "unconfigured_environment",
          "event_type" => event_type
        }
      end

      blocked_env = !env_verified || (
        result["action"] == "binding_mismatch" && (
          ENVIRONMENT_FAILURE_REASONS.include?(result["reason"]) ||
          result["reason"] == "missing_is_test" ||
          result["reason"] == "invalid_is_test"
        )
      )
      if !blocked_env && !not_found && !ignored_foreign && on_event.respond_to?(:call)
        custom = on_event.call(event_payload, result)
        result = custom if custom.is_a?(Hash)
      end

      result
    end

    def handle_invoice_settled(event_id, event_type, data, project_id:, api_key:, expected_is_test: nil, payment_finder:)
      return { "handled" => true, "action" => "acknowledged", "event_type" => event_type } if payment_finder.nil?

      invoice_id, ext_id = extract_invoice_identifiers(data)
      payment = payment_finder.call(invoice_id, ext_id)
      if payment.nil?
        if foreign_invoice_event?(data, ext_id, project_id: project_id)
          return { "handled" => true, "action" => "ignored_foreign_invoice", "event_type" => event_type }
        end

        return { "handled" => false, "action" => "payment_not_found", "event_type" => event_type }
      end

      mismatch = verify_payment_bindings(
        payment, event_type, data,
        project_id: project_id, api_key: api_key, expected_is_test: expected_is_test, check_amount_and_currency: true
      )
      unless mismatch.nil?
        return { "handled" => false, "action" => "binding_mismatch", "reason" => mismatch, "event_type" => event_type }
      end

      meta = read_metadata(payment)
      return { "handled" => true, "action" => "duplicate_event", "event_type" => event_type, "env_verified" => true } if processed_event?(meta, event_id)

      state = payment_state(payment)

      # Never invoke payment.complete! or overwrite meta["status"] on terminal non-completed states
      # (void/failed/invalid raise StateMachines::InvalidTransition in Spree 5 or would reopen dead payments).
      if state == "void"
        meta["settled_after_void"] = true
        meta["settled_after_terminal"] = true
        record_processed_event(meta, event_id)
        write_metadata(payment, meta)
        persist_record(payment)
        return { "handled" => true, "action" => "ignored_void_payment", "event_type" => event_type, "env_verified" => true }
      end

      if state == "failed" || state == "invalid"
        meta["settled_after_terminal"] = true
        record_processed_event(meta, event_id)
        write_metadata(payment, meta)
        persist_record(payment)
        return { "handled" => true, "action" => "ignored_terminal_payment", "event_type" => event_type, "env_verified" => true }
      end

      meta["status"] = event_type == "invoice.paid_over" ? "paid_over" : "paid"
      meta["invoice_id"] = invoice_id if invoice_id && (meta["invoice_id"].nil? || meta["invoice_id"].empty?)
      if data["payment"].is_a?(Hash)
        meta["network"] = data["payment"]["network"] if data["payment"]["network"].is_a?(String)
        meta["paid_currency"] = data["payment"]["currency"] if data["payment"]["currency"].is_a?(String)
      end
      record_processed_event(meta, event_id)
      write_metadata(payment, meta)

      if state == "completed"
        persist_record(payment)
        return { "handled" => true, "action" => "already_completed", "event_type" => event_type, "env_verified" => true }
      end

      if payment.respond_to?(:complete!)
        payment.complete!
      elsif payment.respond_to?(:state=)
        payment.state = "completed"
        persist_record(payment)
      elsif payment.is_a?(Hash)
        payment[:state] = "completed"
      end

      { "handled" => true, "action" => "payment_completed", "event_type" => event_type, "env_verified" => true }
    end

    def handle_invoice_failed(event_id, event_type, data, project_id:, api_key:, expected_is_test: nil, payment_finder:)
      return { "handled" => true, "action" => "acknowledged", "event_type" => event_type } if payment_finder.nil?

      invoice_id, ext_id = extract_invoice_identifiers(data)
      payment = payment_finder.call(invoice_id, ext_id)
      if payment.nil?
        if foreign_invoice_event?(data, ext_id, project_id: project_id)
          return { "handled" => true, "action" => "ignored_foreign_invoice", "event_type" => event_type }
        end

        return { "handled" => false, "action" => "payment_not_found", "event_type" => event_type }
      end

      mismatch = verify_payment_bindings(
        payment, event_type, data,
        project_id: project_id, api_key: api_key, expected_is_test: expected_is_test
      )
      unless mismatch.nil?
        return { "handled" => false, "action" => "binding_mismatch", "reason" => mismatch, "event_type" => event_type }
      end

      meta = read_metadata(payment)
      return { "handled" => true, "action" => "duplicate_event", "event_type" => event_type, "env_verified" => true } if processed_event?(meta, event_id)

      state = payment_state(payment)
      if TERMINAL_PAYMENT_STATES.include?(state)
        return { "handled" => true, "action" => "ignored_terminal_payment", "event_type" => event_type, "env_verified" => true }
      end

      if state == "failed"
        return { "handled" => true, "action" => "already_failed", "event_type" => event_type, "env_verified" => true }
      end

      target_status = event_type == "invoice.underpaid" ? "underpaid" : "expired"
      meta["status"] = target_status
      record_processed_event(meta, event_id)
      write_metadata(payment, meta)

      if payment.respond_to?(:failure!)
        payment.failure!
      elsif payment.respond_to?(:state=)
        payment.state = "failed"
        persist_record(payment)
      elsif payment.is_a?(Hash)
        payment[:state] = "failed"
      end

      action = target_status == "underpaid" ? "payment_underpaid" : "payment_expired"
      { "handled" => true, "action" => action, "event_type" => event_type, "env_verified" => true }
    end

    def handle_invoice_cancelled(event_id, event_type, data, project_id:, api_key:, expected_is_test: nil, payment_finder:)
      return { "handled" => true, "action" => "acknowledged", "event_type" => event_type } if payment_finder.nil?

      invoice_id, ext_id = extract_invoice_identifiers(data)
      payment = payment_finder.call(invoice_id, ext_id)
      if payment.nil?
        if foreign_invoice_event?(data, ext_id, project_id: project_id)
          return { "handled" => true, "action" => "ignored_foreign_invoice", "event_type" => event_type }
        end

        return { "handled" => false, "action" => "payment_not_found", "event_type" => event_type }
      end

      mismatch = verify_payment_bindings(
        payment, event_type, data,
        project_id: project_id, api_key: api_key, expected_is_test: expected_is_test
      )
      unless mismatch.nil?
        return { "handled" => false, "action" => "binding_mismatch", "reason" => mismatch, "event_type" => event_type }
      end

      meta = read_metadata(payment)
      return { "handled" => true, "action" => "duplicate_event", "event_type" => event_type, "env_verified" => true } if processed_event?(meta, event_id)

      state = payment_state(payment)
      if TERMINAL_PAYMENT_STATES.include?(state)
        return { "handled" => true, "action" => "ignored_terminal_payment", "event_type" => event_type, "env_verified" => true }
      end

      if state == "failed"
        return { "handled" => true, "action" => "already_failed", "event_type" => event_type, "env_verified" => true }
      end

      meta["status"] = "cancelled"
      record_processed_event(meta, event_id)
      write_metadata(payment, meta)

      if payment.respond_to?(:void!)
        payment.void!
      elsif payment.respond_to?(:state=)
        payment.state = "void"
        persist_record(payment)
      elsif payment.is_a?(Hash)
        payment[:state] = "void"
      end

      { "handled" => true, "action" => "payment_voided", "event_type" => event_type, "env_verified" => true }
    end

    def handle_invoice_paid_late(event_id, event_type, data, project_id:, api_key:, expected_is_test: nil, payment_finder:)
      return { "handled" => true, "action" => "paid_late_noted", "event_type" => event_type } if payment_finder.nil?

      invoice_id, ext_id = extract_invoice_identifiers(data)
      payment = payment_finder.call(invoice_id, ext_id)
      if payment.nil?
        if foreign_invoice_event?(data, ext_id, project_id: project_id)
          return { "handled" => true, "action" => "ignored_foreign_invoice", "event_type" => event_type }
        end

        return { "handled" => false, "action" => "payment_not_found", "event_type" => event_type }
      end

      mismatch = verify_payment_bindings(
        payment, event_type, data,
        project_id: project_id, api_key: api_key, expected_is_test: expected_is_test
      )
      unless mismatch.nil?
        return { "handled" => false, "action" => "binding_mismatch", "reason" => mismatch, "event_type" => event_type }
      end

      meta = read_metadata(payment)
      return { "handled" => true, "action" => "duplicate_event", "event_type" => event_type, "env_verified" => true } if processed_event?(meta, event_id)

      # Additive observed late-payment fact ONLY: NEVER mutate payment.state automatically.
      raw_paid_late_at = data["paid_late_at"]
      meta["paid_late_at"] = raw_paid_late_at if raw_paid_late_at.is_a?(Integer) && raw_paid_late_at > 0
      meta["paid_late"] = true
      record_processed_event(meta, event_id)
      write_metadata(payment, meta)
      persist_record(payment)

      { "handled" => true, "action" => "paid_late_noted", "event_type" => event_type, "env_verified" => true }
    end

    def handle_withdrawal_terminal(event_id, event_type, data, project_id:, api_key:, expected_is_test: nil, refund_finder:)
      return { "handled" => true, "action" => "acknowledged", "event_type" => event_type } unless refund_withdrawal_event?(data)
      return { "handled" => true, "action" => "acknowledged", "event_type" => event_type } if refund_finder.nil?

      wdr_id = data["withdrawal_id"].is_a?(String) && !data["withdrawal_id"].strip.empty? ? data["withdrawal_id"].strip : nil
      inv_id = data["invoice_id"].is_a?(String) && !data["invoice_id"].strip.empty? ? data["invoice_id"].strip : nil
      ext_id = data["external_order_id"].is_a?(String) && !data["external_order_id"].strip.empty? ? data["external_order_id"].strip : nil

      refund = refund_finder.call(wdr_id, inv_id, ext_id)
      if refund.nil?
        missing_action = classify_missing_refund(data, ext_id, project_id: project_id)
        if missing_action == "refund_not_found"
          return { "handled" => false, "action" => "refund_not_found", "event_type" => event_type }
        end

        return { "handled" => true, "action" => missing_action, "event_type" => event_type }
      end

      mismatch = verify_refund_bindings(
        refund, event_type, data,
        project_id: project_id, api_key: api_key, expected_is_test: expected_is_test
      )
      unless mismatch.nil?
        return { "handled" => false, "action" => "binding_mismatch", "reason" => mismatch, "event_type" => event_type }
      end

      meta = read_metadata(refund)
      return { "handled" => true, "action" => "duplicate_event", "event_type" => event_type, "env_verified" => true } if processed_event?(meta, event_id)

      current_state = refund_state(refund)
      meta_status = meta["status"].is_a?(String) ? meta["status"].strip.downcase : ""
      if event_type != "withdrawal.completion_rewound" &&
         (TERMINAL_REFUND_STATES.include?(current_state) || TERMINAL_REFUND_STATES.include?(meta_status))
        record_processed_event(meta, event_id)
        write_metadata(refund, meta)
        persist_record(refund)
        return { "handled" => true, "action" => "ignored_terminal_refund", "event_type" => event_type, "env_verified" => true }
      end

      target_status = {
        "withdrawal.completed" => "completed",
        "withdrawal.failed" => "failed",
        "withdrawal.cancelled" => "cancelled",
        "withdrawal.completion_rewound" => "signed"
      }.fetch(event_type, "updated")

      meta["status"] = target_status
      meta["completion_rewound"] = true if event_type == "withdrawal.completion_rewound"
      meta["withdrawal_id"] = wdr_id if wdr_id
      record_processed_event(meta, event_id)
      write_metadata(refund, meta)
      if refund.respond_to?(:state=)
        refund.state = target_status
      elsif refund.is_a?(Hash)
        refund[:state] = target_status
      end
      persist_record(refund)

      { "handled" => true, "action" => "refund_#{target_status}", "event_type" => event_type, "env_verified" => true }
    end
  end

  # Rack 2 / Rack 3 compliant RFC 9457 webhook endpoint for Paymos deliveries.
  #
  # Mount directly in Rails/Spree routes (pass `api_key:` and `project_id:` for fail-closed environment/project isolation):
  #   mount SpreePaymos::WebhookRackApp.new(
  #     webhook_secret: -> { ENV["PAYMOS_WEBHOOK_SECRET"] },
  #     api_key: -> { ENV["PAYMOS_API_KEY"] },
  #     project_id: -> { ENV["PAYMOS_PROJECT_ID"] }
  #   ) => "/webhooks/paymos"
  #
  # Security guarantees:
  # - POST only -> 405 Method Not Allowed (RFC 9457 + allow: POST).
  # - Strict Content-Length parsing + bounded chunked read <= max_body_bytes (1 MiB)
  #   BEFORE buffering -> 413 Payload Too Large.
  # - RFC 9110 header validation rejecting alias headers and duplicate signature headers.
  # - Constant-time dual-secret X-Webhook-Signature verification BEFORE UTF-8/JSON parsing.
  # - Zero secret-presence / misconfiguration oracle: missing/invalid server secret
  #   and invalid/missing signature both return uniform 401 invalid_signature ProblemDetails.
  # - Fail-closed strict boolean `data["is_test"]` and active-environment isolation (`400`/`403`).
  class WebhookRackApp
    READ_CHUNK_BYTES = 8_192
    MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS = 18
    SERVER_MISCONFIG_REASONS = %w[invalid_secret invalid_tolerance invalid_timestamp].freeze

    def initialize(
      webhook_secret:,
      previous_webhook_secret: nil,
      tolerance_seconds: Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
      max_body_bytes: Catalog::DEFAULT_MAX_WEBHOOK_BODY_BYTES,
      project_id: nil,
      api_key: nil,
      expected_is_test: nil,
      require_known_event_type: true,
      payment_finder: nil,
      refund_finder: nil,
      on_event: nil,
      deduplicator: nil,
      logger: nil,
      clock: nil
    )
      # Eagerly validate all static (non-callable) configuration parameters at boot.
      unless max_body_bytes.is_a?(Integer) && max_body_bytes >= 64
        raise ConfigurationError, "max_body_bytes must be an integer >= 64."
      end

      static_secret = !webhook_secret.respond_to?(:call)
      static_prev = !previous_webhook_secret.respond_to?(:call)

      if static_secret && static_prev
        if Webhook.normalize_webhook_secrets(webhook_secret, previous_secret: previous_webhook_secret).nil?
          raise ConfigurationError,
                "webhook_secret and previous_webhook_secret must provide 1..#{Webhook::MAX_WEBHOOK_SECRETS} " \
                "valid whsec_* signing secrets."
        end
      elsif static_secret
        if Webhook.normalize_webhook_secrets(webhook_secret).nil?
          raise ConfigurationError, "webhook_secret must be a valid whsec_* signing secret or callable resolver."
        end
      elsif static_prev && !previous_webhook_secret.nil? && previous_webhook_secret != ""
        begin
          Redactor.validate_webhook_secret(previous_webhook_secret)
        rescue ArgumentError => e
          raise ConfigurationError, e.message
        end
      end

      unless tolerance_seconds.respond_to?(:call)
        unless tolerance_seconds.is_a?(Integer) &&
               tolerance_seconds >= Catalog::MIN_WEBHOOK_TOLERANCE_SECONDS &&
               tolerance_seconds <= Catalog::MAX_WEBHOOK_TOLERANCE_SECONDS
          raise ConfigurationError,
                "tolerance_seconds must be an integer between #{Catalog::MIN_WEBHOOK_TOLERANCE_SECONDS} " \
                "and #{Catalog::MAX_WEBHOOK_TOLERANCE_SECONDS}."
        end
      end

      static_env_flags = []
      if !expected_is_test.nil? && !expected_is_test.respond_to?(:call)
        unless WebhookProcessor.strict_bool?(expected_is_test)
          raise ConfigurationError, "expected_is_test must be a boolean (true or false) or callable resolver."
        end

        static_env_flags << expected_is_test
      end

      if !api_key.nil? && !api_key.respond_to?(:call) && !(api_key.is_a?(String) && api_key.strip.empty?)
        cfg_is_test = WebhookProcessor.configured_env_is_test(api_key)
        if cfg_is_test.nil?
          raise ConfigurationError, "api_key must be a valid pk_test_*, pk_live_*, rk_test_*, or rk_live_* key."
        end

        static_env_flags << cfg_is_test
      end

      if static_env_flags.uniq.length > 1
        raise ConfigurationError, "api_key and expected_is_test must agree on the same environment."
      end

      unless static_env_flags.empty?
        expected_env = static_env_flags.first ? :sandbox : :live
        if static_secret
          candidates = webhook_secret.is_a?(Array) ? webhook_secret : [webhook_secret]
          candidates.each do |candidate|
            Redactor.validate_webhook_secret_environment(candidate, expected_env)
          rescue ArgumentError => e
            raise ConfigurationError, e.message
          end
        end
        if static_prev && !previous_webhook_secret.nil? && previous_webhook_secret != ""
          begin
            Redactor.validate_webhook_secret_environment(previous_webhook_secret, expected_env)
          rescue ArgumentError => e
            raise ConfigurationError, e.message
          end
        end
      end

      @webhook_secret = webhook_secret
      @previous_webhook_secret = previous_webhook_secret
      @tolerance_seconds = tolerance_seconds
      @max_body_bytes = max_body_bytes
      @project_id = project_id
      @api_key = api_key
      @expected_is_test = expected_is_test
      @require_known_event_type = require_known_event_type == true
      @payment_finder = payment_finder
      @refund_finder = refund_finder
      @on_event = on_event
      @deduplicator = deduplicator || Webhook::EventDeduplicator.new
      @logger = logger
      @clock = clock || -> { Time.now.to_i }
    end

    def call(env)
      method = env["REQUEST_METHOD"].to_s.upcase
      if method != "POST"
        return problem_rack_response(
          status: 405,
          code: "method_not_allowed",
          detail: "Only POST requests are accepted on this webhook endpoint.",
          extra_headers: { "Allow" => "POST" }
        )
      end

      # Validate Content-Length strictly (spaces/tabs + ASCII digits only; rejects \r, \n, \x00).
      raw_cl = env["CONTENT_LENGTH"]
      if !raw_cl.nil? && !raw_cl.to_s.empty?
        cl_raw = raw_cl.to_s
        unless cl_raw.ascii_only? && cl_raw.match?(/\A[ \t]*[0-9]+[ \t]*\z/)
          return problem_rack_response(
            status: 400,
            code: "invalid_content_length",
            detail: "Malformed Content-Length header."
          )
        end

        cl_str = cl_raw.strip
        significant = cl_str.sub(/\A0+/, "")
        significant = "0" if significant.empty?
        if significant.length > MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS || significant.to_i > @max_body_bytes
          return problem_rack_response(
            status: 413,
            code: "payload_too_large",
            detail: "Webhook payload exceeds the maximum allowed size."
          )
        end
      end

      # Bounded streaming read of rack.input (never buffers more than max_body_bytes + 1).
      raw_body, body_err = read_bounded_body(env["rack.input"])
      if body_err == :payload_too_large
        return problem_rack_response(
          status: 413,
          code: "payload_too_large",
          detail: "Webhook payload exceeds the maximum allowed size."
        )
      elsif body_err == :invalid_body
        return problem_rack_response(
          status: 400,
          code: "invalid_payload",
          detail: "Unable to read webhook request body."
        )
      end

      # Strictly extract X-Webhook-Signature with RFC 9110 header checks, alias rejection, and duplicate rejection.
      sig_header, header_err = Webhook.extract_signature_header(env, rack_env: true)
      if header_err
        log_warn("Paymos webhook rejected due to header validation (#{header_err}).")
        return invalid_signature_response
      end

      # Resolve configured secrets and tolerance. Callable failures or misconfigurations
      # return the EXACT SAME uniform 401 invalid_signature response (zero secret-presence oracle).
      begin
        configured_secret = resolve_callable(@webhook_secret)
        configured_prev = resolve_callable(@previous_webhook_secret)
        configured_tolerance = resolve_callable(@tolerance_seconds)
        now_seconds = @clock.call.to_i
      rescue StandardError
        log_error("Paymos webhook endpoint configuration resolver raised an internal error.")
        return invalid_signature_response
      end

      verify_result = Webhook.verify_signature_detailed(
        raw_body: raw_body,
        signature_header: sig_header,
        secret: configured_secret,
        previous_secret: configured_prev,
        tolerance_seconds: configured_tolerance,
        now_seconds: now_seconds
      )

      unless verify_result.valid?
        if SERVER_MISCONFIG_REASONS.include?(verify_result.reason)
          log_error("Paymos webhook endpoint misconfigured (#{verify_result.reason}).")
        end
        return invalid_signature_response
      end

      # Decode strict UTF-8 and depth/duplicate-key-checked JSON ONLY after signature verifies.
      body_text = raw_body.dup.force_encoding(Encoding::UTF_8)
      unless body_text.valid_encoding? && Redactor.valid_utf8_string?(body_text)
        return problem_rack_response(
          status: 400,
          code: "invalid_payload",
          detail: "Webhook payload must be valid UTF-8 JSON."
        )
      end

      json_text = body_text.start_with?("\uFEFF") ? body_text.delete_prefix("\uFEFF") : body_text
      event_payload = begin
        parsed = Webhook.strict_json_parse(json_text, max_depth: Webhook::MAX_WEBHOOK_JSON_DEPTH)
        Webhook.validate_envelope(parsed, require_known_event_type: @require_known_event_type)
      rescue WebhookPayloadError
        return problem_rack_response(
          status: 400,
          code: "invalid_payload",
          detail: "Webhook payload failed JSON or envelope validation."
        )
      end

      data = event_payload["data"]
      unless data.is_a?(Hash) && data.key?("is_test") && WebhookProcessor.strict_bool?(data["is_test"])
        return problem_rack_response(
          status: 400,
          code: "invalid_payload",
          detail: "Webhook payload data.is_test must be a strict boolean."
        )
      end

      begin
        resolved_project_id = resolve_callable(@project_id)
        resolved_api_key = resolve_callable(@api_key)
        resolved_expected_is_test = resolve_callable(@expected_is_test)
      rescue StandardError
        log_error("Paymos webhook environment/project resolver raised an internal error.")
        return problem_rack_response(
          status: 500,
          code: "internal_error",
          detail: "Failed to process webhook event."
        )
      end

      cfg_flags = []
      unless resolved_expected_is_test.nil?
        unless WebhookProcessor.strict_bool?(resolved_expected_is_test)
          log_error("Paymos webhook expected_is_test configuration is invalid.")
          return problem_rack_response(
            status: 403,
            code: "environment_mismatch",
            detail: "Webhook event environment does not match the configured Paymos environment."
          )
        end

        cfg_flags << resolved_expected_is_test
      end

      if !resolved_api_key.nil? && !(resolved_api_key.is_a?(String) && resolved_api_key.strip.empty?)
        cfg_is_test = WebhookProcessor.configured_env_is_test(resolved_api_key)
        if cfg_is_test.nil?
          log_error("Paymos webhook api_key configuration is invalid.")
          return problem_rack_response(
            status: 403,
            code: "environment_mismatch",
            detail: "Webhook event environment does not match the configured Paymos environment."
          )
        end

        cfg_flags << cfg_is_test
      end

      if cfg_flags.uniq.length > 1 ||
         (!cfg_flags.empty? && !Redactor.webhook_secrets_match_environment?(
           configured_secret,
           previous_secret: configured_prev,
           expected_is_test: cfg_flags.first
         )) ||
         (!cfg_flags.empty? && data["is_test"] != cfg_flags.first) ||
         (cfg_flags.empty? && @payment_finder.nil? && @refund_finder.nil?)
        return problem_rack_response(
          status: 403,
          code: "environment_mismatch",
          detail: "Webhook event environment does not match the configured Paymos environment."
        )
      end

      event_id = event_payload["event_id"]
      unless @deduplicator.try_acquire(event_id)
        return json_ok_response(
          "received" => true,
          "duplicate" => true,
          "event_id" => event_id,
          "event_type" => event_payload["event_type"]
        )
      end

      outcome = begin
        WebhookProcessor.process(
          event_payload,
          project_id: resolved_project_id,
          api_key: resolved_api_key,
          expected_is_test: resolved_expected_is_test,
          payment_finder: @payment_finder,
          refund_finder: @refund_finder,
          on_event: @on_event
        )
      rescue StandardError
        @deduplicator.unmark(event_id)
        log_error("Paymos webhook handler raised an internal error while processing event.")
        return problem_rack_response(
          status: 500,
          code: "internal_error",
          detail: "Failed to process webhook event."
        )
      end

      if outcome["action"] == "binding_mismatch" &&
         WebhookProcessor::ENVIRONMENT_FAILURE_REASONS.include?(outcome["reason"])
        @deduplicator.unmark(event_id)
        return problem_rack_response(
          status: 403,
          code: "environment_mismatch",
          detail: "Webhook event environment does not match the configured or stored Paymos environment."
        )
      end

      if outcome["action"] == "payment_not_found" || outcome["action"] == "refund_not_found"
        @deduplicator.unmark(event_id)
        return problem_rack_response(
          status: 503,
          code: outcome["action"],
          detail: "Matching Spree payment or refund record is not yet available; retry delivery."
        )
      end

      json_ok_response(
        "received" => true,
        "duplicate" => outcome["action"] == "duplicate_event",
        "event_id" => event_id,
        "event_type" => event_payload["event_type"],
        "action" => outcome["action"]
      )
    end

    private

    def resolve_callable(value)
      value.respond_to?(:call) ? value.call : value
    end

    def read_bounded_body(io)
      return ["".b, nil] if io.nil?
      return [nil, :invalid_body] unless io.respond_to?(:read)

      buf = +""
      buf.force_encoding(Encoding::ASCII_8BIT)
      limit = @max_body_bytes

      loop do
        remaining = (limit + 1) - buf.bytesize
        to_read = remaining < READ_CHUNK_BYTES ? remaining : READ_CHUNK_BYTES
        chunk = io.read(to_read)
        break if chunk.nil? || chunk.empty?

        buf << chunk.b
        return [nil, :payload_too_large] if buf.bytesize > limit
      end

      [buf, nil]
    rescue IOError, SystemCallError
      [nil, :invalid_body]
    end

    def invalid_signature_response
      problem_rack_response(
        status: 401,
        code: "invalid_signature",
        detail: "Invalid webhook signature."
      )
    end

    def problem_rack_response(status:, code:, detail:, extra_headers: nil)
      ProblemDetails.build(status: status, code: code, detail: detail).to_rack_response(extra_headers: extra_headers)
    end

    def json_ok_response(payload)
      body = JSON.generate(payload)
      headers = {
        "content-type" => "application/json; charset=utf-8",
        "x-content-type-options" => "nosniff",
        "cache-control" => "no-store"
      }
      [200, headers, [body]]
    end

    def log_error(message)
      @logger.error(Redactor.sanitize_for_display(message)) if @logger.respond_to?(:error)
    end

    def log_warn(message)
      @logger.warn(Redactor.sanitize_for_display(message)) if @logger.respond_to?(:warn)
    end
  end
end
