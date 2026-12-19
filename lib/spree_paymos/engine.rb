# frozen_string_literal: true

require_relative "gateway"

module SpreePaymos
  # Registers Spree::Gateway::Paymos (or Spree::PaymentMethod::Paymos when Spree::Gateway
  # is absent in Spree 5) across both app.config.spree.payment_methods and Spree.payment_methods.
  # Safe to load in standalone Ruby without Rails or Spree.
  module EngineRegistration
    module_function

    def register_payment_method(app = nil)
      gateway_class = SpreePaymos::Gateway.define_spree_gateway!
      return nil if gateway_class.nil?

      if !app.nil? && app.respond_to?(:config) && app.config.respond_to?(:spree) &&
         app.config.spree.respond_to?(:payment_methods) &&
         app.config.spree.payment_methods.respond_to?(:<<)
        methods = app.config.spree.payment_methods
        methods << gateway_class unless methods.include?(gateway_class)
      end

      if defined?(::Spree) && ::Spree.respond_to?(:payment_methods) &&
         ::Spree.payment_methods.respond_to?(:<<)
        spree_methods = ::Spree.payment_methods
        spree_methods << gateway_class unless spree_methods.include?(gateway_class)
      end

      gateway_class
    end

    def define_rails_engine!
      return nil unless defined?(::Rails::Engine)
      return ::SpreePaymos::Engine if ::SpreePaymos.const_defined?(:Engine, false)

      engine_class = Class.new(::Rails::Engine)
      ::SpreePaymos.const_set(:Engine, engine_class)

      engine_class.class_eval do
        engine_name "spree_paymos" if respond_to?(:engine_name)

        if respond_to?(:config) && config.respond_to?(:after_initialize)
          config.after_initialize do |app|
            ::SpreePaymos::EngineRegistration.register_payment_method(app)
          end
        end

        if respond_to?(:config) && config.respond_to?(:to_prepare)
          config.to_prepare do
            current_app = defined?(::Rails) && ::Rails.respond_to?(:application) ? ::Rails.application : nil
            ::SpreePaymos::EngineRegistration.register_payment_method(current_app)
          end
        end

        if respond_to?(:initializer)
          initializer "spree_paymos.register_payment_method", after: "spree.register.payment_methods" do |app|
            ::SpreePaymos::EngineRegistration.register_payment_method(app)
          end
        end
      end

      engine_class
    end
  end
end

SpreePaymos::Gateway.define_spree_gateway!
SpreePaymos::EngineRegistration.define_rails_engine!
