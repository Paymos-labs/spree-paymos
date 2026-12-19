# frozen_string_literal: true

require_relative "lib/spree_paymos/version"

Gem::Specification.new do |spec|
  spec.name = "spree_paymos"
  spec.version = SpreePaymos::VERSION
  spec.authors = ["Paymos Labs"]
  spec.email = ["support@paymos.io"]

  spec.summary = "Paymos crypto payment gateway and RFC 9457 webhook integration for Spree Commerce 5"
  spec.description = "Accept 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet " \
                     "networks in Spree Commerce 5 using the Paymos Merchant API v1 with HMAC-SHA256 " \
                     "request signing, constant-time dual-secret X-Webhook-Signature verification, " \
                     "RFC 9457 ProblemDetails responses, and server-calculated refunds."
  spec.homepage = "https://paymos.io/docs/server-sdks"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.1"

  spec.files = Dir.chdir(__dir__) do
    Dir[
      "lib/**/*.rb",
      "docs/**/*.mdx",
      "README.md",
      "CHANGELOG.md",
      "LICENSE",
      "SECURITY.md"
    ].sort
  end
  spec.require_paths = ["lib"]

  # bigdecimal became a bundled gem (no longer a default gem) in Ruby 3.4+.
  spec.add_dependency "bigdecimal", ">= 3.0"

  spec.metadata = {
    "homepage_uri" => "https://paymos.io/docs/server-sdks",
    "documentation_uri" => "https://paymos.io/docs/overview",
    "source_code_uri" => "https://github.com/Paymos-labs/spree-paymos",
    "changelog_uri" => "https://github.com/Paymos-labs/spree-paymos/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "https://github.com/Paymos-labs/spree-paymos/issues",
    "rubygems_mfa_required" => "true"
  }
end
