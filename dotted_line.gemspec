require_relative "lib/dotted_line/version"

Gem::Specification.new do |spec|
  spec.name        = "dotted_line"
  spec.version     = DottedLine::VERSION
  spec.authors     = [ "Windrush Labs" ]
  spec.email       = [ "support@windrushlabs.com" ]
  spec.homepage    = "https://github.com/windrushlabs/dotted_line"
  spec.summary     = "Mountable Rails Engine for PDF electronic signatures with cryptographic provenance."
  spec.description = "MIT-licensed mountable Rails Engine providing reusable templates, multi-mode signer authentication (email link, email/SMS OTP, in-person GPS + collector attestation, cryptographic keys, programmatic), signing key lifecycle and revocation, multi-artifact Merkle packages, append-only hash-chained audit trails, pluggable PDF stamping, PKCS#7 sealing, RFC 3161 timestamping, and offline verification bundles."
  spec.license     = "MIT"

  spec.required_ruby_version = ">= 3.3.0"

  spec.metadata["source_code_uri"] = "https://github.com/windrushlabs/dotted_line"
  spec.metadata["changelog_uri"] = "https://github.com/windrushlabs/dotted_line/blob/main/CHANGELOG.md"
  spec.metadata["bug_tracker_uri"] = "https://github.com/windrushlabs/dotted_line/issues"
  spec.metadata["rubygems_mfa_required"] = "true"

  spec.files = Dir.chdir(File.expand_path(__dir__)) do
    Dir["{app,config,db,lib,vendor}/**/*", "CHANGELOG.md", "MIT-LICENSE", "README.md", "SECURITY.md"]
  end

  spec.add_dependency "combine_pdf", "~> 1.0"
  spec.add_dependency "pdf-reader", "~> 2.10"
  spec.add_dependency "prawn", "~> 2.5"
  spec.add_dependency "rails", "~> 8.1"
  spec.add_dependency "rubrik", "~> 1.1"
end
