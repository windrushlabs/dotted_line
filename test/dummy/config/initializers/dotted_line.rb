DottedLine.configure do |config|
  config.parent_controller = "ApplicationController"
  config.authenticate_admin = -> { true }
  config.default_sender_email = "signatures@example.com"
  config.app_name = "DottedLine"
end
