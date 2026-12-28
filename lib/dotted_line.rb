require "dotted_line/version"
require "dotted_line/configuration"
require "dotted_line/engine"

module DottedLine
  class Error < StandardError; end
  class ConfigurationError < Error; end
  class SigningError < Error; end
  class TsaError < Error; end
  class DeliveryError < Error; end

  class << self
    def configuration
      @configuration ||= Configuration.new
    end

    def configure
      yield(configuration)
    end

    def reset_configuration!
      @configuration = Configuration.new
    end

    def instrument(event_name, payload = {})
      ActiveSupport::Notifications.instrument("dotted_line.#{event_name}", payload)
    end
  end
end
