module DottedLine
  class UserController < DottedLine.configuration.parent_controller.constantize
    protect_from_forgery with: :exception
    layout "dotted_line/signing"
    helper DottedLine::ApplicationHelper

    before_action :authenticate_dotted_line_user!

    helper_method :current_user_email_address, :current_user_display_name

    private

    def authenticate_dotted_line_user!
      authenticator = DottedLine.configuration.authenticate_user
      unless authenticator
        render plain: "DottedLine user authentication is not configured", status: :unauthorized
        return
      end

      result = if authenticator.arity == 1 || authenticator.arity == -1
        authenticator.call(self)
      else
        instance_exec(&authenticator)
      end

      return if performed?

      head :unauthorized unless result && current_user_email_address.present?
    end

    def current_user_email_address
      return @current_user_email_address if defined?(@current_user_email_address)

      resolver = DottedLine.configuration.current_user_email
      raw = resolver ? instance_exec(&resolver) : nil
      @current_user_email_address = raw.to_s.strip.downcase.presence
    end

    def current_user_display_name
      resolver = DottedLine.configuration.current_user_name
      raw = resolver ? instance_exec(&resolver) : nil
      raw.to_s.strip.presence || current_user_email_address
    end
  end
end
