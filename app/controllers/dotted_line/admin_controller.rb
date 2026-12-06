module DottedLine
  class AdminController < DottedLine.configuration.parent_controller.constantize
    protect_from_forgery with: :exception
    layout "dotted_line/application"
    helper DottedLine::ApplicationHelper

    before_action :authenticate_dotted_line_admin!

    private

    def authenticate_dotted_line_admin!
      authenticator = DottedLine.configuration.authenticate_admin
      unless authenticator
        render plain: "DottedLine admin authentication is not configured", status: :unauthorized
        return
      end

      result = if authenticator.arity == 1 || authenticator.arity == -1
        authenticator.call(self)
      else
        instance_exec(&authenticator)
      end

      return if performed?

      head :unauthorized unless result
    end

    def current_actor_email
      resolver = DottedLine.configuration.current_admin_email
      instance_exec(&resolver) if resolver
    end

    def active_collector_keys_for_actor
      actor = current_actor_email.to_s.strip.downcase.presence
      return SigningKey.none unless actor

      SigningKey.active.where(owner_email: actor).order(:label)
    end
  end
end
