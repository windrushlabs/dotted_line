module DottedLine
  class ApplicationMailer < DottedLine.configuration.parent_mailer.constantize
    default from: -> { DottedLine.configuration.default_sender_email }
    layout "dotted_line/mailer"
  end
end
