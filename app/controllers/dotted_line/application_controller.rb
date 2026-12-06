module DottedLine
  class ApplicationController < ActionController::Base
    protect_from_forgery with: :exception
    layout "dotted_line/application"
  end
end
