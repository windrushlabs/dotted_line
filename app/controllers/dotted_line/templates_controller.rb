module DottedLine
  class TemplatesController < AdminController
    before_action :set_template, only: %i[show edit update destroy pdf create_signature_request]

    def index
      @templates = Template.includes(:fields).order(updated_at: :desc)
    end

    def show
      @fields = @template.fields.to_a
    end

    def new
      @template = Template.new
    end

    def create
      @template = Template.new(template_params)
      if @template.save
        redirect_to template_path(@template), notice: "Template created. Place fields on the document below."
      else
        render :new, status: :unprocessable_entity
      end
    end

    def edit
    end

    def update
      if @template.update(template_params)
        redirect_to template_path(@template), notice: "Template updated."
      else
        render :edit, status: :unprocessable_entity
      end
    end

    def destroy
      @template.destroy!
      redirect_to templates_path, notice: "Template deleted."
    end

    def pdf
      return head :not_found unless @template.pdf.attached?

      send_data(
        @template.pdf.download,
        filename: @template.pdf.filename.to_s,
        type: "application/pdf",
        disposition: "inline"
      )
    end

    def create_signature_request
      signers_attrs = Array(params[:signers]).filter_map do |entry|
        next unless entry.is_a?(ActionController::Parameters)

        permitted = entry.permit(:name, :email, :role, :signing_order, :auth_mode, :phone_number).to_h
        next if permitted["name"].blank? && permitted["email"].blank?

        permitted
      end

      signature_request = SignatureRequest.create_from_template!(
        @template,
        title: params[:title],
        message: params[:message],
        signers_attributes: signers_attrs
      )
      redirect_to signature_request_path(signature_request), notice: "Draft signature request created from template."
    rescue ActiveRecord::RecordInvalid => e
      redirect_to template_path(@template), alert: e.record.errors.full_messages.to_sentence
    end

    private

    def set_template
      @template = Template.find(params[:id])
    end

    def template_params
      params.require(:template).permit(:title, :description, :pdf)
    end
  end
end
