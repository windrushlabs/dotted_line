module DottedLine
  class SignatureRequestFieldsController < AdminController
    before_action :set_signature_request
    before_action :ensure_draft!
    before_action :set_field, only: %i[update destroy]

    def create
      @field = @signature_request.fields.build(field_params)
      assign_field_role(@field)
      if @field.save
        render json: serialize_field(@field), status: :created
      else
        render json: { errors: @field.errors.full_messages }, status: :unprocessable_entity
      end
    end

    def update
      @field.assign_attributes(field_params)
      assign_field_role(@field)
      if @field.save
        render json: serialize_field(@field), status: :ok
      else
        render json: { errors: @field.errors.full_messages }, status: :unprocessable_entity
      end
    end

    def destroy
      @field.destroy!
      head :no_content
    end

    private

    def set_signature_request
      @signature_request = SignatureRequest.find(params[:signature_request_id])
    end

    def ensure_draft!
      return if @signature_request.draft?

      render json: { errors: [ "Fields can only be modified while the signature request is a draft." ] }, status: :unprocessable_entity
    end

    def set_field
      @field = @signature_request.fields.find(params[:id])
    end

    def field_params
      params.require(:field).permit(:field_type, :signer_id, :label, :required, :page, :x, :y, :width, :height)
    end

    def assign_field_role(field)
      raw_field = params[:field]
      return unless raw_field.is_a?(ActionController::Parameters) && raw_field.key?(:role)

      field.role = raw_field[:role].to_s.strip.presence
    end

    def serialize_field(field)
      {
        id: field.id,
        field_type: field.field_type,
        signer_id: field.signer_id,
        signer_name: field.signer&.name,
        role: field.role || field.signer&.role,
        label: field.label,
        display_label: field.display_label,
        required: field.required,
        page: field.page,
        x: field.x,
        y: field.y,
        width: field.width,
        height: field.height
      }
    end
  end
end
