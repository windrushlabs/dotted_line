module DottedLine
  class TemplateFieldsController < AdminController
    before_action :set_template
    before_action :set_field, only: %i[update destroy]

    def create
      @field = @template.fields.build(field_params)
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

    def set_template
      @template = Template.find(params[:template_id])
    end

    def set_field
      @field = @template.fields.find(params[:id])
    end

    def field_params
      params.require(:field).permit(:field_type, :label, :required, :page, :x, :y, :width, :height)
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
        role: field.role,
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
