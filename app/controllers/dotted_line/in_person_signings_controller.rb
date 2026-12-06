module DottedLine
  class InPersonSigningsController < AdminController
    layout "dotted_line/signing"

    before_action :set_signature_request_and_signer
    before_action :require_collector_email

    def show
      unless @signer.in_person? && @signer.can_sign?
        redirect_to signature_request_path(@signature_request), alert: "This signer is not currently eligible for in-person collection."
        return
      end

      @fields = @signer.fields.to_a
      @completed_fields = @signature_request.fields.where.not(signer_id: @signer.id).includes(:signer).select(&:filled?)
      @evidence_artifacts = @signature_request.evidence_artifacts.order(:id).to_a
      @displayed_package_merkle_root = @signature_request.package_merkle_root_for(@evidence_artifacts)
      @collector_keys = active_collector_keys_for_actor.to_a
    end

    def create
      collector_key = active_collector_keys_for_actor.find_by(id: params[:collector_key_id])
      raise SigningError, "Select an active collector signing key to attest this in-person signature." unless collector_key

      @signer.complete_in_person_signing!(
        field_values: permitted_field_values,
        consented: params[:consented],
        collector_key:,
        collector_signature_base64: params[:collector_signature_base64],
        collector_payload_json: params[:collector_payload_json],
        collector_email: @collector_email,
        gps: permitted_gps_params,
        authenticator_data_base64: params[:authenticator_data_base64],
        client_data_json: params[:client_data_json],
        expected_package_merkle_root: params[:expected_package_merkle_root],
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )

      redirect_to signature_request_path(@signature_request), notice: "In-person signature collected and attested."
    rescue SigningError, TsaError, ConfigurationError => e
      redirect_to in_person_signature_request_signer_path(@signature_request, @signer), alert: e.message
    end

    private

    def set_signature_request_and_signer
      @signature_request = SignatureRequest.find(params[:signature_request_id])
      @signer = @signature_request.signers.find(params[:id])
    end

    def require_collector_email
      @collector_email = current_actor_email.to_s.strip.downcase.presence
      return if @collector_email

      redirect_to signature_request_path(@signature_request), alert: "Configure config.current_admin_email to identify the collector for in-person signing."
    end

    def permitted_field_values
      raw_fields = params[:fields]
      return {} unless raw_fields.is_a?(ActionController::Parameters)

      @signer.fields.each_with_object({}) do |field, acc|
        entry = raw_fields[field.id.to_s]
        next unless entry.is_a?(ActionController::Parameters)

        acc[field.id.to_s] = entry.permit(:value, :signature_data).to_h
      end
    end

    def permitted_gps_params
      raw = params[:gps]
      return {} unless raw.is_a?(ActionController::Parameters)

      raw.permit(:status, :latitude, :longitude, :accuracy_meters, :captured_at, :reason).to_h
    end
  end
end
