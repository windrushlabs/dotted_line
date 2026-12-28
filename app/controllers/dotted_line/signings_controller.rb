module DottedLine
  class SigningsController < ApplicationController
    layout "dotted_line/signing"

    before_action :set_signer
    before_action :forbid_until_authenticated, only: %i[pdf signed_pdf tsa_token manifest checksums verification_bundle]
    before_action :redirect_until_authenticated, only: %i[sign decline]

    rate_limit to: 5, within: 15.minutes, only: %i[request_otp request_key_challenge], by: -> { @signer.id },
      with: -> { redirect_to signing_path(params[:token]), alert: "Too many verification requests. Please wait a few minutes and try again." }

    helper_method :otp_pending?, :key_auth_pending?, :auth_pending?

    def show
      @signature_request = @signer.signature_request
      @raw_token = params[:token]
      if key_auth_pending?
        @signing_keys = SigningKey.active.where(owner_email: @signer.email).order(:label).to_a
        return
      end
      return if otp_pending?

      @fields = @signer.fields.to_a
      @completed_fields = @signature_request.fields.where.not(signer_id: @signer.id).includes(:signer).select(&:filled?)
      @all_signers = @signature_request.signers.to_a
      @evidence_artifacts = @signature_request.evidence_artifacts.order(:id).to_a
      @displayed_package_merkle_root = @signature_request.package_merkle_root_for(@evidence_artifacts)
      @signing_keys = SigningKey.active.where(owner_email: @signer.email).order(:label).to_a
      @saved_signatures = saved_signatures_for_signer
    end

    def pdf
      @signature_request = @signer.signature_request
      return head :not_found unless @signature_request.original_pdf.attached?

      record_view
      send_data(
        @signature_request.original_pdf.download,
        filename: @signature_request.original_pdf.filename.to_s,
        type: "application/pdf",
        disposition: "inline"
      )
    end

    def signed_pdf
      @signature_request = @signer.signature_request
      return head :not_found unless @signature_request.completed? && @signature_request.signed_pdf.attached?

      send_data(
        @signature_request.signed_pdf.download,
        filename: @signature_request.signed_pdf_filename,
        type: "application/pdf",
        disposition: "attachment"
      )
    end

    def tsa_token
      @signature_request = @signer.signature_request
      return head :not_found unless @signature_request.completed? && @signature_request.tsa_token.present?

      send_data(
        @signature_request.tsa_token,
        filename: "#{@signature_request.signed_pdf_filename}.tsr",
        type: "application/timestamp-reply",
        disposition: "attachment"
      )
    end

    def manifest
      @signature_request = @signer.signature_request
      return head :not_found unless @signature_request.completed? && @signature_request.package_manifest_json.present?

      send_data(
        @signature_request.package_manifest_json,
        filename: "#{@signature_request.signed_pdf_filename}.manifest.json",
        type: "application/json",
        disposition: "attachment"
      )
    end

    def checksums
      @signature_request = @signer.signature_request
      return head :not_found unless @signature_request.completed?

      bundle = VerificationBundle.new(@signature_request)
      send_data(
        bundle.standalone_checksums_text,
        filename: bundle.checksums_filename,
        type: "text/plain",
        disposition: "attachment"
      )
    end

    def verification_bundle
      @signature_request = @signer.signature_request
      return head :not_found unless @signature_request.completed?

      bundle = VerificationBundle.new(@signature_request)
      send_data(
        bundle.tar_gz_bytes,
        filename: bundle.filename,
        type: "application/gzip",
        disposition: "attachment"
      )
    end

    def request_otp
      unless @signer.otp_mode?
        redirect_to signing_path(params[:token]), alert: "One-time code verification is not required for this link."
        return
      end

      @signer.deliver_otp!(ip_address: request.remote_ip, user_agent: request.user_agent)
      destination = @signer.sms_otp? ? "phone ending in #{@signer.phone_number.to_s.last(4)}" : @signer.email
      redirect_to signing_path(params[:token]), notice: "A 6-digit verification code has been sent to #{destination}."
    rescue DeliveryError, ConfigurationError => e
      report_delivery_failure(e.cause || e)
      redirect_to signing_path(params[:token]), alert: "We couldn't send your verification code. Please try again. If it keeps happening, contact the person who sent you this document."
    rescue SigningError => e
      redirect_to signing_path(params[:token]), alert: e.message
    end

    def verify_otp
      unless @signer.otp_mode?
        redirect_to signing_path(params[:token])
        return
      end

      if @signer.verify_otp!(params[:otp_code], ip_address: request.remote_ip, user_agent: request.user_agent)
        session[:dotted_line_otp_verified] = (verified_signer_ids + [ @signer.id ]).uniq.last(20)
        label = @signer.sms_otp? ? "Phone number verified." : "Email verified."
        redirect_to signing_path(params[:token]), notice: label
      elsif @signer.otp_locked?
        redirect_to signing_path(params[:token]), alert: "Too many incorrect attempts. Please request a new verification code."
      elsif @signer.otp_expired?
        redirect_to signing_path(params[:token]), alert: "That verification code has expired. Please request a new code."
      else
        redirect_to signing_path(params[:token]), alert: "Incorrect verification code. Please try again."
      end
    end

    def request_key_challenge
      unless @signer.key?
        respond_to do |format|
          format.json { render json: { error: "Key authentication is not required for this link." }, status: :unprocessable_entity }
          format.html { redirect_to signing_path(params[:token]), alert: "Key authentication is not required for this link." }
        end
        return
      end

      payload_json = @signer.issue_key_auth_challenge!
      respond_to do |format|
        format.json { render json: { payload_json: } }
        format.html { redirect_to signing_path(params[:token]), notice: "Authentication challenge issued. Sign it with your registered key below." }
      end
    rescue SigningError => e
      respond_to do |format|
        format.json { render json: { error: e.message }, status: :unprocessable_entity }
        format.html { redirect_to signing_path(params[:token]), alert: e.message }
      end
    end

    def verify_key_auth
      unless @signer.key?
        redirect_to signing_path(params[:token])
        return
      end

      signing_key = SigningKey.where(owner_email: @signer.email).find_by(id: params[:signing_key_id])
      raise SigningError, "Select one of your registered signing keys." unless signing_key

      @signer.verify_key_auth_assertion!(
        signing_key:,
        signature_base64: params[:signature_base64],
        authenticator_data_base64: params[:authenticator_data_base64],
        client_data_json: params[:client_data_json],
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )

      session[:dotted_line_key_verified] = (key_verified_signer_ids + [ @signer.id ]).uniq.last(20)
      redirect_to signing_path(params[:token]), notice: "Cryptographic key verified."
    rescue SigningError => e
      redirect_to signing_path(params[:token]), alert: e.message
    end

    def sign
      submitted_fields = permitted_field_values
      signing_key = resolve_submitted_signing_key(:signing_key_id)
      secondary_signing_key = resolve_submitted_signing_key(:secondary_signing_key_id)

      @signer.complete_signing!(
        field_values: submitted_fields,
        consented: params[:consented],
        signing_key:,
        key_signature_base64: params[:key_signature_base64],
        key_payload_json: params[:key_payload_json],
        authenticator_data_base64: params[:authenticator_data_base64],
        client_data_json: params[:client_data_json],
        secondary_signing_key:,
        secondary_key_signature_base64: params[:secondary_key_signature_base64],
        secondary_authenticator_data_base64: params[:secondary_authenticator_data_base64],
        secondary_client_data_json: params[:secondary_client_data_json],
        expected_package_merkle_root: params[:expected_package_merkle_root],
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signing_path(params[:token]), notice: "Your signature has been recorded."
    rescue SigningError, TsaError, ConfigurationError => e
      redirect_to signing_path(params[:token]), alert: e.message
    end

    def decline
      @signer.decline!(
        reason: params[:reason],
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signing_path(params[:token]), notice: "You have declined to sign this document."
    rescue SigningError => e
      redirect_to signing_path(params[:token]), alert: e.message
    end

    private

    def set_signer
      @signer = Signer.find_by_raw_token(params[:token])
      return if @signer && !@signer.in_person? && !@signer.programmatic?

      render "not_found", status: :not_found
    end

    def otp_pending?
      @signer.otp_mode? && verified_signer_ids.exclude?(@signer.id)
    end

    def key_auth_pending?
      @signer.key? && key_verified_signer_ids.exclude?(@signer.id)
    end

    def auth_pending?
      otp_pending? || key_auth_pending?
    end

    def verified_signer_ids
      Array(session[:dotted_line_otp_verified])
    end

    def key_verified_signer_ids
      Array(session[:dotted_line_key_verified])
    end

    def forbid_until_authenticated
      head :forbidden if auth_pending?
    end

    def redirect_until_authenticated
      return unless auth_pending?

      message = key_auth_pending? ? "Verify your cryptographic key to continue." : "Complete verification to continue."
      redirect_to signing_path(params[:token]), alert: message
    end

    def report_delivery_failure(error)
      Rails.logger.error("[DottedLine] Verification code delivery failed for signer #{@signer.id}: #{error.class}")
      Rails.error.report(error, severity: :error, context: { signer_id: @signer.id, signature_request_id: @signer.signature_request_id })
    end

    def record_view
      viewed = Array(session[:dotted_line_viewed_signers])
      return if viewed.include?(@signer.id) || !@signer.can_sign?

      @signature_request.record_audit_event!(
        event_type: "signer_viewed",
        signer: @signer,
        actor_email: @signer.email,
        ip_address: request.remote_ip,
        user_agent: request.user_agent,
        payload: { auth_mode: @signer.auth_mode }
      )
      session[:dotted_line_viewed_signers] = (viewed + [ @signer.id ]).uniq.last(20)
    end

    def resolve_submitted_signing_key(param_name = :signing_key_id)
      return nil if params[param_name].blank?

      SigningKey.where(owner_email: @signer.email).find_by(id: params[param_name]) ||
        raise(SigningError, "Selected signing key was not found for your account")
    end

    def saved_signatures_for_signer
      return [] unless @signer.otp_mode? || @signer.key?

      SavedSignature.where(owner_email: @signer.email).order(created_at: :desc).to_a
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
  end
end
