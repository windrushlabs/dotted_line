module DottedLine
  class SignatureRequestsController < AdminController
    before_action :set_signature_request, only: %i[show edit update destroy pdf signed_pdf tsa_token manifest checksums verification_bundle send_out void seal seal_with_collector_key reseal_archive]

    def index
      @signature_requests = SignatureRequest.includes(:signers).with_attached_signed_pdf.order(updated_at: :desc)
    end

    def show
      @signers = @signature_request.signers.to_a
      @evidence_artifacts = @signature_request.evidence_artifacts.with_attached_file.to_a
      @evidence_mutable = @signature_request.evidence_mutable?
      @new_artifact = @signature_request.evidence_artifacts.build(kind: "photo") if @evidence_mutable
      if @signature_request.draft?
        @fields = @signature_request.fields.includes(:signer).to_a
        @new_signer = @signature_request.signers.build(signing_order: (@signers.map(&:signing_order).max || 0) + 1)
        all_collector_keys = active_collector_keys_for_actor.to_a
        @collector_keys = all_collector_keys.reject(&:webauthn_es256?)
        @has_passkey_only_collector_keys = @collector_keys.empty? && all_collector_keys.any?
      else
        @audit_events = @signature_request.audit_events.to_a
        @key_signatures = @signature_request.key_signatures.includes(:signing_key, :signer).to_a
        @reseal_keys = active_collector_keys_for_actor.where.not(key_type: "webauthn_es256").to_a if @signature_request.completed?
      end
    end

    def new
      @signature_request = SignatureRequest.new
      @templates = Template.order(:title)
    end

    def create
      @signature_request = SignatureRequest.new(signature_request_params)
      if @signature_request.save
        @signature_request.record_audit_event!(
          event_type: "signature_request_created",
          actor_email: current_actor_email,
          ip_address: request.remote_ip,
          user_agent: request.user_agent,
          payload: { title: @signature_request.title }
        )
        redirect_to signature_request_path(@signature_request), notice: "Signature request created. Add signers and place fields below."
      else
        @templates = Template.order(:title)
        render :new, status: :unprocessable_entity
      end
    end

    def edit
      redirect_to signature_request_path(@signature_request), alert: "Only draft signature requests can be edited." unless @signature_request.draft?
    end

    def update
      status = @signature_request.with_lock do
        next :not_draft unless @signature_request.draft?

        @signature_request.update(signature_request_params) ? :updated : :invalid
      end

      case status
      when :updated
        redirect_to signature_request_path(@signature_request), notice: "Signature request updated."
      when :invalid
        render :edit, status: :unprocessable_entity
      else
        redirect_to signature_request_path(@signature_request), alert: "Only draft signature requests can be edited."
      end
    end

    def destroy
      deleted = @signature_request.with_lock do
        next false unless @signature_request.draft?

        @signature_request.audit_events.delete_all(:delete_all)
        @signature_request.destroy!
        true
      end

      if deleted
        redirect_to signature_requests_path, notice: "Draft signature request deleted."
      else
        redirect_to signature_request_path(@signature_request), alert: "Only draft signature requests can be deleted."
      end
    end

    def pdf
      return head :not_found unless @signature_request.original_pdf.attached?

      send_data(
        @signature_request.original_pdf.download,
        filename: @signature_request.original_pdf.filename.to_s,
        type: "application/pdf",
        disposition: "inline"
      )
    end

    def signed_pdf
      return head :not_found unless @signature_request.signed_pdf.attached?

      send_data(
        @signature_request.signed_pdf.download,
        filename: @signature_request.signed_pdf_filename,
        type: "application/pdf",
        disposition: "attachment"
      )
    end

    def tsa_token
      return head :not_found if @signature_request.tsa_token.blank?

      send_data(
        @signature_request.tsa_token,
        filename: "#{@signature_request.signed_pdf_filename}.tsr",
        type: "application/timestamp-reply",
        disposition: "attachment"
      )
    end

    def manifest
      return head :not_found if @signature_request.package_manifest_json.blank?

      send_data(
        @signature_request.package_manifest_json,
        filename: "#{@signature_request.signed_pdf_filename}.manifest.json",
        type: "application/json",
        disposition: "attachment"
      )
    end

    def checksums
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
      return head :not_found unless @signature_request.completed?

      bundle = VerificationBundle.new(@signature_request)
      send_data(
        bundle.tar_gz_bytes,
        filename: bundle.filename,
        type: "application/gzip",
        disposition: "attachment"
      )
    end

    def send_out
      @signature_request.send_out!(
        actor_email: current_actor_email,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signature_request_path(@signature_request), notice: "Signature request sent to signers."
    rescue SigningError => e
      redirect_to signature_request_path(@signature_request), alert: e.message
    end

    def void
      @signature_request.void!(
        actor_email: current_actor_email,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signature_request_path(@signature_request), notice: "Signature request voided. Its signing links no longer work."
    rescue SigningError => e
      redirect_to signature_request_path(@signature_request), alert: e.message
    end

    def seal
      @signature_request.finalize_completion!(ip_address: request.remote_ip, user_agent: request.user_agent)
      redirect_to signature_request_path(@signature_request), notice: "Signature request sealed and sent to all parties."
    rescue SigningError, TsaError, ConfigurationError => e
      redirect_to signature_request_path(@signature_request), alert: e.message
    end

    def seal_with_collector_key
      collector_email = current_actor_email.to_s.strip.downcase.presence
      raise SigningError, "Configure config.current_admin_email to identify the collector before sealing." unless collector_email

      detached_keys = active_collector_keys_for_actor.where.not(key_type: "webauthn_es256")
      collector_key = detached_keys.find_by(id: params[:collector_key_id])
      raise SigningError, "Select an active detached collector signing key to seal this package." unless collector_key

      secondary_collector_key = if params[:secondary_collector_key_id].present?
        detached_keys.find_by(id: params[:secondary_collector_key_id]) ||
          raise(SigningError, "Selected secondary collector signing key was not found for your account.")
      end

      @signature_request.seal_with_collector_key!(
        collector_key:,
        collector_signature_base64: params[:collector_signature_base64],
        collector_payload_json: params[:collector_payload_json],
        secondary_collector_key:,
        secondary_collector_signature_base64: params[:secondary_collector_signature_base64],
        collector_email:,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signature_request_path(@signature_request), notice: "Package sealed with collector key."
    rescue SigningError, TsaError, ConfigurationError => e
      redirect_to signature_request_path(@signature_request), alert: e.message
    end

    def reseal_archive
      actor_email = current_actor_email.to_s.strip.downcase.presence
      raise SigningError, "Configure config.current_admin_email to identify the actor before re-sealing an archive." unless actor_email

      detached_keys = active_collector_keys_for_actor.where.not(key_type: "webauthn_es256")
      signing_key = detached_keys.find_by(id: params[:signing_key_id])
      raise SigningError, "Select an active detached signing key to re-seal this archive." unless signing_key

      secondary_signing_key = if params[:secondary_signing_key_id].present?
        detached_keys.find_by(id: params[:secondary_signing_key_id]) ||
          raise(SigningError, "Selected secondary archive re-seal key was not found for your account.")
      end

      @signature_request.reseal_archive!(
        signing_key:,
        signature_base64: params[:reseal_signature_base64],
        payload_json: params[:reseal_payload_json],
        secondary_signing_key:,
        secondary_signature_base64: params[:secondary_reseal_signature_base64],
        actor_email:,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signature_request_path(@signature_request), notice: "Archive re-sealed with fresh cryptographic attestation."
    rescue SigningError, TsaError, ConfigurationError => e
      redirect_to signature_request_path(@signature_request), alert: e.message
    end

    private

    def set_signature_request
      @signature_request = SignatureRequest.find(params[:id])
    end

    def signature_request_params
      params.require(:signature_request).permit(:title, :message, :original_pdf)
    end
  end
end
