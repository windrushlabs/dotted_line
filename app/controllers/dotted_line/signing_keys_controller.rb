module DottedLine
  class SigningKeysController < AdminController
    before_action :set_signing_key, only: %i[show rotate revoke]

    def index
      @signing_keys = SigningKey.includes(:replaced_by_key).order(created_at: :desc)
    end

    def show
      @audit_events = @signing_key.key_audit_events.to_a
      @key_signatures = @signing_key.key_signatures.includes(:signature_request, :signer).order(signed_at: :desc).to_a
    end

    def new
      @signing_key = SigningKey.new(key_type: "ed25519")
    end

    def create
      @signing_key = SigningKey.register!(
        owner_email: signing_key_params[:owner_email],
        owner_name: signing_key_params[:owner_name],
        label: signing_key_params[:label],
        key_type: signing_key_params[:key_type],
        public_key_pem: signing_key_params[:public_key_pem],
        certificate_pem: signing_key_params[:certificate_pem],
        credential_id: signing_key_params[:credential_id],
        actor_email: current_actor_email,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signing_key_path(@signing_key), notice: "Signing key registered."
    rescue ActiveRecord::RecordInvalid => e
      @signing_key = e.record
      render :new, status: :unprocessable_entity
    end

    def rotate
      new_key = @signing_key.rotate!(
        label: rotate_params[:label],
        key_type: rotate_params[:key_type],
        public_key_pem: rotate_params[:public_key_pem],
        certificate_pem: rotate_params[:certificate_pem],
        credential_id: rotate_params[:credential_id],
        actor_email: current_actor_email,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signing_key_path(new_key), notice: "Signing key rotated. The previous key can no longer create new signatures."
    rescue SigningError, ActiveRecord::RecordInvalid => e
      redirect_to signing_key_path(@signing_key), alert: e.message
    end

    def revoke
      @signing_key.revoke!(
        reason: params[:reason],
        revoked_at: params[:revoked_at],
        notes: params[:notes],
        actor_email: current_actor_email,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to signing_key_path(@signing_key), notice: "Signing key revoked. New signatures from this key are blocked immediately."
    rescue SigningError => e
      redirect_to signing_key_path(@signing_key), alert: e.message
    end

    private

    def set_signing_key
      @signing_key = SigningKey.find(params[:id])
    end

    def signing_key_params
      params.require(:signing_key).permit(:owner_name, :owner_email, :label, :key_type, :public_key_pem, :certificate_pem, :credential_id)
    end

    def rotate_params
      params.require(:signing_key).permit(:label, :key_type, :public_key_pem, :certificate_pem, :credential_id)
    end
  end
end
