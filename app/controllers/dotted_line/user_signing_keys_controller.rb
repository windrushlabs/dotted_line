module DottedLine
  class UserSigningKeysController < UserController
    before_action :set_signing_key, only: %i[show rotate revoke]

    def index
      @signing_keys = owned_signing_keys.includes(:replaced_by_key).order(created_at: :desc)
    end

    def show
      @audit_events = @signing_key.key_audit_events.to_a
      @key_signatures = @signing_key.key_signatures.includes(:signature_request, :signer).order(signed_at: :desc).to_a
    end

    def new
      @signing_key = SigningKey.new(
        owner_email: current_user_email_address,
        owner_name: current_user_display_name,
        key_type: "webauthn_es256"
      )
    end

    def create
      @signing_key = SigningKey.register!(
        owner_email: current_user_email_address,
        owner_name: current_user_display_name,
        label: user_key_params[:label],
        key_type: user_key_params[:key_type],
        public_key_pem: user_key_params[:public_key_pem],
        certificate_pem: user_key_params[:certificate_pem],
        credential_id: user_key_params[:credential_id],
        actor_email: current_user_email_address,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to user_signing_key_path(@signing_key), notice: "Your signing key has been registered."
    rescue ActiveRecord::RecordInvalid => e
      @signing_key = e.record
      render :new, status: :unprocessable_entity
    end

    def rotate
      new_key = @signing_key.rotate!(
        label: user_key_params[:label],
        key_type: user_key_params[:key_type],
        public_key_pem: user_key_params[:public_key_pem],
        certificate_pem: user_key_params[:certificate_pem],
        credential_id: user_key_params[:credential_id],
        actor_email: current_user_email_address,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to user_signing_key_path(new_key), notice: "Your signing key has been rotated."
    rescue SigningError, ActiveRecord::RecordInvalid => e
      redirect_to user_signing_key_path(@signing_key), alert: e.message
    end

    def revoke
      @signing_key.revoke!(
        reason: params[:reason],
        revoked_at: params[:revoked_at],
        notes: params[:notes],
        actor_email: current_user_email_address,
        ip_address: request.remote_ip,
        user_agent: request.user_agent
      )
      redirect_to user_signing_key_path(@signing_key), notice: "Your signing key has been revoked immediately."
    rescue SigningError => e
      redirect_to user_signing_key_path(@signing_key), alert: e.message
    end

    private

    def owned_signing_keys
      SigningKey.where(owner_email: current_user_email_address)
    end

    def set_signing_key
      @signing_key = owned_signing_keys.find(params[:id])
    end

    def user_key_params
      params.require(:signing_key).permit(:label, :key_type, :public_key_pem, :certificate_pem, :credential_id)
    end
  end
end
