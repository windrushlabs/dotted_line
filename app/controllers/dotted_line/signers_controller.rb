module DottedLine
  class SignersController < AdminController
    before_action :set_signature_request
    before_action :ensure_draft!, except: :resend_invitation
    before_action :set_signer, only: %i[update destroy resend_invitation]

    def create
      @signer = @signature_request.signers.build(signer_params)
      @signer.role = params.dig(:signer, :role).to_s.presence || "Signer"
      if @signer.save
        redirect_to signature_request_path(@signature_request), notice: "Signer added."
      else
        redirect_to signature_request_path(@signature_request), alert: @signer.errors.full_messages.to_sentence
      end
    end

    def update
      @signer.assign_attributes(signer_params)
      @signer.role = params.dig(:signer, :role).to_s if params.dig(:signer, :role).present?
      if @signer.save
        redirect_to signature_request_path(@signature_request), notice: "Signer updated."
      else
        redirect_to signature_request_path(@signature_request), alert: @signer.errors.full_messages.to_sentence
      end
    end

    def destroy
      @signer.destroy!
      redirect_to signature_request_path(@signature_request), notice: "Signer removed."
    end

    def resend_invitation
      @signer.resend_invitation!(actor_email: current_actor_email, ip_address: request.remote_ip, user_agent: request.user_agent)
      redirect_to signature_request_path(@signature_request), notice: "A new signing link was sent to #{@signer.email}."
    rescue SigningError => e
      redirect_to signature_request_path(@signature_request), alert: e.message
    end

    private

    def set_signature_request
      @signature_request = SignatureRequest.find(params[:signature_request_id])
    end

    def ensure_draft!
      return if @signature_request.draft?

      redirect_to signature_request_path(@signature_request), alert: "Signers can only be modified while the signature request is a draft."
    end

    def set_signer
      @signer = @signature_request.signers.find(params[:id])
    end

    def signer_params
      params.require(:signer).permit(:name, :email, :phone_number, :signing_order, :auth_mode)
    end
  end
end
