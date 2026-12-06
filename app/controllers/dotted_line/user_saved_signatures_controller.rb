module DottedLine
  class UserSavedSignaturesController < UserController
    before_action :set_saved_signature, only: :destroy

    def index
      @saved_signatures = owned_saved_signatures.order(created_at: :desc)
      @saved_signature = SavedSignature.new(kind: "signature")
    end

    def create
      @saved_signature = SavedSignature.new(saved_signature_params.merge(owner_email: current_user_email_address))
      if @saved_signature.save
        redirect_to user_saved_signatures_path, notice: "Saved signature stored."
      else
        @saved_signatures = owned_saved_signatures.order(created_at: :desc)
        render :index, status: :unprocessable_entity
      end
    end

    def destroy
      @saved_signature.destroy!
      redirect_to user_saved_signatures_path, notice: "Saved signature removed."
    end

    private

    def owned_saved_signatures
      SavedSignature.where(owner_email: current_user_email_address)
    end

    def set_saved_signature
      @saved_signature = owned_saved_signatures.find(params[:id])
    end

    def saved_signature_params
      params.require(:saved_signature).permit(:label, :kind, :signature_data, :text_value)
    end
  end
end
