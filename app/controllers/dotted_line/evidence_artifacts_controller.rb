module DottedLine
  class EvidenceArtifactsController < AdminController
    before_action :set_signature_request
    before_action :set_artifact, only: %i[destroy download]

    def create
      artifact = @signature_request.evidence_artifacts.build(artifact_params)
      artifact.uploaded_by_email = current_actor_email
      if artifact.save
        redirect_to signature_request_path(@signature_request), notice: "Evidence artifact attached."
      else
        redirect_to signature_request_path(@signature_request), alert: artifact.errors.full_messages.to_sentence
      end
    end

    def destroy
      @artifact.removed_by_email = current_actor_email
      if @artifact.destroy
        redirect_to signature_request_path(@signature_request), notice: "Evidence artifact removed."
      else
        redirect_to signature_request_path(@signature_request), alert: @artifact.errors.full_messages.to_sentence
      end
    end

    def download
      return head :not_found unless @artifact.file.attached?

      send_data(
        @artifact.file.download,
        filename: @artifact.filename,
        type: @artifact.content_type,
        disposition: "attachment"
      )
    end

    private

    def set_signature_request
      @signature_request = SignatureRequest.find(params[:signature_request_id])
    end

    def set_artifact
      @artifact = @signature_request.evidence_artifacts.find(params[:id])
    end

    def artifact_params
      params.require(:evidence_artifact).permit(:label, :kind, :file, :notes)
    end
  end
end
