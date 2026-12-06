import { Controller } from "@hotwired/stimulus"

export default class extends Controller {
  static targets = ["kindSelect", "signatureDataInput", "textValueInput", "previewImg", "previewPlaceholder"]
  static values = { defaultName: String }

  openPad(event) {
    event.preventDefault()
    const padEl = document.querySelector("[data-controller~='dl-signature-pad']")
    if (!padEl) return

    const padController = this.application.getControllerForElementAndIdentifier(padEl, "dl-signature-pad")
    if (!padController) return

    const fieldType = this.hasKindSelectTarget ? this.kindSelectTarget.value : "signature"
    padController.openForField({
      fieldId: "saved_signature",
      fieldType,
      defaultName: this.defaultNameValue || "",
      opener: event.currentTarget
    })
  }

  applySignature(event) {
    const { fieldId, dataUrl, typedValue } = event.detail || {}
    if (fieldId !== "saved_signature") return

    if (this.hasSignatureDataInputTarget) this.signatureDataInputTarget.value = dataUrl || ""
    if (this.hasTextValueInputTarget && typedValue && !this.textValueInputTarget.value.trim()) {
      this.textValueInputTarget.value = typedValue
    }
    if (this.hasPreviewImgTarget && dataUrl) {
      this.previewImgTarget.src = dataUrl
      this.previewImgTarget.classList.remove("dl-hidden")
    }
    if (this.hasPreviewPlaceholderTarget && dataUrl) {
      this.previewPlaceholderTarget.classList.add("dl-hidden")
    }
  }
}
