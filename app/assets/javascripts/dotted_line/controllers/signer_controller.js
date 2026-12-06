import { Controller } from "@hotwired/stimulus"
import * as pdfjsLib from "pdfjs-dist"
import { buildPdfDocumentOptions } from "dotted_line/pdf_document_options"

export default class extends Controller {
  static targets = [
    "viewport",
    "progressText",
    "jumpBtn",
    "consentCheckbox",
    "submitBtn",
    "hiddenInputs",
    "signingKeySelect",
    "secondarySigningKeySelect",
    "keySignPanel",
    "passkeyActionWrap",
    "keyPayloadWrap",
    "detachedKeyWrap",
    "secondaryDetachedKeyWrap",
    "keyPayloadInput",
    "keySignatureInput",
    "secondaryKeySignatureInput",
    "authenticatorDataInput",
    "clientDataInput",
    "keySignStatus"
  ]

  static values = {
    pdfUrl: String,
    workerUrl: String,
    wasmAssets: Object,
    signerName: String,
    signerId: Number,
    signerEmail: String,
    signerRole: String,
    signatureRequestId: Number,
    originalSha256: String,
    packageMerkleRoot: String,
    rpId: String,
    signingKeys: Array,
    fields: Array,
    completedFields: Array
  }

  connect() {
    this.disposed = false
    this.rendered = false
    this.submitting = false
    this.fields = Array.isArray(this.fieldsValue) ? this.fieldsValue.map((f) => ({ ...f })) : []
    this.fieldElements = new Map()
    this.overlays = new Map()

    if (this.workerUrlValue) {
      pdfjsLib.GlobalWorkerOptions.workerSrc = this.workerUrlValue
    }

    this.syncHiddenInputs()
    this.updateProgress()
    this.loadPdf()

    this.handleKeyDown = this.onKeyDown.bind(this)
    document.addEventListener("keydown", this.handleKeyDown)
  }

  disconnect() {
    this.disposed = true
    document.removeEventListener("keydown", this.handleKeyDown)
  }

  onKeyDown(event) {
    if (event.metaKey || event.ctrlKey || event.altKey) return
    if (document.querySelector("dialog[open]")) return
    const target = event.target
    if (target && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))) return

    if (event.key.toLowerCase() === "n") {
      event.preventDefault()
      this.jumpToNextField()
    }
  }

  async loadPdf() {
    if (!this.pdfUrlValue) return

    try {
      const wasmAssets = this.hasWasmAssetsValue ? this.wasmAssetsValue : null
      const loadingTask = pdfjsLib.getDocument(buildPdfDocumentOptions(this.pdfUrlValue, wasmAssets))
      const pdf = await loadingTask.promise
      if (this.disposed) return

      this.viewportTarget.innerHTML = ""
      this.overlays.clear()
      this.fieldElements.clear()

      for (let pageNumber = 1; pageNumber <= pdf.numPages; pageNumber += 1) {
        const page = await pdf.getPage(pageNumber)
        if (this.disposed) return

        const baseViewport = page.getViewport({ scale: 1 })
        const targetWidth = Math.min(820, Math.max(300, this.viewportTarget.clientWidth - 28))
        const cssScale = targetWidth / baseViewport.width
        const dpr = Math.min(window.devicePixelRatio || 1, 2)
        const renderViewport = page.getViewport({ scale: cssScale * dpr })

        const shell = document.createElement("div")
        shell.className = "dl-page-shell"

        const label = document.createElement("div")
        label.className = "dl-page-label"
        label.textContent = `Page ${pageNumber} of ${pdf.numPages}`

        const stage = document.createElement("div")
        stage.className = "dl-page-stage"
        stage.style.maxWidth = `${Math.round(baseViewport.width * cssScale)}px`

        const canvas = document.createElement("canvas")
        canvas.width = Math.round(renderViewport.width)
        canvas.height = Math.round(renderViewport.height)

        const overlay = document.createElement("div")
        overlay.className = "dl-page-overlay"
        overlay.dataset.page = String(pageNumber)

        stage.appendChild(canvas)
        stage.appendChild(overlay)
        shell.appendChild(label)
        shell.appendChild(stage)
        this.viewportTarget.appendChild(shell)
        this.overlays.set(pageNumber, overlay)

        const context = canvas.getContext("2d")
        await page.render({ canvasContext: context, viewport: renderViewport }).promise
      }

      this.rendered = true
      this.renderFields()
      this.updateProgress()
    } catch (error) {
      if (!this.disposed) {
        this.viewportTarget.textContent = `Unable to load PDF: ${error.message}`
      }
    }
  }

  renderFields() {
    this.overlays.forEach((overlay) => {
      overlay.innerHTML = ""
    })
    this.fieldElements.clear()

    this.fields.forEach((field) => {
      const overlay = this.overlays.get(Number(field.page))
      if (!overlay) return

      const box = document.createElement("div")
      box.className = "dl-signer-field"
      box.dataset.fieldId = String(field.id)
      box.dataset.filled = String(this.isFieldFilled(field))
      this.applyFieldBoxStyles(box, field)

      if (field.field_type === "signature" || field.field_type === "initials") {
        const button = document.createElement("button")
        button.type = "button"
        button.className = "dl-signer-field-btn"
        button.setAttribute("aria-label", field.display_label)
        this.renderSignatureButtonContent(button, field)
        button.addEventListener("click", (event) => this.openSignatureDialog(field, event.currentTarget))
        box.appendChild(button)
      } else if (field.field_type === "checkbox") {
        const label = document.createElement("label")
        label.className = "dl-signer-checkbox-wrap"
        const input = document.createElement("input")
        input.type = "checkbox"
        input.checked = field.value === "true"
        input.setAttribute("aria-label", field.display_label)
        input.addEventListener("change", () => {
          field.value = input.checked ? "true" : "false"
          box.dataset.filled = String(this.isFieldFilled(field))
          this.syncHiddenInputs()
          this.updateProgress()
        })
        label.appendChild(input)
        box.appendChild(label)
      } else {
        const input = document.createElement("input")
        input.type = field.field_type === "date" ? "date" : "text"
        input.className = "dl-signer-inline-input"
        input.value = field.value || ""
        input.placeholder = field.display_label
        input.setAttribute("aria-label", field.display_label)
        input.addEventListener("input", () => {
          field.value = input.value
          box.dataset.filled = String(this.isFieldFilled(field))
          this.syncHiddenInputs()
          this.updateProgress()
        })
        box.appendChild(input)
      }

      overlay.appendChild(box)
      this.fieldElements.set(field.id, box)
    })

    this.renderCompletedFields()
  }

  renderCompletedFields() {
    this.completedFieldsValue.forEach((field) => {
      const overlay = this.overlays.get(Number(field.page))
      if (!overlay) return

      const box = document.createElement("div")
      box.className = "dl-signer-completed-field"
      box.dataset.fieldType = field.field_type
      box.setAttribute("role", "img")
      this.applyFieldBoxStyles(box, field)

      const isSignature = field.field_type === "signature" || field.field_type === "initials"
      const isCheckbox = field.field_type === "checkbox"
      let description = field.value
      let text = field.value || ""

      if (isCheckbox) {
        description = field.value === "true" ? "Checked" : "Not checked"
        text = field.value === "true" ? "\u2713" : ""
      }

      if (isSignature && (field.signature_data || "").startsWith("data:image/png;base64,")) {
        description = ""
        const img = document.createElement("img")
        img.src = field.signature_data
        img.alt = ""
        box.appendChild(img)
      } else {
        box.appendChild(document.createElement("span")).textContent = text
      }

      const subject = description ? `${field.display_label}: ${description}` : field.display_label
      const label = `${subject}, completed by ${field.signer_name}`
      box.setAttribute("aria-label", label)
      box.title = label
      overlay.appendChild(box)
      if (!isCheckbox) this.shrinkTextToFit(box)
    })
  }

  shrinkTextToFit(box) {
    const span = box.querySelector("span")
    if (!span || span.scrollWidth <= span.clientWidth) return

    const fontSize = parseFloat(getComputedStyle(span).fontSize)
    span.style.fontSize = `${Math.max(6, (fontSize * span.clientWidth) / span.scrollWidth)}px`
  }

  applyFieldBoxStyles(el, field) {
    el.style.left = `${field.x * 100}%`
    el.style.top = `${field.y * 100}%`
    el.style.width = `${field.width * 100}%`
    el.style.height = `${field.height * 100}%`
  }

  renderSignatureButtonContent(button, field) {
    button.innerHTML = ""
    if (field.signature_data) {
      const img = document.createElement("img")
      img.src = field.signature_data
      img.alt = field.display_label
      button.appendChild(img)
    } else if (field.value) {
      button.textContent = field.value
    } else {
      button.textContent = field.field_type === "initials" ? "Click to Initial" : "Click to Sign"
    }
  }

  openSignatureDialog(field, opener) {
    const padEl = document.querySelector("[data-controller~='dl-signature-pad']")
    if (!padEl) return

    const padController = this.application.getControllerForElementAndIdentifier(padEl, "dl-signature-pad")
    if (!padController) return

    padController.openForField({
      fieldId: field.id,
      fieldType: field.field_type,
      defaultName: this.signerNameValue,
      opener
    })
  }

  applySignature(event) {
    const { fieldId, dataUrl, typedValue } = event.detail
    const field = this.fields.find((f) => Number(f.id) === Number(fieldId))
    if (!field) return

    field.signature_data = dataUrl
    field.value = typedValue || field.value || this.signerNameValue

    const box = this.fieldElements.get(field.id)
    if (box) {
      box.dataset.filled = String(this.isFieldFilled(field))
      const button = box.querySelector(".dl-signer-field-btn")
      if (button) this.renderSignatureButtonContent(button, field)
    }

    this.syncHiddenInputs()
    this.updateProgress()
  }

  jumpToNextField() {
    const nextField = this.fields.find((f) => f.required && !this.isFieldFilled(f)) || this.fields.find((f) => !this.isFieldFilled(f))
    if (!nextField) {
      if (this.hasConsentCheckboxTarget && !this.consentCheckboxTarget.checked) {
        this.consentCheckboxTarget.scrollIntoView({ behavior: "smooth", block: "center" })
        this.consentCheckboxTarget.focus()
      }
      return
    }

    this.fieldElements.forEach((el) => {
      el.dataset.highlighted = "false"
    })

    const box = this.fieldElements.get(nextField.id)
    if (!box) return

    box.dataset.highlighted = "true"
    box.scrollIntoView({ behavior: "smooth", block: "center" })
    const focusable = box.querySelector("button, input")
    if (focusable) focusable.focus()
  }

  onConsentChange() {
    this.updateProgress()
  }

  disableSubmit() {
    this.submitting = true
    this.updateProgress()
  }

  isFieldFilled(field) {
    if (field.field_type === "signature" || field.field_type === "initials") {
      return Boolean(field.signature_data || (field.value && field.value.trim()))
    }
    if (field.field_type === "checkbox") {
      return field.required ? field.value === "true" : (field.value === "true" || field.value === "false")
    }
    return Boolean(field.value && field.value.trim())
  }

  updateProgress() {
    const requiredFields = this.fields.filter((f) => f.required)
    const completedRequired = requiredFields.filter((f) => this.isFieldFilled(f))

    if (this.hasProgressTextTarget) {
      if (requiredFields.length === 0) {
        this.progressTextTarget.textContent = "Ready to sign"
      } else {
        this.progressTextTarget.textContent = `${completedRequired.length} of ${requiredFields.length} required fields completed`
      }
    }

    if (this.hasJumpBtnTarget) {
      const remaining = requiredFields.length - completedRequired.length
      this.jumpBtnTarget.textContent = remaining > 0 ? `Next Field (${remaining} left)` : "All Fields Completed"
    }

    if (this.hasSubmitBtnTarget) {
      const consented = !this.hasConsentCheckboxTarget || this.consentCheckboxTarget.checked
      const keyReady = !this.selectedSigningKey() || (this.hasKeySignatureInputTarget && this.keySignatureInputTarget.value.trim().length > 0)
      const secondaryReady = !this.selectedSecondarySigningKey() || (this.hasSecondaryKeySignatureInputTarget && this.secondaryKeySignatureInputTarget.value.trim().length > 0)
      this.submitBtnTarget.disabled = this.submitting || !(this.rendered && completedRequired.length === requiredFields.length && consented && keyReady && secondaryReady)
    }
  }

  selectedSigningKey() {
    if (!this.hasSigningKeySelectTarget || !this.signingKeySelectTarget.value) return null
    const id = Number(this.signingKeySelectTarget.value)
    return (this.signingKeysValue || []).find((k) => Number(k.id) === id) || null
  }

  selectedSecondarySigningKey() {
    if (!this.hasSecondarySigningKeySelectTarget || !this.secondarySigningKeySelectTarget.value) return null
    const id = Number(this.secondarySigningKeySelectTarget.value)
    return (this.signingKeysValue || []).find((k) => Number(k.id) === id) || null
  }

  async onSigningKeyChange() {
    const key = this.selectedSigningKey()
    this.clearKeySignatureFields()

    if (!this.hasKeySignPanelTarget) return
    if (!key) {
      if (this.hasSecondarySigningKeySelectTarget) this.secondarySigningKeySelectTarget.value = ""
      if (this.hasSecondaryDetachedKeyWrapTarget) this.secondaryDetachedKeyWrapTarget.classList.add("dl-hidden")
      this.keySignPanelTarget.classList.add("dl-hidden")
      this.updateProgress()
      return
    }

    this.keySignPanelTarget.classList.remove("dl-hidden")
    this.syncKeyPanelVisibility()

    await this.refreshCanonicalPayload()
    this.updateProgress()
  }

  onSecondaryKeyChange() {
    if (this.hasSecondaryKeySignatureInputTarget) this.secondaryKeySignatureInputTarget.value = ""
    this.syncKeyPanelVisibility()
    this.updateProgress()
  }

  syncKeyPanelVisibility() {
    const key = this.selectedSigningKey()
    const secondary = this.selectedSecondarySigningKey()
    const isWebAuthn = key && key.key_type === "webauthn_es256"
    if (this.hasPasskeyActionWrapTarget) this.passkeyActionWrapTarget.classList.toggle("dl-hidden", !isWebAuthn)
    if (this.hasDetachedKeyWrapTarget) this.detachedKeyWrapTarget.classList.toggle("dl-hidden", Boolean(isWebAuthn))
    if (this.hasKeyPayloadWrapTarget) this.keyPayloadWrapTarget.classList.toggle("dl-hidden", Boolean(isWebAuthn && !secondary))
    if (this.hasSecondaryDetachedKeyWrapTarget) this.secondaryDetachedKeyWrapTarget.classList.toggle("dl-hidden", !secondary)
  }

  async signWithPasskey() {
    const key = this.selectedSigningKey()
    if (!key || key.key_type !== "webauthn_es256") return

    if (!window.PublicKeyCredential || !navigator.credentials) {
      this.setKeyStatus("Passkey signing is not supported in this browser.", true)
      return
    }

    try {
      const payloadJson = await this.refreshCanonicalPayload({ reuseExisting: true })
      const challengeBuffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(payloadJson))
      const publicKeyOptions = {
        challenge: new Uint8Array(challengeBuffer),
        rpId: this.rpIdValue || window.location.hostname,
        userVerification: "preferred",
        timeout: 60000
      }

      if (key.credential_id) {
        publicKeyOptions.allowCredentials = [{
          type: "public-key",
          id: this.fromBase64Url(key.credential_id)
        }]
      }

      this.setKeyStatus("Confirm the passkey prompt in your browser...")
      const assertion = await navigator.credentials.get({ publicKey: publicKeyOptions })
      if (!assertion || !assertion.response) {
        this.setKeyStatus("Passkey did not return a signature assertion.", true)
        return
      }

      if (this.hasKeySignatureInputTarget) {
        this.keySignatureInputTarget.value = this.toBase64(new Uint8Array(assertion.response.signature))
      }
      if (this.hasAuthenticatorDataInputTarget) {
        this.authenticatorDataInputTarget.value = this.toBase64(new Uint8Array(assertion.response.authenticatorData))
      }
      if (this.hasClientDataInputTarget) {
        this.clientDataInputTarget.value = new TextDecoder().decode(assertion.response.clientDataJSON)
      }

      this.setKeyStatus("Passkey signature ready. Click Finish and Sign to submit.")
      this.updateProgress()
    } catch (error) {
      this.setKeyStatus(`Passkey signing canceled or failed: ${error.message}`, true)
    }
  }

  async refreshCanonicalPayload({ reuseExisting = false } = {}) {
    const fieldPayload = this.fields.map((field) => ({
      id: Number(field.id),
      signature_data: field.signature_data || null,
      value: field.value || ""
    }))
    const fieldsHashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(fieldPayload)))
    const fieldsSha256 = Array.from(new Uint8Array(fieldsHashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("")

    if (reuseExisting && this.hasKeyPayloadInputTarget && this.keyPayloadInputTarget.value.trim().length > 0) {
      try {
        const existing = JSON.parse(this.keyPayloadInputTarget.value)
        if (
          existing &&
          existing.fields_sha256 === fieldsSha256 &&
          existing.original_sha256 === (this.originalSha256Value || "") &&
          existing.package_merkle_root === (this.packageMerkleRootValue || "")
        ) {
          return this.keyPayloadInputTarget.value
        }
      } catch (_error) {
      }
    }

    const canonicalPayload = JSON.stringify({
      consented: true,
      consented_at: new Date().toISOString(),
      fields_sha256: fieldsSha256,
      original_sha256: this.originalSha256Value || "",
      package_merkle_root: this.packageMerkleRootValue || "",
      role: this.signerRoleValue || "",
      signature_request_id: Number(this.signatureRequestIdValue),
      signer_email: this.signerEmailValue || "",
      signer_id: Number(this.signerIdValue)
    })

    if (this.hasKeyPayloadInputTarget) {
      this.keyPayloadInputTarget.value = canonicalPayload
    }
    if (this.hasSecondaryKeySignatureInputTarget) {
      this.secondaryKeySignatureInputTarget.value = ""
    }
    return canonicalPayload
  }

  clearKeySignatureFields() {
    if (this.hasKeySignatureInputTarget) this.keySignatureInputTarget.value = ""
    if (this.hasSecondaryKeySignatureInputTarget) this.secondaryKeySignatureInputTarget.value = ""
    if (this.hasAuthenticatorDataInputTarget) this.authenticatorDataInputTarget.value = ""
    if (this.hasClientDataInputTarget) this.clientDataInputTarget.value = ""
    if (this.hasKeySignStatusTarget) {
      this.keySignStatusTarget.textContent = ""
      this.keySignStatusTarget.classList.add("dl-hidden")
      this.keySignStatusTarget.classList.remove("dl-errors")
    }
  }

  setKeyStatus(message, isError = false) {
    if (!this.hasKeySignStatusTarget) return
    this.keySignStatusTarget.textContent = message
    this.keySignStatusTarget.classList.toggle("dl-errors", isError)
    this.keySignStatusTarget.classList.remove("dl-hidden")
  }

  toBase64(bytes) {
    let binary = ""
    bytes.forEach((b) => { binary += String.fromCharCode(b) })
    return btoa(binary)
  }

  fromBase64Url(value) {
    const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4)
    const binary = atob(padded)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
    return bytes
  }

  syncHiddenInputs() {
    if (this.selectedSigningKey()) {
      this.clearKeySignatureFields()
      this.refreshCanonicalPayload()
    }
    if (!this.hasHiddenInputsTarget) return
    this.hiddenInputsTarget.innerHTML = ""

    this.fields.forEach((field) => {
      const valInput = document.createElement("input")
      valInput.type = "hidden"
      valInput.name = `fields[${field.id}][value]`
      valInput.value = field.value || ""
      this.hiddenInputsTarget.appendChild(valInput)

      if (field.signature_data) {
        const sigInput = document.createElement("input")
        sigInput.type = "hidden"
        sigInput.name = `fields[${field.id}][signature_data]`
        sigInput.value = field.signature_data
        this.hiddenInputsTarget.appendChild(sigInput)
      }
    })

    this.dispatch("fieldsChanged")
  }
}
