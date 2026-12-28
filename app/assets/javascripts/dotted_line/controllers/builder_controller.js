import { Controller } from "@hotwired/stimulus"
import * as pdfjsLib from "pdfjs-dist"
import { buildPdfDocumentOptions } from "dotted_line/pdf_document_options"

const FIELD_DEFAULTS = {
  signature: { width: 0.26, height: 0.065 },
  initials: { width: 0.12, height: 0.055 },
  text: { width: 0.24, height: 0.042 },
  date: { width: 0.18, height: 0.042 },
  checkbox: { width: 0.036, height: 0.03 }
}

const SIGNER_PALETTE = [
  { border: "#1d4ed8", bg: "rgba(29, 78, 216, 0.14)" },
  { border: "#0f766e", bg: "rgba(15, 118, 110, 0.14)" },
  { border: "#7c3aed", bg: "rgba(124, 58, 237, 0.14)" },
  { border: "#b45309", bg: "rgba(180, 83, 9, 0.14)" },
  { border: "#be185d", bg: "rgba(190, 24, 93, 0.14)" }
]

export default class extends Controller {
  static targets = [
    "viewport",
    "toolBtn",
    "signerSelect",
    "roleInput",
    "inspector",
    "inspectorLabel",
    "inspectorRole",
    "inspectorSigner",
    "inspectorRequired",
    "statusText"
  ]

  static values = {
    pdfUrl: String,
    workerUrl: String,
    wasmAssets: Object,
    fieldsUrl: String,
    mode: String,
    fields: Array,
    signers: Array
  }

  connect() {
    this.disposed = false
    this.armedTool = null
    this.selectedFieldId = null
    this.fields = Array.isArray(this.fieldsValue) ? [...this.fieldsValue] : []
    this.signers = Array.isArray(this.signersValue) ? [...this.signersValue] : []
    this.overlays = new Map()
    this.dragState = null

    this.handlePointerMove = this.onPointerMove.bind(this)
    this.handlePointerUp = this.onPointerUp.bind(this)
    this.handleKeyDown = this.onKeyDown.bind(this)

    window.addEventListener("pointermove", this.handlePointerMove)
    window.addEventListener("pointerup", this.handlePointerUp)
    document.addEventListener("keydown", this.handleKeyDown)

    if (this.workerUrlValue) {
      pdfjsLib.GlobalWorkerOptions.workerSrc = this.workerUrlValue
    }

    this.loadPdf()
  }

  disconnect() {
    this.disposed = true
    window.removeEventListener("pointermove", this.handlePointerMove)
    window.removeEventListener("pointerup", this.handlePointerUp)
    document.removeEventListener("keydown", this.handleKeyDown)
  }

  async loadPdf() {
    if (!this.pdfUrlValue) return
    this.setStatus("Loading PDF...")

    try {
      const wasmAssets = this.hasWasmAssetsValue ? this.wasmAssetsValue : null
      const loadingTask = pdfjsLib.getDocument(buildPdfDocumentOptions(this.pdfUrlValue, wasmAssets))
      const pdf = await loadingTask.promise
      if (this.disposed) return

      this.viewportTarget.innerHTML = ""
      this.overlays.clear()

      for (let pageNumber = 1; pageNumber <= pdf.numPages; pageNumber += 1) {
        const page = await pdf.getPage(pageNumber)
        if (this.disposed) return

        const baseViewport = page.getViewport({ scale: 1 })
        const targetWidth = Math.min(820, Math.max(320, this.viewportTarget.clientWidth - 36))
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
        overlay.addEventListener("click", (event) => this.onOverlayClick(event, pageNumber))
        overlay.addEventListener("dragover", (event) => {
          event.preventDefault()
          event.dataTransfer.dropEffect = "copy"
        })
        overlay.addEventListener("drop", (event) => this.onOverlayDrop(event, pageNumber))

        stage.appendChild(canvas)
        stage.appendChild(overlay)
        shell.appendChild(label)
        shell.appendChild(stage)
        this.viewportTarget.appendChild(shell)
        this.overlays.set(pageNumber, overlay)

        const context = canvas.getContext("2d")
        await page.render({ canvasContext: context, viewport: renderViewport }).promise
      }

      this.renderFields()
      this.setStatus(`${pdf.numPages} page${pdf.numPages === 1 ? "" : "s"} ready. Drag a field onto the PDF or click a tool, then click a page.`)
    } catch (error) {
      if (!this.disposed) {
        this.setStatus(`Unable to render PDF: ${error.message}`)
      }
    }
  }

  selectTool(event) {
    const fieldType = event.currentTarget.dataset.fieldType
    this.armedTool = this.armedTool === fieldType ? null : fieldType
    this.syncToolButtons()
  }

  dragToolStart(event) {
    const fieldType = event.currentTarget.dataset.fieldType
    event.dataTransfer.setData("text/plain", fieldType)
    event.dataTransfer.effectAllowed = "copy"
  }

  syncToolButtons() {
    this.toolBtnTargets.forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.fieldType === this.armedTool))
    })
    this.overlays.forEach((overlay) => {
      overlay.dataset.armed = String(Boolean(this.armedTool))
    })
  }

  onOverlayClick(event, pageNumber) {
    if (event.target !== event.currentTarget) return

    if (!this.armedTool) {
      this.selectField(null)
      return
    }

    const rect = event.currentTarget.getBoundingClientRect()
    const relX = (event.clientX - rect.left) / rect.width
    const relY = (event.clientY - rect.top) / rect.height
    this.createFieldAt(this.armedTool, pageNumber, relX, relY)
    this.armedTool = null
    this.syncToolButtons()
  }

  onOverlayDrop(event, pageNumber) {
    event.preventDefault()
    const fieldType = event.dataTransfer.getData("text/plain")
    if (!FIELD_DEFAULTS[fieldType]) return

    const rect = event.currentTarget.getBoundingClientRect()
    const relX = (event.clientX - rect.left) / rect.width
    const relY = (event.clientY - rect.top) / rect.height
    this.createFieldAt(fieldType, pageNumber, relX, relY)
  }

  async createFieldAt(fieldType, pageNumber, relX, relY) {
    const defaults = FIELD_DEFAULTS[fieldType] || FIELD_DEFAULTS.text
    const width = defaults.width
    const height = defaults.height
    const x = this.clamp(relX - width / 2, 0, 1 - width)
    const y = this.clamp(relY - height / 2, 0, 1 - height)

    const payload = {
      field_type: fieldType,
      page: pageNumber,
      x: Number(x.toFixed(4)),
      y: Number(y.toFixed(4)),
      width: Number(width.toFixed(4)),
      height: Number(height.toFixed(4)),
      required: true
    }

    if (this.modeValue === "signature_request") {
      const signerId = this.hasSignerSelectTarget ? this.signerSelectTarget.value : ""
      if (signerId) payload.signer_id = Number(signerId)
    } else {
      const role = this.hasRoleInputTarget ? this.roleInputTarget.value.trim() : ""
      payload.role = role || "Signer"
    }

    const response = await this.jsonRequest(this.fieldsUrlValue, "POST", { field: payload })
    if (!response.ok) {
      this.setStatus("Could not place field. Please try again.")
      return
    }

    const created = await response.json()
    this.fields.push(created)
    this.renderFields()
    this.selectField(created.id)
    this.setStatus(`Added ${created.display_label} field on page ${created.page}.`)
  }

  renderFields() {
    this.overlays.forEach((overlay) => {
      overlay.innerHTML = ""
    })

    this.fields.forEach((field) => {
      const overlay = this.overlays.get(Number(field.page))
      if (!overlay) return

      const el = document.createElement("div")
      el.className = "dl-placed-field"
      el.dataset.fieldId = String(field.id)
      el.dataset.selected = String(field.id === this.selectedFieldId)
      el.tabIndex = 0
      el.setAttribute("role", "button")
      el.setAttribute("aria-label", `${field.display_label} field on page ${field.page}`)

      const palette = this.paletteFor(field)
      el.style.setProperty("--dl-field-color", palette.border)
      el.style.setProperty("--dl-field-bg", palette.bg)
      this.applyFieldBoxStyles(el, field)

      const labelEl = document.createElement("span")
      labelEl.className = "dl-placed-field-label"
      const ownerLabel = field.signer_name || field.role || ""
      labelEl.textContent = ownerLabel ? `${field.display_label} (${ownerLabel})` : field.display_label

      const handle = document.createElement("span")
      handle.className = "dl-resize-handle"
      handle.title = "Resize field"
      handle.addEventListener("pointerdown", (event) => this.startDrag(event, field, el, overlay, "resize"))

      el.addEventListener("pointerdown", (event) => {
        if (event.target === handle) return
        this.startDrag(event, field, el, overlay, "move")
      })

      el.appendChild(labelEl)
      el.appendChild(handle)
      overlay.appendChild(el)
    })

    this.fieldsValue = this.fields
    this.syncFieldlessSigners()
  }

  syncFieldlessSigners() {
    document.querySelectorAll("[data-dl-fieldless-signer-id]").forEach((el) => {
      const signerId = Number(el.dataset.dlFieldlessSignerId)
      el.classList.toggle("dl-hidden", this.fields.some((field) => field.signer_id === signerId))
    })
  }

  applyFieldBoxStyles(el, field) {
    el.style.left = `${field.x * 100}%`
    el.style.top = `${field.y * 100}%`
    el.style.width = `${field.width * 100}%`
    el.style.height = `${field.height * 100}%`
  }

  startDrag(event, field, el, overlay, kind) {
    event.preventDefault()
    event.stopPropagation()
    this.selectField(field.id)

    this.dragState = {
      kind,
      field,
      el,
      overlayRect: overlay.getBoundingClientRect(),
      startX: event.clientX,
      startY: event.clientY,
      origX: field.x,
      origY: field.y,
      origW: field.width,
      origH: field.height,
      moved: false
    }
  }

  onPointerMove(event) {
    if (!this.dragState) return
    const { kind, field, el, overlayRect, startX, startY, origX, origY, origW, origH } = this.dragState
    const dx = (event.clientX - startX) / overlayRect.width
    const dy = (event.clientY - startY) / overlayRect.height

    if (Math.abs(dx) > 0.001 || Math.abs(dy) > 0.001) {
      this.dragState.moved = true
    }

    if (kind === "move") {
      field.x = Number(this.clamp(origX + dx, 0, 1 - field.width).toFixed(4))
      field.y = Number(this.clamp(origY + dy, 0, 1 - field.height).toFixed(4))
    } else {
      field.width = Number(this.clamp(origW + dx, 0.025, 1 - field.x).toFixed(4))
      field.height = Number(this.clamp(origH + dy, 0.02, 1 - field.y).toFixed(4))
    }

    this.applyFieldBoxStyles(el, field)
  }

  async onPointerUp() {
    if (!this.dragState) return
    const { field, moved } = this.dragState
    this.dragState = null

    if (!moved) return

    const response = await this.jsonRequest(`${this.fieldsUrlValue}/${field.id}`, "PATCH", {
      field: { x: field.x, y: field.y, width: field.width, height: field.height }
    })

    if (response.ok) {
      const updated = await response.json()
      this.replaceField(updated)
      this.setStatus("Field position saved.")
    } else {
      this.setStatus("Failed to save field position.")
    }
  }

  selectField(fieldId) {
    this.selectedFieldId = fieldId
    this.overlays.forEach((overlay) => {
      overlay.querySelectorAll(".dl-placed-field").forEach((el) => {
        el.dataset.selected = String(Number(el.dataset.fieldId) === fieldId)
      })
    })

    const field = this.fields.find((f) => f.id === fieldId)
    if (!this.hasInspectorTarget) return

    if (!field) {
      this.inspectorTarget.classList.add("dl-hidden")
      return
    }

    this.inspectorTarget.classList.remove("dl-hidden")
    if (this.hasInspectorLabelTarget) this.inspectorLabelTarget.value = field.label || ""
    if (this.hasInspectorRoleTarget) this.inspectorRoleTarget.value = field.role || ""
    if (this.hasInspectorSignerTarget) this.inspectorSignerTarget.value = field.signer_id ? String(field.signer_id) : ""
    if (this.hasInspectorRequiredTarget) this.inspectorRequiredTarget.checked = Boolean(field.required)
  }

  async saveSelectedField() {
    const field = this.fields.find((f) => f.id === this.selectedFieldId)
    if (!field) return

    const payload = {
      label: this.hasInspectorLabelTarget ? this.inspectorLabelTarget.value : field.label,
      required: this.hasInspectorRequiredTarget ? this.inspectorRequiredTarget.checked : field.required
    }

    if (this.modeValue === "signature_request" && this.hasInspectorSignerTarget) {
      payload.signer_id = this.inspectorSignerTarget.value ? Number(this.inspectorSignerTarget.value) : null
    }

    if (this.hasInspectorRoleTarget) {
      payload.role = this.inspectorRoleTarget.value.trim()
    }

    const response = await this.jsonRequest(`${this.fieldsUrlValue}/${field.id}`, "PATCH", { field: payload })
    if (response.ok) {
      const updated = await response.json()
      this.replaceField(updated)
      this.renderFields()
      this.selectField(updated.id)
      this.setStatus("Field properties updated.")
    } else {
      this.setStatus("Could not update field properties.")
    }
  }

  async deleteSelectedField() {
    const field = this.fields.find((f) => f.id === this.selectedFieldId)
    if (!field) return

    const response = await this.jsonRequest(`${this.fieldsUrlValue}/${field.id}`, "DELETE")
    if (response.ok) {
      this.fields = this.fields.filter((f) => f.id !== field.id)
      this.selectedFieldId = null
      this.renderFields()
      this.selectField(null)
      this.setStatus("Field removed.")
    } else {
      this.setStatus("Could not remove field.")
    }
  }

  onKeyDown(event) {
    if (event.key === "Escape") {
      this.armedTool = null
      this.syncToolButtons()
      this.selectField(null)
      return
    }

    const activeEl = document.activeElement
    const tag = activeEl?.tagName
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || activeEl?.isContentEditable) return

    if ((event.key === "Delete" || event.key === "Backspace") && this.selectedFieldId) {
      event.preventDefault()
      this.deleteSelectedField()
      return
    }

    if (event.metaKey || event.ctrlKey || event.altKey) return

    const shortcutMap = { s: "signature", t: "text", d: "date" }
    const mappedTool = shortcutMap[event.key.toLowerCase()]
    if (mappedTool) {
      event.preventDefault()
      this.armedTool = this.armedTool === mappedTool ? null : mappedTool
      this.syncToolButtons()
      if (this.armedTool) {
        this.setStatus(`Tool armed: ${this.armedTool}. Click a page to place, or press Escape to cancel.`)
      }
    }
  }

  replaceField(updated) {
    this.fields = this.fields.map((f) => (f.id === updated.id ? updated : f))
  }

  paletteFor(field) {
    if (this.modeValue === "signature_request" && field.signer_id) {
      const index = this.signers.findIndex((s) => Number(s.id) === Number(field.signer_id))
      return SIGNER_PALETTE[(index >= 0 ? index : 0) % SIGNER_PALETTE.length]
    }
    const role = (field.role || "Signer").toLowerCase()
    let hash = 0
    for (let i = 0; i < role.length; i += 1) hash = (hash * 31 + role.charCodeAt(i)) % SIGNER_PALETTE.length
    return SIGNER_PALETTE[Math.abs(hash) % SIGNER_PALETTE.length]
  }

  setStatus(message) {
    if (this.hasStatusTextTarget) {
      this.statusTextTarget.textContent = message
    }
  }

  clamp(value, min, max) {
    return Math.min(Math.max(value, min), max)
  }

  jsonRequest(url, method, body) {
    const token = document.querySelector("meta[name='csrf-token']")?.content
    const options = {
      method,
      credentials: "same-origin",
      headers: {
        "Accept": "application/json",
        "X-CSRF-Token": token || ""
      }
    }

    if (body) {
      options.headers["Content-Type"] = "application/json"
      options.body = JSON.stringify(body)
    }

    return fetch(url, options)
  }
}
