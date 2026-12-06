import { Controller } from "@hotwired/stimulus"

export default class extends Controller {
  static targets = [
    "dialog",
    "title",
    "drawTab",
    "typeTab",
    "photoTab",
    "savedTab",
    "drawPanel",
    "typePanel",
    "photoPanel",
    "savedPanel",
    "canvas",
    "typedInput",
    "typedPreview",
    "photoInput",
    "thresholdInput",
    "thresholdValue",
    "photoPreview",
    "savedOption",
    "error"
  ]

  connect() {
    this.mode = "draw"
    this.drawing = false
    this.hasStrokes = false
    this.activeFieldId = null
    this.activeFieldType = "signature"
    this.opener = null
    this.sourceImage = null
    this.extractedPhotoDataUrl = ""
    this.selectedSaved = null

    this.handleBeforeCache = () => this.close()
    document.addEventListener("turbo:before-cache", this.handleBeforeCache)
  }

  disconnect() {
    document.removeEventListener("turbo:before-cache", this.handleBeforeCache)
  }

  openForField({ fieldId, fieldType, defaultName, opener }) {
    this.activeFieldId = fieldId
    this.activeFieldType = fieldType || "signature"
    this.opener = opener || document.activeElement
    this.selectedSaved = null
    this.savedOptionTargets.forEach((el) => el.setAttribute("aria-pressed", "false"))
    this.clearError()

    if (this.hasTitleTarget) {
      this.titleTarget.textContent = this.activeFieldType === "initials" ? "Add Initials" : "Add Signature"
    }

    if (this.hasTypedInputTarget) {
      const suggestion = this.activeFieldType === "initials"
        ? (defaultName || "").split(/\s+/).filter(Boolean).map((p) => p[0].toUpperCase()).join("")
        : (defaultName || "")
      this.typedInputTarget.value = suggestion
      this.updatePreview()
    }

    this.selectDraw()
    this.dialogTarget.showModal()
    this.setupCanvas()
  }

  close() {
    if (this.hasDialogTarget && this.dialogTarget.open) {
      this.dialogTarget.close()
    }
    if (this.opener && typeof this.opener.focus === "function" && document.contains(this.opener)) {
      this.opener.focus()
    }
  }

  backdropClose(event) {
    if (event.target === this.dialogTarget) {
      this.close()
    }
  }

  selectMode(mode) {
    this.mode = mode
    const tabs = [
      ["draw", this.hasDrawTabTarget ? this.drawTabTarget : null, this.hasDrawPanelTarget ? this.drawPanelTarget : null],
      ["type", this.hasTypeTabTarget ? this.typeTabTarget : null, this.hasTypePanelTarget ? this.typePanelTarget : null],
      ["photo", this.hasPhotoTabTarget ? this.photoTabTarget : null, this.hasPhotoPanelTarget ? this.photoPanelTarget : null],
      ["saved", this.hasSavedTabTarget ? this.savedTabTarget : null, this.hasSavedPanelTarget ? this.savedPanelTarget : null]
    ]

    tabs.forEach(([name, tab, panel]) => {
      const active = name === mode
      if (tab) tab.setAttribute("aria-selected", String(active))
      if (panel) panel.classList.toggle("dl-hidden", !active)
    })
    this.clearError()
  }

  selectDraw() {
    this.selectMode("draw")
  }

  selectType() {
    this.selectMode("type")
    if (this.hasTypedInputTarget) this.typedInputTarget.focus()
  }

  selectPhoto() {
    this.selectMode("photo")
  }

  selectSaved() {
    this.selectMode("saved")
  }

  chooseSaved(event) {
    const btn = event.currentTarget
    this.savedOptionTargets.forEach((el) => el.setAttribute("aria-pressed", String(el === btn)))
    this.selectedSaved = {
      dataUrl: btn.dataset.signatureData || "",
      typedValue: btn.dataset.textValue || ""
    }
    this.clearError()
  }

  onPhotoSelected(event) {
    this.sourceImage = null
    this.extractedPhotoDataUrl = ""
    if (this.hasPhotoPreviewTarget) {
      this.photoPreviewTarget.src = ""
      this.photoPreviewTarget.classList.add("dl-hidden")
    }
    this.clearError()

    const file = event.target.files?.[0]
    if (!file) return

    const reader = new FileReader()
    reader.onload = () => {
      const img = new Image()
      img.onload = () => {
        this.sourceImage = img
        this.processWetInkPhoto()
      }
      img.onerror = () => {
        this.sourceImage = null
        this.extractedPhotoDataUrl = ""
        this.showError("Unable to read that image file. Try a PNG or JPEG photo.")
      }
      img.src = reader.result
    }
    reader.readAsDataURL(file)
  }

  onThresholdChange() {
    if (this.hasThresholdValueTarget && this.hasThresholdInputTarget) {
      this.thresholdValueTarget.textContent = this.thresholdInputTarget.value
    }
    if (this.sourceImage) {
      this.processWetInkPhoto()
    }
  }

  processWetInkPhoto() {
    if (!this.sourceImage) return
    const threshold = this.hasThresholdInputTarget ? Number(this.thresholdInputTarget.value) : 200

    const maxDim = 1200
    const scale = Math.min(1, maxDim / Math.max(this.sourceImage.width, this.sourceImage.height))
    const width = Math.max(1, Math.round(this.sourceImage.width * scale))
    const height = Math.max(1, Math.round(this.sourceImage.height * scale))

    const work = document.createElement("canvas")
    work.width = width
    work.height = height
    const ctx = work.getContext("2d", { willReadFrequently: true })
    ctx.fillStyle = "#ffffff"
    ctx.fillRect(0, 0, width, height)
    ctx.drawImage(this.sourceImage, 0, 0, width, height)

    const imgData = ctx.getImageData(0, 0, width, height)
    const data = imgData.data

    let minX = width
    let minY = height
    let maxX = -1
    let maxY = -1

    for (let y = 0; y < height; y += 1) {
      for (let x = 0; x < width; x += 1) {
        const idx = (y * width + x) * 4
        const r = data[idx]
        const g = data[idx + 1]
        const b = data[idx + 2]
        const lum = 0.299 * r + 0.587 * g + 0.114 * b
        const chroma = Math.max(r, g, b) - Math.min(r, g, b)
        const effectiveLum = lum - chroma * 0.45
        if (effectiveLum >= threshold) {
          data[idx + 3] = 0
        } else {
          const featherStart = threshold - 28
          const alpha = effectiveLum <= featherStart
            ? 255
            : Math.round(((threshold - effectiveLum) / 28) * 255)
          data[idx + 3] = Math.min(255, Math.max(0, alpha))

          if (data[idx + 3] > 24) {
            if (x < minX) minX = x
            if (y < minY) minY = y
            if (x > maxX) maxX = x
            if (y > maxY) maxY = y
          }
        }
      }
    }

    ctx.putImageData(imgData, 0, 0)

    if (maxX < minX || maxY < minY) {
      this.extractedPhotoDataUrl = ""
      if (this.hasPhotoPreviewTarget) this.photoPreviewTarget.classList.add("dl-hidden")
      this.showError("No ink strokes detected at this threshold. Raise the threshold slider to capture lighter ink.")
      return
    }

    const pad = 8
    const cropX = Math.max(0, minX - pad)
    const cropY = Math.max(0, minY - pad)
    const cropW = Math.min(width - cropX, (maxX - minX + 1) + pad * 2)
    const cropH = Math.min(height - cropY, (maxY - minY + 1) + pad * 2)

    const out = document.createElement("canvas")
    out.width = cropW
    out.height = cropH
    out.getContext("2d").drawImage(work, cropX, cropY, cropW, cropH, 0, 0, cropW, cropH)

    const dataUrl = out.toDataURL("image/png")
    const base64Body = dataUrl.slice("data:image/png;base64,".length)
    const estimatedBytes = Math.floor((base64Body.length * 3) / 4)
    if (estimatedBytes > 512 * 1024) {
      this.extractedPhotoDataUrl = ""
      if (this.hasPhotoPreviewTarget) this.photoPreviewTarget.classList.add("dl-hidden")
      this.showError("Extracted signature exceeds the 512 KB limit. Lower the paper threshold slider or crop closer to your signature.")
      return
    }

    this.extractedPhotoDataUrl = dataUrl
    this.clearError()

    if (this.hasPhotoPreviewTarget) {
      this.photoPreviewTarget.src = this.extractedPhotoDataUrl
      this.photoPreviewTarget.classList.remove("dl-hidden")
    }
  }

  setupCanvas() {
    const canvas = this.canvasTarget
    const rect = canvas.getBoundingClientRect()
    const dpr = window.devicePixelRatio || 1
    const width = Math.max(rect.width, 320)
    const height = Math.max(rect.height, 160)

    canvas.width = Math.round(width * dpr)
    canvas.height = Math.round(height * dpr)

    const ctx = canvas.getContext("2d")
    ctx.scale(dpr, dpr)
    ctx.lineCap = "round"
    ctx.lineJoin = "round"
    ctx.lineWidth = 2.4
    ctx.strokeStyle = "#111827"
    this.ctx = ctx
    this.hasStrokes = false
  }

  pointerDown(event) {
    event.preventDefault()
    this.canvasTarget.setPointerCapture(event.pointerId)
    const pt = this.canvasPoint(event)
    this.drawing = true
    this.hasStrokes = true
    this.clearError()
    this.ctx.beginPath()
    this.ctx.moveTo(pt.x, pt.y)
    this.ctx.lineTo(pt.x + 0.1, pt.y + 0.1)
    this.ctx.stroke()
  }

  pointerMove(event) {
    if (!this.drawing) return
    event.preventDefault()
    const pt = this.canvasPoint(event)
    this.ctx.lineTo(pt.x, pt.y)
    this.ctx.stroke()
  }

  pointerUp(event) {
    if (!this.drawing) return
    this.drawing = false
    if (this.canvasTarget.hasPointerCapture(event.pointerId)) {
      this.canvasTarget.releasePointerCapture(event.pointerId)
    }
  }

  clear() {
    if (!this.ctx) return
    const canvas = this.canvasTarget
    this.ctx.save()
    this.ctx.setTransform(1, 0, 0, 1, 0, 0)
    this.ctx.clearRect(0, 0, canvas.width, canvas.height)
    this.ctx.restore()
    this.hasStrokes = false
    this.clearError()
  }

  updatePreview() {
    if (!this.hasTypedPreviewTarget) return
    this.typedPreviewTarget.textContent = this.typedInputTarget.value.trim() || "Signature Preview"
    this.clearError()
  }

  apply() {
    let dataUrl = ""
    let typedValue = ""

    if (this.mode === "draw") {
      if (!this.hasStrokes) {
        this.showError("Draw your signature or switch to another tab.")
        return
      }
      dataUrl = this.canvasTarget.toDataURL("image/png")
    } else if (this.mode === "type") {
      typedValue = this.typedInputTarget.value.trim()
      if (!typedValue) {
        this.showError("Enter your name or initials to apply.")
        return
      }
      dataUrl = this.renderTypedSignaturePng(typedValue)
    } else if (this.mode === "photo") {
      if (!this.extractedPhotoDataUrl) {
        this.showError("Upload a photo of your signature on white paper first.")
        return
      }
      dataUrl = this.extractedPhotoDataUrl
    } else if (this.mode === "saved") {
      if (!this.selectedSaved || (!this.selectedSaved.dataUrl && !this.selectedSaved.typedValue)) {
        this.showError("Select one of your saved signatures.")
        return
      }
      dataUrl = this.selectedSaved.dataUrl || this.renderTypedSignaturePng(this.selectedSaved.typedValue)
      typedValue = this.selectedSaved.typedValue
    }

    this.dispatch("apply", {
      detail: {
        fieldId: this.activeFieldId,
        dataUrl,
        typedValue
      }
    })

    this.close()
  }

  renderTypedSignaturePng(text) {
    const offscreen = document.createElement("canvas")
    offscreen.width = 640
    offscreen.height = 180
    const ctx = offscreen.getContext("2d")
    ctx.clearRect(0, 0, offscreen.width, offscreen.height)
    ctx.fillStyle = "#111827"
    ctx.textAlign = "center"
    ctx.textBaseline = "middle"

    let fontSize = 72
    while (fontSize > 24) {
      ctx.font = `italic ${fontSize}px Georgia, "Times New Roman", serif`
      if (ctx.measureText(text).width <= offscreen.width - 40) break
      fontSize -= 4
    }

    ctx.fillText(text, offscreen.width / 2, offscreen.height / 2)
    return offscreen.toDataURL("image/png")
  }

  canvasPoint(event) {
    const rect = this.canvasTarget.getBoundingClientRect()
    return {
      x: event.clientX - rect.left,
      y: event.clientY - rect.top
    }
  }

  showError(message) {
    if (!this.hasErrorTarget) return
    this.errorTarget.textContent = message
    this.errorTarget.classList.remove("dl-hidden")
  }

  clearError() {
    if (!this.hasErrorTarget) return
    this.errorTarget.textContent = ""
    this.errorTarget.classList.add("dl-hidden")
  }
}
