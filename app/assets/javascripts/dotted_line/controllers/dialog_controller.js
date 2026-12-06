import { Controller } from "@hotwired/stimulus"

export default class extends Controller {
  static targets = ["dialog"]

  connect() {
    this.opener = null
    this.handleBeforeCache = () => this.close()
    document.addEventListener("turbo:before-cache", this.handleBeforeCache)
  }

  disconnect() {
    document.removeEventListener("turbo:before-cache", this.handleBeforeCache)
  }

  open(event) {
    this.opener = event?.currentTarget || document.activeElement
    if (this.hasDialogTarget && !this.dialogTarget.open) {
      this.dialogTarget.showModal()
    }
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
}
