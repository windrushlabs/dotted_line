import { Controller } from "@hotwired/stimulus"

function toBase64(bytes) {
  let binary = ""
  bytes.forEach((b) => { binary += String.fromCharCode(b) })
  return btoa(binary)
}

function fromBase64Url(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export default class extends Controller {
  static targets = ["keySelect", "passkeyWrap", "detachedWrap", "passkeySignatureInput", "detachedSignatureInput", "authenticatorDataInput", "clientDataInput", "status", "form"]
  static values = {
    challengeUrl: String,
    rpId: String,
    keys: Array
  }

  connect() {
    this.onKeyChange()
  }

  onKeyChange() {
    const key = this.selectedKey()
    const isWebAuthn = Boolean(key && key.key_type === "webauthn_es256")
    if (this.hasPasskeyWrapTarget) this.passkeyWrapTarget.classList.toggle("dl-hidden", !isWebAuthn)
    if (this.hasDetachedWrapTarget) this.detachedWrapTarget.classList.toggle("dl-hidden", isWebAuthn)
    if (this.hasPasskeySignatureInputTarget) this.passkeySignatureInputTarget.disabled = !isWebAuthn
    if (this.hasDetachedSignatureInputTarget) this.detachedSignatureInputTarget.disabled = isWebAuthn
  }

  selectedKey() {
    if (!this.hasKeySelectTarget || !this.keySelectTarget.value) return null
    const id = Number(this.keySelectTarget.value)
    return (this.keysValue || []).find((k) => Number(k.id) === id) || null
  }

  async authenticateWithPasskey(event) {
    event.preventDefault()
    const key = this.selectedKey()
    if (!key || key.key_type !== "webauthn_es256") return

    if (!window.PublicKeyCredential || !navigator.credentials) {
      this.setStatus("Passkey authentication is not supported in this browser.", true)
      return
    }

    try {
      this.setStatus("Requesting authentication challenge...")
      const csrf = document.querySelector('meta[name="csrf-token"]')?.content
      const resp = await fetch(this.challengeUrlValue, {
        method: "POST",
        headers: {
          "Accept": "application/json",
          "X-CSRF-Token": csrf || ""
        },
        credentials: "same-origin"
      })
      const body = await resp.json()
      if (!resp.ok || !body.payload_json) {
        this.setStatus(body.error || "Unable to issue challenge.", true)
        return
      }

      const challengeBuffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body.payload_json))
      const publicKey = {
        challenge: new Uint8Array(challengeBuffer),
        rpId: this.rpIdValue || window.location.hostname,
        userVerification: "preferred",
        timeout: 60000
      }
      if (key.credential_id) {
        publicKey.allowCredentials = [{ type: "public-key", id: fromBase64Url(key.credential_id) }]
      }

      this.setStatus("Confirm your passkey prompt...")
      const assertion = await navigator.credentials.get({ publicKey })
      if (!assertion || !assertion.response) {
        this.setStatus("Passkey assertion failed.", true)
        return
      }

      this.passkeySignatureInputTarget.disabled = false
      this.passkeySignatureInputTarget.value = toBase64(new Uint8Array(assertion.response.signature))
      this.authenticatorDataInputTarget.value = toBase64(new Uint8Array(assertion.response.authenticatorData))
      this.clientDataInputTarget.value = new TextDecoder().decode(assertion.response.clientDataJSON)
      this.formTarget.requestSubmit()
    } catch (error) {
      this.setStatus(`Passkey verification failed: ${error.message}`, true)
    }
  }

  setStatus(message, isError = false) {
    if (!this.hasStatusTarget) return
    this.statusTarget.textContent = message
    this.statusTarget.classList.toggle("dl-errors", isError)
    this.statusTarget.classList.remove("dl-hidden")
  }
}
