import { Controller } from "@hotwired/stimulus"

function toBase64(bytes) {
  let binary = ""
  bytes.forEach((b) => { binary += String.fromCharCode(b) })
  return btoa(binary)
}

function toBase64Url(bytes) {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function spkiToPem(spkiBuffer) {
  const b64 = toBase64(new Uint8Array(spkiBuffer))
  const lines = b64.match(/.{1,64}/g) || []
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`
}

export default class extends Controller {
  static targets = ["keyType", "publicKeyPem", "credentialId", "ownerEmail", "ownerName", "label", "status"]
  static values = {
    rpId: String,
    rpName: String,
    ownerEmail: String,
    ownerName: String
  }

  async enroll(event) {
    event.preventDefault()

    if (!window.PublicKeyCredential || !navigator.credentials) {
      this.setStatus("Passkey enrollment is not supported in this browser.", true)
      return
    }

    const email = (this.hasOwnerEmailTarget ? this.ownerEmailTarget.value : this.ownerEmailValue || "").trim()
    const name = (this.hasOwnerNameTarget ? this.ownerNameTarget.value : this.ownerNameValue || email).trim()
    if (!email) {
      this.setStatus("Enter an owner email address before enrolling a passkey.", true)
      return
    }

    try {
      this.setStatus("Follow your browser prompt to create a signing passkey...")
      const challenge = crypto.getRandomValues(new Uint8Array(32))
      const userId = crypto.getRandomValues(new Uint8Array(32))
      const rpId = this.rpIdValue || window.location.hostname

      const credential = await navigator.credentials.create({
        publicKey: {
          challenge,
          rp: { id: rpId, name: this.rpNameValue || "DottedLine" },
          user: { id: userId, name: email, displayName: name || email },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { userVerification: "preferred" },
          timeout: 60000
        }
      })

      if (!credential || !credential.response || typeof credential.response.getPublicKey !== "function") {
        this.setStatus("Browser did not expose the passkey public key.", true)
        return
      }

      const spki = credential.response.getPublicKey()
      if (!spki) {
        this.setStatus("Unable to read SPKI public key from the created passkey.", true)
        return
      }

      if (this.hasKeyTypeTarget) this.keyTypeTarget.value = "webauthn_es256"
      if (this.hasPublicKeyPemTarget) this.publicKeyPemTarget.value = spkiToPem(spki)
      if (this.hasCredentialIdTarget) this.credentialIdTarget.value = toBase64Url(new Uint8Array(credential.rawId))
      if (this.hasLabelTarget && !this.labelTarget.value.trim()) {
        this.labelTarget.value = "Browser Passkey"
      }

      this.setStatus("Passkey created. Review the fields and click Register Key to save.")
    } catch (error) {
      this.setStatus(`Passkey enrollment canceled or failed: ${error.message}`, true)
    }
  }

  setStatus(message, isError = false) {
    if (!this.hasStatusTarget) return
    this.statusTarget.textContent = message
    this.statusTarget.classList.toggle("dl-errors", isError)
    this.statusTarget.classList.remove("dl-hidden")
  }
}
