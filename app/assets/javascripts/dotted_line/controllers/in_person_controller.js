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

function isoNowUtc() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z")
}

function isoFromTimestamp(timestamp) {
  return new Date(timestamp || Date.now()).toISOString().replace(/\.\d{3}Z$/, "Z")
}

export default class extends Controller {
  static targets = [
    "gpsStatusText",
    "gpsStatusInput",
    "gpsLatInput",
    "gpsLngInput",
    "gpsAccuracyInput",
    "gpsCapturedAtInput",
    "gpsReasonInput",
    "collectorKeySelect",
    "passkeyWrap",
    "detachedWrap",
    "payloadInput",
    "payloadPreview",
    "passkeySignatureInput",
    "detachedSignatureInput",
    "authenticatorDataInput",
    "clientDataInput",
    "attestStatus"
  ]

  static values = {
    signatureRequestId: Number,
    originalSha256: String,
    packageMerkleRoot: String,
    signerId: Number,
    signerEmail: String,
    signerRole: String,
    rpId: String,
    collectorKeys: Array
  }

  connect() {
    this.gpsData = { status: "unavailable", captured_at: isoNowUtc(), reason: "Not yet captured" }
    this.syncGpsInputs()
    this.onCollectorKeyChange()
  }

  captureGps(event) {
    if (event) event.preventDefault()

    if (!navigator.geolocation) {
      this.gpsData = { status: "unavailable", captured_at: isoNowUtc(), reason: "Browser geolocation unavailable" }
      this.syncGpsInputs()
      this.setGpsStatus("Geolocation is not available on this device. This will be recorded on the audit trail.")
      this.clearAttestationSignature()
      this.refreshAttestationPayload()
      return
    }

    this.setGpsStatus("Capturing GPS coordinates...")
    navigator.geolocation.getCurrentPosition(
      (position) => {
        this.gpsData = {
          status: "captured",
          latitude: Number(position.coords.latitude.toFixed(7)),
          longitude: Number(position.coords.longitude.toFixed(7)),
          accuracy_meters: Number(position.coords.accuracy.toFixed(2)),
          captured_at: isoFromTimestamp(position.timestamp)
        }
        this.syncGpsInputs()
        this.setGpsStatus(`Captured: ${this.gpsData.latitude}, ${this.gpsData.longitude} (±${this.gpsData.accuracy_meters}m)`)
        this.clearAttestationSignature()
        this.refreshAttestationPayload()
      },
      (error) => {
        const denied = error.code === error.PERMISSION_DENIED
        this.gpsData = {
          status: denied ? "denied" : "unavailable",
          captured_at: isoNowUtc(),
          reason: error.message || (denied ? "Permission denied" : "Position unavailable")
        }
        this.syncGpsInputs()
        this.setGpsStatus(`Location ${this.gpsData.status}: ${this.gpsData.reason}. Recorded on audit trail.`)
        this.clearAttestationSignature()
        this.refreshAttestationPayload()
      },
      { enableHighAccuracy: true, timeout: 10000, maximumAge: 0 }
    )
  }

  syncGpsInputs() {
    if (this.hasGpsStatusInputTarget) this.gpsStatusInputTarget.value = this.gpsData.status || "unavailable"
    if (this.hasGpsLatInputTarget) this.gpsLatInputTarget.value = this.gpsData.latitude ?? ""
    if (this.hasGpsLngInputTarget) this.gpsLngInputTarget.value = this.gpsData.longitude ?? ""
    if (this.hasGpsAccuracyInputTarget) this.gpsAccuracyInputTarget.value = this.gpsData.accuracy_meters ?? ""
    if (this.hasGpsCapturedAtInputTarget) this.gpsCapturedAtInputTarget.value = this.gpsData.captured_at || ""
    if (this.hasGpsReasonInputTarget) this.gpsReasonInputTarget.value = this.gpsData.reason || ""
  }

  selectedCollectorKey() {
    if (!this.hasCollectorKeySelectTarget || !this.collectorKeySelectTarget.value) return null
    const id = Number(this.collectorKeySelectTarget.value)
    return (this.collectorKeysValue || []).find((k) => Number(k.id) === id) || null
  }

  onCollectorKeyChange() {
    const key = this.selectedCollectorKey()
    const isWebAuthn = Boolean(key && key.key_type === "webauthn_es256")
    if (this.hasPasskeyWrapTarget) this.passkeyWrapTarget.classList.toggle("dl-hidden", !isWebAuthn)
    if (this.hasDetachedWrapTarget) this.detachedWrapTarget.classList.toggle("dl-hidden", isWebAuthn)
    if (this.hasPasskeySignatureInputTarget) this.passkeySignatureInputTarget.disabled = !isWebAuthn
    if (this.hasDetachedSignatureInputTarget) this.detachedSignatureInputTarget.disabled = isWebAuthn
    this.clearAttestationSignature()
    this.refreshAttestationPayload()
  }

  onFieldsChanged() {
    this.clearAttestationSignature()
    this.refreshAttestationPayload()
  }

  clearAttestationSignature() {
    if (this.hasPasskeySignatureInputTarget) this.passkeySignatureInputTarget.value = ""
    if (this.hasDetachedSignatureInputTarget) this.detachedSignatureInputTarget.value = ""
    if (this.hasAuthenticatorDataInputTarget) this.authenticatorDataInputTarget.value = ""
    if (this.hasClientDataInputTarget) this.clientDataInputTarget.value = ""
    if (this.hasAttestStatusTarget) {
      this.attestStatusTarget.textContent = ""
      this.attestStatusTarget.classList.add("dl-hidden")
      this.attestStatusTarget.classList.remove("dl-errors")
    }
  }

  async refreshAttestationPayload() {
    const key = this.selectedCollectorKey()
    if (!key) return ""

    const fields = this.collectSubmittedFields()
    const fieldsHashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(fields)))
    const fieldsSha256 = Array.from(new Uint8Array(fieldsHashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("")

    const sortedGps = {}
    Object.keys(this.gpsData).sort().forEach((k) => {
      if (this.gpsData[k] !== undefined && this.gpsData[k] !== null && this.gpsData[k] !== "") {
        sortedGps[k] = this.gpsData[k]
      }
    })

    const payloadJson = JSON.stringify({
      attested_at: new Date().toISOString(),
      collector_email: key.owner_email,
      consented: true,
      fields_sha256: fieldsSha256,
      gps: sortedGps,
      original_sha256: this.originalSha256Value || "",
      package_merkle_root: this.packageMerkleRootValue || "",
      purpose: "collector_attestation",
      role: this.signerRoleValue || "",
      signature_request_id: Number(this.signatureRequestIdValue),
      signer_email: this.signerEmailValue || "",
      signer_id: Number(this.signerIdValue)
    })

    if (this.hasPayloadInputTarget) this.payloadInputTarget.value = payloadJson
    if (this.hasPayloadPreviewTarget) this.payloadPreviewTarget.value = payloadJson
    return payloadJson
  }

  async attestWithPasskey(event) {
    event.preventDefault()
    const key = this.selectedCollectorKey()
    if (!key || key.key_type !== "webauthn_es256") return

    if (!window.PublicKeyCredential || !navigator.credentials) {
      this.setAttestStatus("Passkey attestation is not supported in this browser.", true)
      return
    }

    try {
      const payloadJson = await this.refreshAttestationPayload()
      const challengeBuffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(payloadJson))
      const publicKey = {
        challenge: new Uint8Array(challengeBuffer),
        rpId: this.rpIdValue || window.location.hostname,
        userVerification: "preferred",
        timeout: 60000
      }
      if (key.credential_id) {
        publicKey.allowCredentials = [{ type: "public-key", id: fromBase64Url(key.credential_id) }]
      }

      this.setAttestStatus("Confirm your collector passkey prompt...")
      const assertion = await navigator.credentials.get({ publicKey })
      if (!assertion || !assertion.response) {
        this.setAttestStatus("Passkey attestation did not return a signature.", true)
        return
      }

      this.passkeySignatureInputTarget.value = toBase64(new Uint8Array(assertion.response.signature))
      this.authenticatorDataInputTarget.value = toBase64(new Uint8Array(assertion.response.authenticatorData))
      this.clientDataInputTarget.value = new TextDecoder().decode(assertion.response.clientDataJSON)
      this.setAttestStatus("Collector passkey attestation signed. Submit to record collection.")
    } catch (error) {
      this.setAttestStatus(`Collector passkey attestation failed: ${error.message}`, true)
    }
  }

  collectSubmittedFields() {
    const hiddenWrap = this.element.querySelector('[data-dl-signer-target="hiddenInputs"]')
    const byId = new Map()
    if (hiddenWrap) {
      hiddenWrap.querySelectorAll("input[type='hidden']").forEach((input) => {
        const match = input.name.match(/^fields\[(\d+)\]\[(value|signature_data)\]$/)
        if (!match) return
        const id = Number(match[1])
        if (!byId.has(id)) byId.set(id, { id, signature_data: null, value: "" })
        const entry = byId.get(id)
        if (match[2] === "value") entry.value = input.value
        if (match[2] === "signature_data") entry.signature_data = input.value || null
      })
    }
    return Array.from(byId.values())
  }

  setGpsStatus(text) {
    if (this.hasGpsStatusTextTarget) this.gpsStatusTextTarget.textContent = text
  }

  setAttestStatus(text, isError = false) {
    if (!this.hasAttestStatusTarget) return
    this.attestStatusTarget.textContent = text
    this.attestStatusTarget.classList.toggle("dl-errors", isError)
    this.attestStatusTarget.classList.remove("dl-hidden")
  }
}
