export function buildPdfDocumentOptions(pdfUrl, wasmAssets) {
  const options = { url: pdfUrl, withCredentials: true }
  if (wasmAssets && Object.keys(wasmAssets).length > 0) {
    options.wasmUrl = "/"
    options.cMapUrl = "/"
    options.useWorkerFetch = false
    options.BinaryDataFactory = class {
      async fetch({ kind, filename }) {
        if (kind !== "wasmUrl" && kind !== "cMapUrl") {
          throw new Error(`Unsupported binary data kind: ${kind}`)
        }
        const resolvedUrl = wasmAssets[filename]
        if (!resolvedUrl) {
          throw new Error(`Missing bundled PDF.js decoder asset: ${filename}`)
        }
        const response = await fetch(resolvedUrl, { credentials: "same-origin" })
        if (!response.ok) {
          throw new Error(`Failed to fetch PDF.js decoder asset (${response.status}): ${filename}`)
        }
        return new Uint8Array(await response.arrayBuffer())
      }
    }
  }
  return options
}
