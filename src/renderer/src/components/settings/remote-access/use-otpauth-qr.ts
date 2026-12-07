import { useEffect, useState } from 'react'
import QRCodeBrowser from 'qrcode/lib/browser'

/** The QR image and the manual-entry secret for an otpauth URI; both are dropped when the URI is. */
export function useOtpauthQr(uri: string | null): {
  qrDataUrl: string | null
  secret: string | null
} {
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null)
  const secret = uri ? readSecret(uri) : null

  useEffect(() => {
    setQrDataUrl(null)
    if (!uri) {
      return
    }
    let cancelled = false
    // A failed render shows no QR; the secret text below stays usable, and nothing is logged.
    void QRCodeBrowser.toDataURL(uri, { errorCorrectionLevel: 'M', margin: 2, width: 192 })
      .then((dataUrl) => {
        if (!cancelled) {
          setQrDataUrl(dataUrl)
        }
      })
      .catch(() => undefined)
    return () => {
      cancelled = true
    }
  }, [uri])

  return { qrDataUrl, secret }
}

function readSecret(uri: string): string | null {
  try {
    return new URL(uri).searchParams.get('secret')
  } catch {
    return null
  }
}
