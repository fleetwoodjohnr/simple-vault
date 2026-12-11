// Previews decrypted bytes without running anything in them: no HTML is injected, images and
// media come from in-memory blob URLs, and the CSP forbids network access and scripts.

import { useEffect, useRef, useState, type ReactNode } from 'react'

const IMAGE: Record<string, string> = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp', svg: 'image/svg+xml' }
const AUDIO: Record<string, string> = { mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg', flac: 'audio/flac', m4a: 'audio/mp4' }
const VIDEO: Record<string, string> = { mp4: 'video/mp4', webm: 'video/webm', ogv: 'video/ogg', mov: 'video/quicktime' }
const TEXT = new Set('txt log csv tsv json xml yaml yml toml ini conf cfg env sh py rs js ts tsx jsx c h cpp java go rb php sql css html htm pem pub md markdown'.split(' '))

export const extension = (name: string) => name.slice(name.lastIndexOf('.') + 1).toLowerCase()
export const canPreview = (name: string) => {
  const e = extension(name)
  return e in IMAGE || e in AUDIO || e in VIDEO || e === 'pdf' || TEXT.has(e) || !name.includes('.')
}

export function Preview({ name, load }: { name: string; load: () => Promise<ArrayBuffer> }) {
  const [data, setData] = useState<ArrayBuffer | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    let live = true
    setData(null)
    setError('')
    load().then(
      (d) => live && setData(d),
      (e) => live && setError(e?.message ?? String(e))
    )
    return () => {
      live = false
    }
  }, [name])
  if (error) return <p className="p-4 text-[13px] text-danger">{error}</p>
  if (!data) return <p className="p-4 text-[13px] text-text-3">Decrypting…</p>
  const e = extension(name)
  if (e in IMAGE) return <Blob data={data} type={IMAGE[e]} render={(url) => <img src={url} alt={name} className="mx-auto max-h-[65vh] max-w-full object-contain" />} />
  if (e in AUDIO) return <Blob data={data} type={AUDIO[e]} render={(url) => <audio src={url} controls className="w-full" />} />
  if (e in VIDEO) return <Blob data={data} type={VIDEO[e]} render={(url) => <video src={url} controls className="max-h-[65vh] w-full" />} />
  if (e === 'pdf') return <Pdf data={data} />
  const text = new TextDecoder().decode(data.slice(0, 1 << 20))
  if (!TEXT.has(e) && text.includes('\0')) return <p className="p-4 text-[13px] text-text-2">This file type cannot be previewed.</p>
  return (
    <div className="select-text">
      {e === 'md' || e === 'markdown' ? <Markdown text={text} /> : <pre className="whitespace-pre-wrap break-words font-mono text-[12px] leading-relaxed">{text}</pre>}
      {data.byteLength > 1 << 20 && <p className="mt-2 text-[12px] text-text-3">Only the first megabyte is shown.</p>}
    </div>
  )
}

function Blob({ data, type, render }: { data: ArrayBuffer; type: string; render: (url: string) => ReactNode }) {
  const [url, setUrl] = useState('')
  useEffect(() => {
    const next = URL.createObjectURL(new window.Blob([data], { type }))
    setUrl(next)
    return () => URL.revokeObjectURL(next)
  }, [data, type])
  return url ? <>{render(url)}</> : null
}

/** Pages are drawn to canvases: links, forms and scripts in the document do nothing. */
function Pdf({ data }: { data: ArrayBuffer }) {
  const host = useRef<HTMLDivElement>(null)
  const [note, setNote] = useState('Rendering…')
  useEffect(() => {
    let live = true
    let destroy = () => {}
    void (async () => {
      const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs')
      pdfjs.GlobalWorkerOptions.workerSrc = (await import('pdfjs-dist/legacy/build/pdf.worker.min.mjs?url')).default
      // No WebAssembly: the CSP forbids it, and the JavaScript decoders are enough for a preview.
      const task = pdfjs.getDocument({ data: new Uint8Array(data.slice(0)), enableXfa: false, useWasm: false })
      destroy = () => void task.destroy()
      const doc = await task.promise
      const pages = Math.min(doc.numPages, 50)
      for (let n = 1; n <= pages && live; n++) {
        const page = await doc.getPage(n)
        const viewport = page.getViewport({ scale: 1.4 })
        const canvas = document.createElement('canvas')
        canvas.width = viewport.width
        canvas.height = viewport.height
        canvas.className = 'mx-auto mb-3 max-w-full border border-border bg-white'
        canvas.setAttribute('aria-label', `Page ${n}`)
        await page.render({ canvas, viewport }).promise
        if (live) host.current?.append(canvas)
      }
      if (live) setNote(doc.numPages > pages ? `The first ${pages} of ${doc.numPages} pages are shown.` : '')
    })().catch((e) => live && setNote(`Cannot show this PDF: ${e?.message ?? e}`))
    return () => {
      live = false
      destroy()
      host.current?.replaceChildren()
    }
  }, [data])
  return (
    <div>
      <div ref={host} />
      <p className="text-[12px] text-text-3">{note}</p>
    </div>
  )
}

function inline(text: string): ReactNode[] {
  // Links are shown as text with their address; nothing is clickable.
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)/g).map((part, i) => {
    if (part.startsWith('`') && part.length > 2) return <code key={i} className="rounded bg-hover px-1 font-mono text-[12px]">{part.slice(1, -1)}</code>
    if (part.startsWith('**') && part.length > 4) return <strong key={i}>{part.slice(2, -2)}</strong>
    if (part.startsWith('*') && part.length > 2) return <em key={i}>{part.slice(1, -1)}</em>
    return part
  })
}

/** Headings, lists, code blocks and emphasis; everything else is plain text. */
export function Markdown({ text }: { text: string }) {
  const out: ReactNode[] = []
  let code: string[] | null = null
  text.split('\n').forEach((line, i) => {
    if (line.startsWith('```')) {
      if (code) out.push(<pre key={i} className="my-2 overflow-x-auto rounded-lg bg-hover p-3 font-mono text-[12px]">{code.join('\n')}</pre>)
      code = code ? null : []
    } else if (code) code.push(line)
    else {
      const h = /^(#{1,6})\s+(.*)/.exec(line)
      const li = /^\s*(?:[-*+]|\d+\.)\s+(.*)/.exec(line)
      if (h) out.push(<p key={i} className="mb-1 mt-3 font-semibold" style={{ fontSize: Math.max(13, 22 - h[1].length * 3) }}>{inline(h[2])}</p>)
      else if (li) out.push(<p key={i} className="ml-4 list-item list-disc text-[13px]">{inline(li[1])}</p>)
      else out.push(<p key={i} className="min-h-2 text-[13px] leading-relaxed">{inline(line)}</p>)
    }
  })
  if (code) out.push(<pre key="open" className="font-mono text-[12px]">{(code as string[]).join('\n')}</pre>)
  return <div>{out}</div>
}
