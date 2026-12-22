// POST /detect {url} -> the technologies a real browser sees on that page.
// Wappalyzer's own driver runs the page (JavaScript included), so versions that
// live in JS globals (window.next.version, jQuery.fn.jquery...) are read.
'use strict'
const http = require('http')
const Wappalyzer = require('wappalyzer')
const proxy = require('./proxy')

const PORT = Number(process.env.PORT || 8080)
const PROXY_PORT = Number(process.env.PROXY_PORT || 3128)
const MAX_CONCURRENCY = Number(process.env.MAX_CONCURRENCY || 2)
const MAX_WAIT_MS = Number(process.env.MAX_WAIT_MS || 30000)
const HARD_TIMEOUT_MS = MAX_WAIT_MS + 20000
const USER_AGENT = process.env.DETECT_USER_AGENT || 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'

let running = 0
const waiting = []
const slot = () => new Promise((resolve) => {
  const go = () => { running += 1; resolve() }
  running < MAX_CONCURRENCY ? go() : waiting.push(go)
})
const release = () => { running -= 1; const next = waiting.shift(); if (next) next() }

async function detect(url) {
  const driver = new Wappalyzer({ maxWait: MAX_WAIT_MS, userAgent: USER_AGENT, recursive: false, probe: false, debug: false })
  try {
    await driver.init()
    const site = await driver.open(url)
    const results = await site.analyze()
    const out = {}
    for (const t of results.technologies || []) {
      if (!t.name || t.confidence < 50) continue
      out[t.name] = { name: t.name, version: t.version || null, confidence: t.confidence,
                      categories: (t.categories || []).map((c) => c.name) }
    }
    return Object.values(out)
  } finally {
    try { await driver.destroy() } catch { /* the browser is already gone */ }
  }
}

function withTimeout(promise, ms) {
  let timer
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), ms) })])
    .finally(() => clearTimeout(timer))
}

function send(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/health') return send(res, 200, { status: 'ok', running, waiting: waiting.length })
  if (req.method !== 'POST' || req.url !== '/detect') return send(res, 404, { status: 'error', error: 'not found' })
  let raw = ''
  for await (const chunk of req) { raw += chunk; if (raw.length > 4096) return send(res, 413, { status: 'error', error: 'too large' }) }
  let url
  try {
    url = new URL(JSON.parse(raw).url)
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('scheme')
  } catch { return send(res, 400, { status: 'error', error: 'a http(s) url is required' }) }
  await slot()
  try {
    send(res, 200, { status: 'ok', technologies: await withTimeout(detect(url.href), HARD_TIMEOUT_MS) })
  } catch (e) {
    send(res, 200, { status: e.message === 'timeout' ? 'timeout' : 'error', error: String(e.message || e).slice(0, 200), technologies: [] })
  } finally {
    release()
  }
})

proxy.start(PROXY_PORT)
server.listen(PORT, '0.0.0.0', () => console.log(`detector on :${PORT}, filtering proxy on 127.0.0.1:${PROXY_PORT}`))
