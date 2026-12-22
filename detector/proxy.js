// Filtering forward proxy: every request the browser makes goes through here.
// It resolves the host itself, refuses any private / loopback / link-local /
// metadata address, and connects to the address it vetted, so a page cannot
// reach the internal network (redirects, subresources, DNS rebinding included).
'use strict'
const dns = require('dns').promises
const http = require('http')
const net = require('net')

function blockedV4(parts) {
  const [a, b, c] = parts
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||        // carrier-grade NAT
    (a === 169 && b === 254) ||                   // link-local, cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||     // benchmarking
    a >= 224                                      // multicast and reserved
  )
}

function blockedAddress(address) {
  if (net.isIPv4(address)) return blockedV4(address.split('.').map(Number))
  const ip = address.toLowerCase().split('%')[0]
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
  if (mapped) return blockedV4(mapped[1].split('.').map(Number))
  if (ip === '::' || ip === '::1') return true
  const first = parseInt(ip.split(':')[0] || '0', 16)
  return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00
}

// The first address of `host` that is allowed; null when none is, or it does not resolve.
async function vetted(host) {
  const bare = host.replace(/^\[|\]$/g, '')
  if (net.isIP(bare)) return blockedAddress(bare) ? null : bare
  let found
  try { found = await dns.lookup(bare, { all: true }) } catch { return null }
  if (!found.length || found.some((f) => blockedAddress(f.address))) return null
  return found[0].address
}

function split(target, fallbackPort) {
  const m = target.match(/^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/)
  return m ? { host: m[1], port: Number(m[2] || fallbackPort) } : null
}

function start(port, host = '127.0.0.1') {
  const server = http.createServer(async (req, res) => {
    let url
    try { url = new URL(req.url) } catch { res.writeHead(400).end(); return }
    if (url.protocol !== 'http:') { res.writeHead(403).end(); return }
    const address = await vetted(url.hostname)
    if (!address) { res.writeHead(403).end('blocked'); return }
    const upstream = http.request(
      { host: address, port: url.port || 80, method: req.method, path: url.pathname + url.search,
        headers: { ...req.headers, host: url.host } },
      (up) => { res.writeHead(up.statusCode, up.headers); up.pipe(res) },
    )
    upstream.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end() })
    req.pipe(upstream)
  })

  server.on('connect', async (req, client, head) => {
    const target = split(req.url, 443)
    const address = target && (await vetted(target.host))
    if (!address) { client.end('HTTP/1.1 403 Forbidden\r\n\r\n'); return }
    const upstream = net.connect(target.port, address, () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      upstream.write(head)
      upstream.pipe(client)
      client.pipe(upstream)
    })
    upstream.on('error', () => client.destroy())
    client.on('error', () => upstream.destroy())
  })

  server.listen(port, host)
  return server
}

module.exports = { start, blockedAddress, vetted }
