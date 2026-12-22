# Sauron detector

Headless-browser technology detection. It runs Wappalyzer's own driver and
fingerprints in Chromium, so it reads what only exists once the page runs
(`window.next.version`, `jQuery.fn.jquery`...), which the static fingerprint and
httpx cannot.

- **Off by default.** Turn it on in Settings ("Read technology versions with a browser").
  The `tech` module then asks it for the host of each scan; what it reads fills in
  technologies and versions, and never overrides a version a scan measured.
- **Walled off.** Own network (shared only with the backend), no `.env`, no database,
  read-only filesystem, no capabilities. Every request the browser makes goes through
  a filtering proxy ([proxy.js](proxy.js)) that resolves the host itself and refuses
  private, loopback, link-local and metadata addresses, then connects to the address
  it vetted (so redirects, subresources and DNS rebinding cannot reach the inside).
- **API.** `POST /detect {"url": "https://host"}` and `GET /health`, only inside the
  compose network.
- **Licence.** The `wappalyzer` npm package (engine and fingerprints) is GPL-3.0. It is
  downloaded when the image is built and is not part of this repository, which is
  Apache-2.0. If you distribute the built image, the GPL applies to that component.
