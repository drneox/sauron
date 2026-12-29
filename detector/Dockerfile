# Sauron — headless-browser technology detector (Wappalyzer engine + fingerprints).
# Runs apart from the backend: it opens third-party pages, so it gets no secrets,
# no database and no route to the rest of the stack (see docker-compose.yml).
# The Wappalyzer package is GPL-3.0 and is fetched here at build time; it is not
# part of the repository.
FROM node:20-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium fonts-liberation ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV PUPPETEER_SKIP_DOWNLOAD=true \
    PUPPETEER_SKIP_CHROMIUM_DOWNLOAD=true \
    CHROMIUM_BIN=/usr/bin/chromium \
    CHROMIUM_DATA_DIR=/tmp/chromium \
    # Every request goes through the filtering proxy; <-loopback> stops Chromium
    # from skipping it for localhost. No --single-process: it crashes on heavy pages.
    # No --user-data-dir: puppeteer then gives every launch its own temporary profile. A shared
    # one made the second of two concurrent browsers fail to start (the profile was locked).
    CHROMIUM_ARGS="--headless --no-sandbox --no-zygote --disable-gpu --disable-dev-shm-usage --disable-crash-reporter --ignore-certificate-errors --proxy-server=http://127.0.0.1:3128 --proxy-bypass-list=<-loopback>"

WORKDIR /app
COPY package.json .
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force
COPY proxy.js server.js ./

USER node
EXPOSE 8080
CMD ["node", "server.js"]
