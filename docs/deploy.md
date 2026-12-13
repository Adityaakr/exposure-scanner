# Deploying the website

The website in `site/` is static. It is served from Cloudflare, on the free
plan, by a Worker that only serves static assets: no script runs on a
request, so requests use no Worker CPU time.

- Live: <https://exposure-scanner.08quant.workers.dev>
- Cloudflare Worker: `exposure-scanner` (config in `wrangler.jsonc`)
- Environment variables: none. The site has no secrets and no build-time
  settings.

## Redeploy

You need Rust (for the sample report), Python 3, Node and a Cloudflare login
(`npx wrangler login`). From the repository root:

```console
$ npm run deploy:cf
```

This runs `site/build.sh target/cf-site`, which copies the site without its
tooling and writes the sample report afresh, then `site/check.py` on the
result, and then `wrangler deploy`, which uploads `target/cf-site`.
`npm run build:site` does the first two steps alone.

## Other hosts

The Vercel project `exposure-scanner-site` (Root Directory `site`) is
unchanged, and so is its custom domain `exposure.truereasons.com`, which
still points at Vercel. GitHub Pages still publishes from
`.github/workflows/pages.yml`. `site/README.md` lists the other hosts.
