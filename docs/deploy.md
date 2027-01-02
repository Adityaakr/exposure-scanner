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

The Vercel project `exposure-scanner-site` (Root Directory `site`) serves
<https://exposure.truereasons.com> and
<https://exposure-scanner-site.vercel.app>. `site/vercel.json` turns off its
Git deployments, so a push does not publish there. With a Vercel login, put
the built site in a folder named `site` and deploy the folder above it:

```console
$ site/build.sh /tmp/exposure-vercel/site
$ python3 -I site/check.py /tmp/exposure-vercel/site
$ cp site/vercel.json /tmp/exposure-vercel/site/
$ vercel link --cwd /tmp/exposure-vercel --project exposure-scanner-site
$ vercel deploy --cwd /tmp/exposure-vercel --prod
```

GitHub Pages still publishes from
`.github/workflows/pages.yml`. `site/README.md` lists the other hosts.
