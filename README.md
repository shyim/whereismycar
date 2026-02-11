# whereismycar

A Cloudflare Worker that shows my car's last known position on a map and lets me share a time-limited live link with others.

## Setup

Requires a running [TeslaMate](https://github.com/teslamate-org/teslamate) instance. The worker connects to its PostgreSQL database to read the car's position data.

### Cloudflare resources

- [Hyperdrive](https://developers.cloudflare.com/hyperdrive/) binding pointing to your PostgreSQL database
- Two secrets set via `wrangler secret put`:
  - `PASSWORD` — used for Basic Auth on the admin page
  - `HMAC_SECRET` — used to sign share tokens

### Local development

Copy `.dev.vars.example` to `.dev.vars` and fill in the values, then:

```bash
npm install
npm run dev
```

### Deploy

```bash
npm run deploy
```

## License

[MIT](LICENSE)
