import pg from "pg";

// --- Auth helpers ---

function checkPassword(request: Request, env: Env): Response | null {
	const auth = request.headers.get("Authorization");
	if (auth?.startsWith("Basic ")) {
		const decoded = atob(auth.slice(6));
		const password = decoded.includes(":") ? decoded.slice(decoded.indexOf(":") + 1) : decoded;
		if (password === env.PASSWORD) return null;
	}
	return new Response("Unauthorized", {
		status: 401,
		headers: { "WWW-Authenticate": 'Basic realm="whereismycar"' },
	});
}

async function createToken(env: Env, durationSeconds: number, url: URL): Promise<string> {
	const exp = Math.floor(Date.now() / 1000) + durationSeconds;
	const payload = btoa(JSON.stringify({ exp }))
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
	const key = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(env.HMAC_SECRET),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
	const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig)))
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
	const token = `${payload}.${sigB64}`;
	return `${url.origin}/share?token=${encodeURIComponent(token)}`;
}

async function verifyToken(env: Env, token: string): Promise<boolean> {
	const parts = token.split(".");
	if (parts.length !== 2) return false;
	const [payload, sig] = parts;

	const key = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(env.HMAC_SECRET),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["verify"],
	);
	// Decode base64url signature
	const sigStr = atob(sig.replace(/-/g, "+").replace(/_/g, "/"));
	const sigBuf = new Uint8Array(sigStr.length);
	for (let i = 0; i < sigStr.length; i++) sigBuf[i] = sigStr.charCodeAt(i);

	const valid = await crypto.subtle.verify("HMAC", key, sigBuf, new TextEncoder().encode(payload));
	if (!valid) return false;

	// Check expiration
	const payloadStr = atob(payload.replace(/-/g, "+").replace(/_/g, "/"));
	const { exp } = JSON.parse(payloadStr) as { exp: number };
	return exp > Date.now() / 1000;
}

// --- DB helper ---

async function getLatestPosition(env: Env, ctx: ExecutionContext) {
	const client = new pg.Client(env.DB.connectionString);
	await client.connect();
	const { rows } = await client.query<{ date: Date; latitude: number; longitude: number }>(
		"SELECT date, latitude, longitude FROM positions ORDER BY date DESC LIMIT 1",
	);
	ctx.waitUntil(client.end());
	return rows[0];
}

// --- HTML ---

function mapPage(latest: { date: Date; latitude: number; longitude: number }, options: { admin: boolean; token?: string }) {
	const fetchUrl = options.token
		? `/api/position?token=${encodeURIComponent(options.token)}`
		: `/api/position`;

	const sharePanel = options.admin
		? `
<div class="share-panel">
  <h2>Share</h2>
  <div class="share-buttons">
    <button onclick="share(3600)">1h</button>
    <button onclick="share(21600)">6h</button>
    <button onclick="share(86400)">24h</button>
    <button onclick="share(604800)">7d</button>
  </div>
  <div class="share-result" id="share-result" style="display:none">
    <input type="text" id="share-url" readonly>
    <button onclick="copyUrl()">Copy</button>
  </div>
</div>
<script>
async function share(duration) {
  const res = await fetch('/api/share', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ duration })
  });
  const data = await res.json();
  const el = document.getElementById('share-url');
  el.value = data.url;
  document.getElementById('share-result').style.display = 'flex';
}
function copyUrl() {
  const el = document.getElementById('share-url');
  navigator.clipboard.writeText(el.value);
}
</script>`
		: "";

	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Where Is</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" />
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; }
  #map { height: 100vh; width: 100%; }
  .info-bar { position: absolute; top: 1rem; left: 1rem; z-index: 1000; padding: .75rem 1rem; background: #1e293b; border-radius: .5rem; border: 1px solid #334155; }
  .info-bar h1 { font-size: 1rem; margin-bottom: .25rem; color: #3b82f6; }
  .info-bar .coords { font-size: .8rem; color: #94a3b8; }
  .info-bar .coords span { color: #e2e8f0; font-weight: 600; }
  .share-panel { position: absolute; bottom: 1rem; right: 1rem; z-index: 1000; padding: .75rem 1rem; background: #1e293b; border-radius: .5rem; border: 1px solid #334155; }
  .share-panel h2 { font-size: .9rem; margin-bottom: .5rem; color: #3b82f6; }
  .share-buttons { display: flex; gap: .5rem; }
  .share-buttons button { padding: .4rem .75rem; border: 1px solid #334155; background: #0f172a; color: #e2e8f0; border-radius: .25rem; cursor: pointer; font-size: .8rem; }
  .share-buttons button:hover { background: #334155; }
  .share-result { display: flex; gap: .5rem; margin-top: .5rem; }
  .share-result input { flex: 1; padding: .3rem .5rem; background: #0f172a; border: 1px solid #334155; color: #e2e8f0; border-radius: .25rem; font-size: .75rem; min-width: 200px; }
  .share-result button { padding: .3rem .6rem; border: 1px solid #334155; background: #0f172a; color: #e2e8f0; border-radius: .25rem; cursor: pointer; font-size: .75rem; }
</style>
</head>
<body>
<div class="info-bar">
  <h1>Where Is</h1>
  <p class="coords" id="coords">
    <span id="lat">${latest.latitude}</span>, <span id="lng">${latest.longitude}</span><br>
    <span id="date">${new Date(latest.date).toISOString()}</span>
  </p>
</div>
<div id="map"></div>
${sharePanel}
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
  let lat = ${latest.latitude}, lng = ${latest.longitude};
  const map = L.map('map').setView([lat, lng], 16);
  L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
    attribution: '&copy; OpenStreetMap contributors'
  }).addTo(map);
  let marker = L.marker([lat, lng]).addTo(map)
    .bindPopup('Last position: ${new Date(latest.date).toISOString()}')
    .openPopup();

  setInterval(async () => {
    try {
      const res = await fetch('${fetchUrl}');
      if (!res.ok) return;
      const data = await res.json();
      lat = data.latitude;
      lng = data.longitude;
      marker.setLatLng([lat, lng]);
      marker.setPopupContent('Last position: ' + data.date);
      document.getElementById('lat').textContent = lat;
      document.getElementById('lng').textContent = lng;
      document.getElementById('date').textContent = data.date;
    } catch(e) {}
  }, 30000);
</script>
</body>
</html>`;
}

// --- Main handler ---

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const url = new URL(request.url);

		// GET / — admin page (password-protected)
		if (url.pathname === "/" && request.method === "GET") {
			const denied = checkPassword(request, env);
			if (denied) return denied;

			const latest = await getLatestPosition(env, ctx);
			return new Response(mapPage(latest, { admin: true }), {
				headers: { "Content-Type": "text/html; charset=utf-8" },
			});
		}

		// GET /api/position — JSON (password OR token)
		if (url.pathname === "/api/position" && request.method === "GET") {
			const token = url.searchParams.get("token");
			if (token) {
				if (!(await verifyToken(env, token))) {
					return new Response("Forbidden", { status: 403 });
				}
			} else {
				const denied = checkPassword(request, env);
				if (denied) return denied;
			}

			const latest = await getLatestPosition(env, ctx);
			return Response.json({
				latitude: latest.latitude,
				longitude: latest.longitude,
				date: new Date(latest.date).toISOString(),
			});
		}

		// POST /api/share — generate share link (password-protected)
		if (url.pathname === "/api/share" && request.method === "POST") {
			const denied = checkPassword(request, env);
			if (denied) return denied;

			const { duration } = (await request.json()) as { duration: number };
			if (!duration || typeof duration !== "number" || duration <= 0) {
				return Response.json({ error: "Invalid duration" }, { status: 400 });
			}

			const shareUrl = await createToken(env, duration, url);
			return Response.json({ url: shareUrl });
		}

		// GET /share?token=... — public map page
		if (url.pathname === "/share" && request.method === "GET") {
			const token = url.searchParams.get("token");
			if (!token || !(await verifyToken(env, token))) {
				return new Response("Forbidden — invalid or expired link", { status: 403 });
			}

			const latest = await getLatestPosition(env, ctx);
			return new Response(mapPage(latest, { admin: false, token }), {
				headers: { "Content-Type": "text/html; charset=utf-8" },
			});
		}

		return new Response("Not Found", { status: 404 });
	},
} satisfies ExportedHandler<Env>;
