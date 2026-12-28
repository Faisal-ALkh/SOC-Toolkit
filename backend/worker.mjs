const site = "https://faisal-alkh.github.io";
const blocked = /^(?:10|127|169\.254|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|192\.(?:168|0\.[02]|88\.99|175\.48|31\.196|52\.193)|198\.(?:1[89]|51\.100)|203\.0\.113)\./;
function address(s) {
  if (typeof s !== "string" || s.length > 39) return;
  if (/^[1-9]\d{0,2}(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(s))
    return +s.split(".")[0] < 224 && !blocked.test(s) && s.split(".").every(n => +n < 256) ? s : undefined;
  if (!/^[23][a-f0-9]{3}:[a-f0-9:]+$/i.test(s)) return;
  try {
    const v = new URL("https://[" + s + "]/").hostname.slice(1,-1);
    if (!/^(?:2002:|2001:(?:[01]?[0-9a-f]{0,2}|db8):|3fff:[0-9a-f]{0,3}:|2620:4f:8000:)/.test(v)) return v;
  } catch {}
}
// Best-effort burst limit per isolate. No user data retained.
let start = 0, calls = 0;
export default {
  async fetch(req, env) {
    const headers = {"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Vary":"Origin"};
    const fail = status => new Response(null,{status,headers});
    const u = new URL(req.url);
    if (u.pathname !== "/v1/ipinfo" || u.search) return fail(404);
    if (req.headers.get("Origin") !== site) return fail(403);
    headers["Access-Control-Allow-Origin"] = site;
    if (req.method !== "POST") return fail(405);
    if (req.headers.get("Content-Type") !== "text/plain") return fail(415);
    const n = Number(req.headers.get("Content-Length"));
    if (!(n >= 3 && n <= 39) || req.headers.has("Content-Encoding")) return fail(400);
    try {
      const body = await req.text();
      const ip = address(body);
      if (!ip || body.length !== n) return fail(400);
      if (Date.now() - start >= 60000) { start = Date.now(); calls = 0; }
      if (++calls > 120) return fail(429);
      const token = env.IPINFO_API_KEY?.trim();
      if (!token) return fail(503);
      const r = await fetch("https://api.ipinfo.io/lite/" + ip, {
        headers: {Authorization:"Bearer " + token, Accept:"application/json"},
        redirect:"error", signal:AbortSignal.timeout(3200)
      });
      if (r.status !== 200) return fail(502);
      const d = await r.json();
      if (d.error || address(d.ip) !== ip) return fail(502);
      const out = {ip};
      for (const k of ["asn","as_name","as_domain","country_code","country","continent_code","continent"]) {
        const v = d[k];
        if (typeof v === "string" && v.length <= 200 && !v.includes(token) && !/[\x00-\x1f\x7f]/.test(v)) out[k] = v;
      }
      if (!out.country_code && !out.asn) return fail(502);
      return Response.json(out,{headers});
    } catch { return fail(502); }
  }
};
