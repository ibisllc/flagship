// Runs only when no static file answers: a missing path, or a method the assets layer does not
// serve. The recovery page itself, its scripts and its .well-known files are all static assets.
const HEADERS = {
  "content-type": "text/plain; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  "strict-transport-security": "max-age=31536000",
};

export default {
  async fetch(request) {
    const method = request.method.toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      return new Response(JSON.stringify({ error: "method not allowed" }), {
        status: 405,
        headers: { ...HEADERS, "content-type": "application/json", allow: "GET, HEAD" },
      });
    }
    return new Response("Not found", { status: 404, headers: HEADERS });
  },
};
