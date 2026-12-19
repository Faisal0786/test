import * as Babel from "@babel/standalone";

export default {
  async fetch(request, env, ctx) {
    const reqUrl = new URL(request.url);
    const targetUrl = reqUrl.searchParams.get("url");

    if (!targetUrl || !targetUrl.startsWith("http")) {
      return new Response("Missing ?url=", { status: 400 });
    }

    const cache = caches.default;
    const cacheKey = new Request(reqUrl.toString(), { method: "GET" });
    let cached = await cache.match(cacheKey);
    if (cached) return cached;

    try {
      const upstream = await fetch(targetUrl, {
        headers: { "User-Agent": "StreamHubOne/1.0" }
      });
      if (!upstream.ok) {
        return new Response(`Upstream HTTP ${upstream.status}`, { status: 502 });
      }
      const rawJs = await upstream.text();

      const transpiled = Babel.transform(rawJs, {
        presets: [["env", { targets: { ie: "11" }, modules: false }]],
        compact: true
      }).code;

      const response = new Response(transpiled, {
        headers: {
          "Content-Type": "application/javascript; charset=utf-8",
          "Cache-Control": "public, max-age=3600"
        }
      });

      ctx.waitUntil(cache.put(cacheKey, response.clone()));
      return response;
    } catch (err) {
      return new Response("Transpile error: " + err.message, { status: 500 });
    }
  }
};
