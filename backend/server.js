// Demo "cloud service" that the shield protects. Run two copies on different ports.
const port = Number(process.argv[2] ?? process.env.PORT ?? 9001);
const name = `backend-${port}`;

const products = Array.from({ length: 24 }, (_, i) => ({
  id: i + 1,
  name: ["Aurora Lamp", "Nimbus Hoodie", "Orbit Mug", "Pixel Plant", "Vector Desk", "Quark Bag"][i % 6] + ` ${Math.floor(i / 6) + 1}`,
  price: 499 + i * 75,
}));

const page = `<!doctype html><meta charset="utf-8"><title>CloudShop</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font:16px system-ui;margin:2rem auto;max-width:44rem;padding:0 1rem}li{margin:.25rem 0}</style>
<h1>CloudShop</h1><p>The website protected by the DDoS shield. Served by <b>${name}</b>.</p>
<input id=q placeholder="search products"><ul id=list></ul>
<script>
const list=document.getElementById('list');
async function load(q=''){const r=await fetch('/api/search?q='+encodeURIComponent(q));
list.replaceChildren(...(await r.json()).map(p=>Object.assign(document.createElement('li'),{textContent:p.name+' - Rs '+p.price})))}
document.getElementById('q').addEventListener('input',e=>load(e.target.value));load();
</script>`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

Bun.serve({
  port,
  async fetch(req) {
    const url = new URL(req.url);
    const headers = { "x-served-by": name };
    if (url.pathname === "/healthz") return new Response("ok", { headers });
    if (url.pathname === "/") return new Response(page, { headers: { ...headers, "content-type": "text/html; charset=utf-8" } });
    if (url.pathname === "/api/products") return Response.json(products, { headers });
    if (url.pathname === "/api/search") {
      await sleep(10); // simulated database lookup
      const q = (url.searchParams.get("q") ?? "").toLowerCase();
      return Response.json(products.filter((p) => p.name.toLowerCase().includes(q)), { headers });
    }
    if (url.pathname === "/login" && req.method === "POST") {
      await req.text();
      await sleep(20);
      return Response.json({ error: "invalid credentials" }, { status: 401, headers });
    }
    return new Response("not found", { status: 404, headers });
  },
});
console.log(`${name} listening on :${port}`);
