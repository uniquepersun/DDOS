// IP geolocation. With a DB-IP "City Lite" file loaded (scripts/geo-download.js, GEO_DB) public IPv4 addresses resolve to their real
// city and country. Anything else (private/LAN addresses, IPv6, no database) falls back to a deterministic fake city so demos still draw
// a globe. Data by DB-IP.com, licensed CC BY 4.0.
const CITIES = [
  ["New York", 40.71, -74.0], ["London", 51.5, -0.12], ["Tokyo", 35.68, 139.69], ["Sydney", -33.87, 151.2],
  ["Sao Paulo", -23.55, -46.63], ["Lagos", 6.52, 3.38], ["Moscow", 55.75, 37.62], ["Mumbai", 19.07, 72.87],
  ["Beijing", 39.9, 116.4], ["Berlin", 52.52, 13.4], ["Toronto", 43.65, -79.38], ["Mexico City", 19.43, -99.13],
  ["Cairo", 30.04, 31.23], ["Seoul", 37.56, 126.97], ["Jakarta", -6.2, 106.85], ["Dubai", 25.2, 55.27],
  ["Paris", 48.85, 2.35], ["Singapore", 1.35, 103.82], ["Johannesburg", -26.2, 28.04], ["Buenos Aires", -34.6, -58.38],
  ["Los Angeles", 34.05, -118.24], ["Istanbul", 41.0, 28.97], ["Bangkok", 13.75, 100.5], ["Nairobi", -1.29, 36.82],
];

function hash(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return h >>> 0;
}



let db = null; // { start: Uint32Array, end, lat: Float32Array, lng, city: Uint32Array, country: Uint16Array, cities: string[], countries: string[] }

const ip4 = (ip) => {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip.replace(/^::ffff:/, ""));
  return m ? ((+m[1] << 24) | (+m[2] << 16) | (+m[3] << 8) | +m[4]) >>> 0 : null;
};

/** Splits one CSV line; DB-IP quotes fields that contain spaces or commas. */
function csv(line) {
  const out = [];
  let cur = "", q = false;
  for (const c of line) {
    if (c === '"') q = !q;
    else if (c === "," && !q) { out.push(cur); cur = ""; } else cur += c;
  }
  out.push(cur);
  return out;
}

/** Typed array that grows by doubling: millions of plain-number pushes would cost an order of magnitude more memory than the data itself. */
function grower(Type) {
  let buf = new Type(1 << 16), n = 0;
  return {
    push(v) { if (n === buf.length) { const bigger = new Type(buf.length * 2); bigger.set(buf); buf = bigger; } buf[n++] = v; },
    last: () => buf[n - 1],
    set: (i, v) => { buf[i] = v; },
    done: () => buf.slice(0, n),
    get length() { return n; },
  };
}

/** Streams a (gzipped or plain) DB-IP city CSV into compact typed arrays, merging neighbouring ranges that share a place.
 *  IPv4 rows come first in the file, so reading stops at the first IPv6 row. Returns the number of ranges kept. */
async function parseCsv(path) {
  const file = Bun.file(path);
  let stream = file.stream();
  if (path.endsWith(".gz")) stream = stream.pipeThrough(new DecompressionStream("gzip"));
  const start = grower(Uint32Array), end = grower(Uint32Array), lat = grower(Float32Array), lng = grower(Float32Array), city = grower(Uint32Array), country = grower(Uint16Array);
  const cities = [], countries = [], cityIx = new Map(), countryIx = new Map();
  const intern = (v, list, ix) => (ix.get(v) ?? (ix.set(v, list.length), list.push(v), list.length - 1));
  let tail = "", done = false;
  const reader = stream.pipeThrough(new TextDecoderStream()).getReader();
  while (!done) {
    const { value, done: fin } = await reader.read();
    if (fin) break;
    const lines = (tail + value).split("\n");
    tail = lines.pop();
    for (const line of lines) {
      const f = csv(line);
      if (f[0].includes(":")) { done = true; break; } // first IPv6 row: the IPv4 section is complete (a ":" inside a place name must not end it)
      const a = ip4(f[0] ?? ""), b = ip4(f[1] ?? "");
      if (a === null || b === null) continue;
      const c = intern(f[3], countries, countryIx), ci = intern(f[5], cities, cityIx), la = Math.fround(+f[6] || 0), lo = Math.fround(+f[7] || 0);
      const i = start.length - 1;
      if (i >= 0 && a === end.last() + 1 && c === country.last() && ci === city.last()) end.set(i, b); // same city as the previous range: extend it (city-level accuracy; keeps the first coordinates)
      else { start.push(a); end.push(b); country.push(c); city.push(ci); lat.push(la); lng.push(lo); }
    }
  }
  await reader.cancel().catch(() => {});
  return { start: start.done(), end: end.done(), lat: lat.done(), lng: lng.done(), city: city.done(), country: country.done(), cities, countries };
}

// Compact binary form: 16-byte header (magic, ranges, cities, countries) then start/end/lat/lng/city (4 bytes each), country (2 bytes, padded), then the place names as JSON.
const MAGIC = 0x314f4547; // "GEO1"
/** One-off build step (run on a dev machine or in the image build): CSV in, small binary out. Loading the binary at runtime costs about its size in memory. */
export async function buildGeo(csvPath, outPath) {
  const g = await parseCsv(csvPath);
  const n = g.start.length, pad = (n * 2 + 3) & ~3;
  const names = new TextEncoder().encode(JSON.stringify({ cities: g.cities, countries: g.countries }));
  const out = new Uint8Array(16 + n * 20 + pad + names.length);
  const head = new Uint32Array(out.buffer, 0, 4);
  head.set([MAGIC, n, g.cities.length, g.countries.length]);
  let off = 16;
  for (const a of [g.start, g.end, g.lat, g.lng, g.city]) { out.set(new Uint8Array(a.buffer, a.byteOffset, n * 4), off); off += n * 4; }
  out.set(new Uint8Array(g.country.buffer, g.country.byteOffset, n * 2), off);
  out.set(names, off + pad);
  await Bun.write(outPath, out);
  return n;
}

/** Loads a database built by buildGeo (.bin), or parses a CSV directly (fine for small files). Returns the number of ranges, 0 if the file is missing. */
export async function loadGeo(path) {
  const file = Bun.file(path);
  if (!(await file.exists())) return 0;
  if (!path.endsWith(".bin")) { db = await parseCsv(path); return db.start.length; }
  const buf = await file.arrayBuffer();
  const [magic, n] = new Uint32Array(buf, 0, 4);
  if (magic !== MAGIC) throw new Error("not a geo database (bad magic)");
  let off = 16;
  const u32 = () => { const a = new Uint32Array(buf, off, n); off += n * 4; return a; };
  const f32 = () => { const a = new Float32Array(buf, off, n); off += n * 4; return a; };
  const start = u32(), end = u32(), lat = f32(), lng = f32(), city = u32();
  const country = new Uint16Array(buf, off, n);
  const { cities, countries } = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, off + ((n * 2 + 3) & ~3))));
  db = { start, end, lat, lng, city, country, cities, countries };
  return n;
}

export const geoLoaded = () => db !== null;
export const unloadGeo = () => { db = null; };

/** { city, country, lat, lng, real } for an address: the database when it knows the address, else a stable fake city (real: false). */
export function locate(ip) {
  const n = db ? ip4(ip) : null;
  if (n !== null) {
    let lo = 0, hi = db.start.length - 1;
    while (lo <= hi) { // last range starting at or before n
      const mid = (lo + hi) >> 1;
      if (db.start[mid] <= n) lo = mid + 1; else hi = mid - 1;
    }
    if (hi >= 0 && n <= db.end[hi] && db.country[hi] !== undefined && (db.lat[hi] || db.lng[hi])) {
      return { city: db.cities[db.city[hi]] || "Unknown", country: db.countries[db.country[hi]], lat: db.lat[hi], lng: db.lng[hi], real: true };
    }
  }
  const [city, lat, lng] = CITIES[hash(ip) % CITIES.length];
  return { city, country: "", lat, lng, real: false };
}
