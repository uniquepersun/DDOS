import { locate, geoLoaded } from "./geo.js";

/**
 * Operator traffic rules, saved in SQLite: path prefixes to refuse (scanner targets such as /wp-login.php) and countries to refuse.
 * Country rules need the real geolocation database (GEO_DB); without it they are saved but inactive, because the demo cities are fake.
 */
export function createPolicy({ db, now = Date.now }) {
  const save = db.query("INSERT INTO settings (key, value, updated_at) VALUES ('policy', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at");
  let paths = [], countries = [];
  try { const r = db.query("SELECT value FROM settings WHERE key = 'policy'").get(); if (r) ({ paths = [], countries = [] } = JSON.parse(r.value)); } catch {} // corrupt: start empty
  const persist = () => save.run(JSON.stringify({ paths, countries }), now());

  /** Lower-case, URL-decoded, duplicate slashes collapsed: /%57P-Login.php and //wp-login.php must not slip past /wp-login.php. */
  const canon = (p) => {
    let x = p;
    try { x = decodeURIComponent(p); } catch {}
    return x.toLowerCase().replace(/\/{2,}/g, "/");
  };

  return {
    list: () => ({ paths: [...paths], countries: [...countries], geoActive: geoLoaded() }),
    addPath(raw) {
      const p = canon(String(raw ?? "").trim());
      if (!/^\/[^\s\x00-\x1f]{0,99}$/.test(p)) throw new Error("a path rule starts with / and has no spaces, e.g. /wp-login.php");
      if (p === "/") throw new Error("/ would block the whole site");
      if (paths.length >= 100) throw new Error("too many path rules (100)");
      if (!paths.includes(p)) { paths = [...paths, p]; persist(); }
      return paths;
    },
    removePath(raw) { const p = canon(String(raw ?? "")); if (!paths.includes(p)) return false; paths = paths.filter((x) => x !== p); persist(); return true; },
    addCountry(raw) {
      const c = String(raw ?? "").trim().toUpperCase();
      if (!/^[A-Z]{2}$/.test(c)) throw new Error("use a two-letter country code such as RU");
      if (countries.length >= 100) throw new Error("too many country rules (100)");
      if (!countries.includes(c)) { countries = [...countries, c]; persist(); }
      return countries;
    },
    removeCountry(raw) { const c = String(raw ?? "").trim().toUpperCase(); if (!countries.includes(c)) return false; countries = countries.filter((x) => x !== c); persist(); return true; },
    /** Path rule that refuses this request path, or null. */
    matchPath(path) {
      if (!paths.length) return null;
      const p = canon(path);
      return paths.find((x) => p.startsWith(x)) ?? null;
    },
    /** Country rule that refuses this address, or null. Inactive without a real geolocation database. */
    matchCountry(ip) {
      if (!countries.length || !geoLoaded()) return null;
      const c = locate(ip)?.country;
      return c && countries.includes(String(c).toUpperCase()) ? String(c).toUpperCase() : null;
    },
  };
}
