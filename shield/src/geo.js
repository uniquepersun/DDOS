// Offline "geolocation". LAN/demo IPs have no real location, so each IP maps deterministically to a
// city. This only drives the globe visual; swap in a GeoIP database for real deployments.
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

export function locate(ip) {
  const [city, lat, lng] = CITIES[hash(ip) % CITIES.length];
  return { city, lat, lng };
}
