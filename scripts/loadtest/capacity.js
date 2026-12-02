// k6 capacity test: how many ordinary requests per second can the shield carry, and what does it add to latency?
// Run it against YOUR OWN deployment only. For a fair measurement start the shield with the detection limits lifted, because every virtual
// user shares one source address and would otherwise be (correctly) blocked:
//   IP_LIMIT=10000000 MAX_CONNS_PER_IP=1000000 GLOBAL_RPS=100000000 ML_THRESHOLD=2 bun run start
// Then:   k6 run -e TARGET=http://localhost:8080 -e MAX_RPS=800 scripts/loadtest/capacity.js
//         k6 run -e TARGET=http://localhost:9001 -e MAX_RPS=800 scripts/loadtest/capacity.js     (the backend directly, as the baseline)
import http from "k6/http";
import { check } from "k6";

const TARGET = __ENV.TARGET || "http://localhost:8080";
const MAX = Number(__ENV.MAX_RPS || 500);
const HOST = __ENV.HOST_HEADER || ""; // set when testing a registered site by name

export const options = {
  scenarios: {
    ramp: {
      executor: "ramping-arrival-rate", startRate: Math.round(MAX / 10), timeUnit: "1s", preAllocatedVUs: 100, maxVUs: 2000,
      stages: [{ target: Math.round(MAX / 2), duration: "10s" }, { target: MAX, duration: "10s" }, { target: MAX, duration: "15s" }],
    },
  },
  thresholds: { http_req_failed: ["rate<0.01"], http_req_duration: ["p(95)<250"] }, // the run fails if more than 1% fail or p95 exceeds 250 ms
};

const paths = ["/", "/api/products", "/api/search?q=lamp", "/api/search?q=hoodie", "/api/search?q=mug"];
export default function () {
  // a query string makes each request unique so the cache cannot answer: this measures proxy plus backend, the expensive path
  const p = paths[Math.floor(Math.random() * paths.length)];
  const r = http.get(`${TARGET}${p}${p.includes("?") ? "&" : "?"}n=${Math.random()}`, HOST ? { headers: { Host: HOST } } : {});
  check(r, { "status 200": (x) => x.status === 200 });
}
