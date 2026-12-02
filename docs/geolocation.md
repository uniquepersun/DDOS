# IP geolocation

By default the dashboard's globe uses a stable fake city per address, so demos on a LAN still draw something. For real locations:

```sh
bun scripts/geo-download.js            # downloads the free DB-IP City Lite file and builds data/geo/geo.bin
GEO_DB=data/geo/geo.bin bun run start
```
Blocks then show their real city and country on the dashboard (`/api/blocks` includes it), and the globe draws arcs from the real origin. Addresses the database does not know (private networks, IPv6) keep the demo city and are marked "(demo)".

- **Cost:** about 100 MB of RAM and a 77 MB file (3.4 million IPv4 ranges, city-level). Lookups take well under a microsecond. Use a machine with at least 512 MB, preferably 1 GB.
- **Accuracy:** city-level and approximate; IP geolocation is never exact. It is used for display and reporting, not for blocking decisions.
- **Updates:** the file is published monthly; re-run the script to refresh it.
- **Attribution (required by the licence):** IP Geolocation by [DB-IP](https://db-ip.com), licensed under CC BY 4.0.
