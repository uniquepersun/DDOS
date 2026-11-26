# Problem statement (#102 — DDoS Protection System for Cloud: Architecture and Tool)

Source: Ministry of Defence, SAG / DRDO, 2024. Domain: Blockchain & Cybersecurity. Category: Software.

## Goal
Design a cloud architecture and tool(s) that automatically **detect** DDoS attacks on a hosted website,
**protect** it, and **recover** automatically with minimal downtime.

## Attack signs we must detect
1. Suspicious traffic volume from a single IP or IP range
2. Flood from users sharing one behavioural profile (device, geolocation, browser version)
3. Unexplained surge of requests to one page / endpoint
4. Odd patterns: spikes at odd hours, periodic spikes (e.g. every 10 minutes)
5. Other signs (we add: slow connections, malformed requests)

## Assumptions
1. Cloud hosts a website providing services
2. Website must stay up (high availability)
3. Attackers can flood directly or via other nodes (DDoS)
4. Attacker can sabotage the client-server link
5. Attack can come from outside or inside the cloud

## Expected output
Tools + cloud architecture, demonstrated: automatic detection, protection, automatic recovery,
and minimised recovery time.
