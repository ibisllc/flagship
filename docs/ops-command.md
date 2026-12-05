# `npm run ops`: is it healthy, and where is it slow

A stand-in for a dashboard. It reads; it changes nothing.

```
npm run ops                              health + relay counters + Worker numbers (whatever it can reach)
npm run ops -- health                    .com, .services and the relay-address answer: up? how fast?
npm run ops -- services                  the relay's counters since it started
npm run ops -- workers --hours 24        Cloudflare's own numbers for the Worker
npm run ops -- slow --seconds 60         live CPU per route (use the app while it runs)
npm run ops -- limits                    rate limits (npm run rate-limits)
npm run ops -- outbound                  outbound AI hosts (npm run outbound-hosts)
npm run ops -- voici                     voi.ci reports, bans, takedowns, Messages enrollments, the abuse key
npm run ops -- vouchers                  the blind-token supply ceiling per key and its alarms
npm run ops -- urls                      where every hostname we serve points (npm run url-watch, summary)
```

It ends with "Worth a look:" lines and exits 3 when there are any, so a script can use it.

| command | needs | shows |
|---|---|---|
| `health` | nothing | up or DOWN, milliseconds, uptime |
| `services` | `USAGE_REPORT_SECRET` | connections routed to a box, waited for a claim (recovered or dropped: a **missed redirection**), names with no box or no account, and the last names that missed |
| `workers` | `CLOUDFLARE_API_TOKEN` (Account Analytics: Read), `CLOUDFLARE_ACCOUNT_ID` | requests per outcome (including `exceededCpu`, the 10 ms Free limit, error 1102), errors, CPU p50/p99 and wall p99 |
| `voici` | `FLAGSHIP_ADMIN_SECRET` | open reports and the oldest one's age (a hint past 24 h, Apple's expectation for acting on a report), bans, takedowns (a hint if one has not finished purging), Messages enrollments by platform, new conversations today, the current abuse key (a hint when none is in its window or it ends within 14 days) |
| `vouchers` | `FLAGSHIP_ADMIN_SECRET` | per signing key (vouchers, Vault included space, peer-backup tokens): signed, spent, what is left; the last 14 days' alarms: `near` (90 % of the supply spent), `exhausted` (a spend refused at the ceiling: a hint, treat as a possible key break, docs/pq-vouchers-research.md §7) and `rate` (a day far above the key's baseline, from the 00:10 UTC cron; alarm only). The Worker also logs each alarm once a day as a `[voucher-supply]` line (`slow` and Workers logs show it) |
| `urls` | nothing for the public half; `CLOUDFLARE_URL_WATCH_TOKEN` (read-only) + `CLOUDFLARE_ACCOUNT_ID` for routes, custom domains, the zone inventory and the audit log | the count of hostnames checked against `release/url-expectations.json` and the first deviations (a hint when any): repointed Workers, unexpected or dangling DNS, TLS/CAA, the recovery host's signed release. Full report and the hourly alerting: `npm run url-watch`, docs/runbooks/url-watch.md |
| `slow` | `wrangler login` | per route CPU p50/p95/max over the window, and the routes over 10 ms |

`--script flagship-com-gym` points `workers` and `slow` at the gym Worker.

The relay counters are in memory on the Fly machine (reset when it restarts, which the command
says). They are read from `GET /api/stats` on `.services`, which needs the same shared secret as
the usage pipe (`x-usage-secret`) and answers 503 without one. The `workers` query is Cloudflare's
GraphQL `workersInvocationsAdaptive`; if its field names change the command prints Cloudflare's
message rather than guessing.
