# Community OHTTP relay operator policy

Version: `flagship/ohttp-relay-policy/v1`. Registering a relay, and every
health answer it signs, names this version. Flagship lists a relay only while
its operator keeps to it.

A relay sits between people's phones and servers and Flagship. It sees their
network address and an encrypted message it cannot read. Flagship sees the
message and only the relay's address. The privacy holds only if the relay
keeps what it sees to itself.

As an operator you agree to:

1. **Keep no logs of clients.** Do not write down addresses, request times,
   sizes or anything else about one client. Counting totals is fine, as is
   holding an address in memory for a minute or less to rate-limit it (the
   kit does that).
2. **Forward only the encrypted message.** Pass on the body and
   `content-type: message/ohttp-req`, and nothing else: no
   `X-Forwarded-For`, `Forwarded`, cookies, or the client's other headers.
   Flagship's checks fail a relay that passes headers on.
3. **Forward only to Flagship's gateway**,
   `https://flagshipserver.com/api/ohttp/gateway`, and return its answer
   unchanged.
4. **Terminate TLS yourself.** Do not put the relay behind Cloudflare (the
   gateway runs there, so one company would see both sides). Avoid any CDN
   or proxy that logs clients. Flagship refuses relays on Cloudflare's
   network.
5. **Keep the operator key secret** and keep the relay software up to date.
6. **Say so if you stop** running the relay, or if the key is lost. Flagship
   will pause the relay.

Flagship may pause or ban a relay or an operator key at any time, for
example when a relay breaks this policy or after an abuse report.
