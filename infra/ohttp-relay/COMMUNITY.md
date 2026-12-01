# Running a community OHTTP relay

Volunteers' relays carry Flagship's private requests (payments and some
server calls), so the requests' network addresses stay out of Flagship's
hands, and no single company runs every relay. Design:
`docs/outbound-proxy.md` "Community relays". You agree to `POLICY.md`
when you register.

## What you need

- A host that is **not** on Cloudflare's network, with a public name and a
  TLS certificate (Caddy, nginx or the host's own TLS in front of the relay
  is fine, as long as it doesn't log clients or add forwarding headers on
  the way out).
- Node.js 22 or later, or Docker.

## 1. Make an operator key

```sh
node register.mjs keygen --out operator.key
```

It writes the key (mode 0600) and prints the public key. Keep the file
secret; it signs your registration and every health answer.

## 2. Run the relay

```sh
docker build -t flagship-ohttp-relay .
docker run -d --restart unless-stopped -p 8080:8080 \
  -e RELAY_URL=https://relay.example.org/ \
  -e OPERATOR_KEY_FILE=/run/operator.key \
  -e ALLOWED_ORIGINS= \
  -v "$PWD/operator.key:/run/operator.key:ro" \
  flagship-ohttp-relay
```

Put TLS in front of port 8080 so that `RELAY_URL` reaches it. `RELAY_URL`
must be exactly the URL you register (with the trailing `/` if it is a bare
host). The relay forwards to `https://flagshipserver.com/api/ohttp/gateway`.
Leave `GATEWAY_URL` alone. Browsers don't use community relays, so
`ALLOWED_ORIGINS` stays empty.

Check it: `curl "https://relay.example.org/.well-known/flagship-ohttp-relay?c=00112233445566778899aabbccddeeff"`
should return a signed JSON answer.

## 3. Register it

```sh
node register.mjs register --url https://relay.example.org/ --key operator.key --contact you@example.org
node register.mjs status --url https://relay.example.org/
```

The contact is optional. Only Flagship's operators see it.

## What happens next

- Every few hours Flagship checks the relay. The relay signs an answer to a
  fresh challenge. Flagship then sends an encrypted probe through it to the
  gateway and checks that the relay passed on no caller headers. Flagship
  also looks up where it runs (address block and network).
- After a day of passing checks the relay is listed at a low weight. Its
  weight rises after 7 and 30 days. Two failed checks in a row restart that
  clock. A relay that never passes within 14 days is dropped.
- To keep one person or network from getting much of the traffic, a list
  holds at most 3 relays per operator key, 2 per address block and 3 per
  network (ASN).
- Phones choose a relay at random by weight and keep it for a week. They
  fall back to other relays, and only then to Flagship's own.
