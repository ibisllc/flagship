# Flagship's interim OHTTP relay, and the community relay kit (docs/outbound-proxy.md "Interim relay",
# "Community relays"; COMMUNITY.md). No dependencies.
FROM node:22-alpine
WORKDIR /app
COPY relay.mjs register.mjs ./
USER node
ENV PORT=8080
EXPOSE 8080
CMD ["node", "relay.mjs"]
