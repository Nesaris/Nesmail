# syntax=docker/dockerfile:1
# Nesmail 2 : Node seul, aucune dépendance d'exécution (node:sqlite et Argon2id
# sont dans le moteur). L'image de base est épinglée par empreinte (index
# multi-architecture amd64 + arm64) : une étiquette peut être déplacée, une
# empreinte non.
ARG NODE_IMAGE=node:24.22.3-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530

FROM ${NODE_IMAGE}
# Paquets du système à jour, et pas de npm, npx, corepack ni yarn : le service
# n'a aucune dépendance npm, ils n'ont rien à faire dans l'image.
# Le jour de la mise à niveau est passé par la publication : la couche n'est
# jamais reprise d'un cache plus ancien que ce jour.
ARG MISE_A_NIVEAU=inconnu
RUN : "$MISE_A_NIVEAU" && apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 nesmail && useradd -u 10001 -g nesmail -M -d /nonexistent -s /usr/sbin/nologin nesmail
WORKDIR /app
COPY package.json nouveautes.json server.js ./
COPY socle ./socle
COPY lib ./lib
COPY public ./public
RUN mkdir -p /data && chown nesmail:nesmail /data && chmod 700 /data
USER nesmail
ENV NODE_ENV=production NESMAIL_DATA=/data PORT=8787 TZ=UTC
EXPOSE 8787
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8787/api/health').then(r => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
CMD ["node", "--disable-warning=ExperimentalWarning", "server.js"]
