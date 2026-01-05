# ---------- build stage ----------
FROM node:22-alpine AS build

WORKDIR /app
RUN apk add --no-cache python3 make g++ git

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY patches ./patches
COPY packages ./packages
COPY scripts ./scripts
COPY turbo.json tsconfig.json biome.jsonc vitest.workspace.ts ./

RUN corepack enable

# Remove prepare to avoid hooks during install
RUN node -e "const fs=require('fs');const p=require('./package.json');if(p.scripts?.prepare){delete p.scripts.prepare;fs.writeFileSync('package.json',JSON.stringify(p,null,2));}"

# Install all workspace deps (including dev deps)
RUN pnpm install --frozen-lockfile --prod=false

# ✅ Ensure vite/client types exist in a clean container build
# (Your local machine likely already has this, container doesn't)
RUN pnpm -w add -D vite --ignore-workspace-root-check

# ✅ Build workflow WITH its dependency graph (important)
RUN pnpm --filter "n8n-workflow..." build

# ✅ Build n8n (CLI) WITH its dependency graph
RUN pnpm --filter "n8n..." build


# ---------- runtime stage ----------
FROM node:22-alpine AS runtime

WORKDIR /app
ENV NODE_ENV=production

COPY --from=build /app /app

RUN mkdir -p /home/node/.n8n && chown -R node:node /home/node /app
USER node

EXPOSE 5678
CMD ["pnpm", "--filter", "n8n", "start"]
