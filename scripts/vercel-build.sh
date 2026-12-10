#!/bin/sh
# Vercel's build step. Vercel runs the `vercel-build` npm script instead of
# `build` when it exists; local and CI builds still use `npm run build`.
#
# Production builds apply pending Prisma migrations before building, so new
# code never goes live against an old schema. If a migration fails, the
# build fails and the previous deployment stays live.
#
# Preview builds skip this: previews use the same DATABASE_URL as
# production, so migrating there would apply an unmerged branch's schema
# changes to the live database.
set -eu

if [ "${VERCEL_ENV:-}" = "production" ]; then
  echo "vercel-build: applying database migrations (production)"
  # Migrations take a Postgres advisory lock, which doesn't work through
  # Neon's connection pooler, so use the direct connection when there is one.
  if [ -n "${DATABASE_URL_UNPOOLED:-}" ]; then
    DATABASE_URL="$DATABASE_URL_UNPOOLED" prisma migrate deploy
  else
    prisma migrate deploy
  fi
else
  echo "vercel-build: skipping migrations (${VERCEL_ENV:-not on Vercel}); previews share the production database"
fi

npm run build
