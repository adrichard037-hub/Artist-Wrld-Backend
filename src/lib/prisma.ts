import "dotenv/config";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "../generated/prisma/client.js";

function createAdapter(): PrismaPg {
  const databaseUrl = process.env.DATABASE_URL;

  if (!databaseUrl) {
    throw new Error("DATABASE_URL is not configured.");
  }

  const url = new URL(databaseUrl);

  if (url.protocol !== "postgres:" && url.protocol !== "postgresql:") {
    throw new Error("DATABASE_URL must use the PostgreSQL protocol.");
  }

  // Remove sslmode because pg's connection string overrides
  // the explicit SSL configuration when both are supplied.
  url.searchParams.delete("sslmode");

  const supabaseCa = readFileSync(
    resolve(process.cwd(), "certs", "supabase-prod-ca.crt"),
    "utf8"
  );

  return new PrismaPg({
    connectionString: url.toString(),
    ssl: { ca: supabaseCa, rejectUnauthorized: true },
    max: 5,
    connectionTimeoutMillis: 60000,
  });
}

const adapter = createAdapter();

export const prisma = new PrismaClient({
  adapter,
  transactionOptions: { maxWait: 60000, timeout: 120000 },
});
