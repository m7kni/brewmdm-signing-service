/** How long imported keys are used before the set is read again. */
const KEYS_TTL_MS = 5 * 60 * 1000;
/** The least time between two extra reads caused by unknown key ids. */
const REFRESH_COOLDOWN_MS = 60 * 1000;

type KeySet = { keys: Map<string, CryptoKey>; loadedAt: number };

// One entry per configured issuer, kept for the life of the isolate.
const keySets = new Map<string, KeySet>();
const lastRefresh = new Map<string, number>();

/**
 * The verification key that the Access issuer publishes under `kid`, or null when it has none.
 * After a rotation the set in hand can be too old to hold a new key, so an unknown id causes one
 * more read, straight from the issuer. The cooldown stops made-up ids from repeating it.
 */
export async function accessKey(
  issuer: string,
  kid: string,
  fetcher: typeof fetch,
): Promise<CryptoKey | null> {
  let current = keySets.get(issuer);
  if (!current || Date.now() - current.loadedAt >= KEYS_TTL_MS)
    current = await loadKeys(issuer, fetcher, "shared cache");
  const known = current.keys.get(kid);
  if (known) return known;

  const now = Date.now();
  if (now - (lastRefresh.get(issuer) ?? Number.NEGATIVE_INFINITY) < REFRESH_COOLDOWN_MS)
    return null;
  // Set before the read, so requests that arrive meanwhile, and a failed read, count too.
  lastRefresh.set(issuer, now);
  return (await loadKeys(issuer, fetcher, "issuer")).keys.get(kid) ?? null;
}

/**
 * Read and import the issuer's keys. Throws, and keeps the set in hand, when they cannot be read.
 * Requests do not wait for each other's reads, because a Worker request cannot rely on I/O that
 * another request started. So a read through the shared cache, which can be older, gives way to any
 * set stored while it ran. The cooldown is longer than a read may take, so two reads straight from
 * the issuer never overlap.
 */
async function loadKeys(
  issuer: string,
  fetcher: typeof fetch,
  source: "shared cache" | "issuer",
): Promise<KeySet> {
  const before = keySets.get(issuer);
  const caching: RequestInit =
    source === "issuer" ? { cache: "no-store" } : { cf: { cacheTtl: 300, cacheEverything: true } };
  const reply = await fetcher(`${issuer}/cdn-cgi/access/certs`, {
    signal: AbortSignal.timeout(5_000),
    ...caching,
  });
  if (!reply.ok) throw new Error("the Access keys are unavailable");
  const body = (await reply.json()) as { keys?: Array<JsonWebKey & { kid?: string }> };
  const keys = new Map<string, CryptoKey>();
  for (const jwk of body.keys ?? []) {
    if (jwk.kty !== "RSA" || typeof jwk.kid !== "string") continue;
    try {
      const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
      keys.set(jwk.kid, await crypto.subtle.importKey("jwk", jwk, algorithm, false, ["verify"]));
    } catch {
      // One malformed key must not cost the others.
    }
  }
  const stored = keySets.get(issuer);
  if (source === "shared cache" && stored && stored !== before) return stored;
  const loaded = { keys, loadedAt: Date.now() };
  keySets.set(issuer, loaded);
  return loaded;
}
