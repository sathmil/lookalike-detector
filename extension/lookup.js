// Asks the API about a hostname and remembers the answer for a short time.
// No browser features in here, so it can be tested with plain Node.

export const API = "http://127.0.0.1:8081";     // change this (and manifest.json) when the API is deployed
const KEEP_MS = 10 * 60 * 1000;                 // remember an answer for 10 minutes

/** Skip names that can't be a public site: no dot (localhost, printer) or just numbers (192.168.1.1). */
export function shouldCheck(hostname) {
  return hostname.includes(".") && !/^[\d.]+$/.test(hostname);
}

/**
 * Returns the API's answer, or null if it couldn't be checked.
 * The last three have normal defaults; tests pass in fakes.
 */
export async function check(hostname, cache, fetchFn = fetch, now = Date.now) {
  const saved = (await cache.get(hostname))[hostname];
  if (saved && now() - saved.at < KEEP_MS) {
    return saved.verdict;
  }
  try {
    const response = await fetchFn(`${API}/v1/lookup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hostname }),
      signal: AbortSignal.timeout(5000),        // give up after 5 seconds
    });
    if (!response.ok) {
      return null;                              // for example 503: the API's database is down
    }
    const verdict = await response.json();
    await cache.set({ [hostname]: { verdict, at: now() } });
    return verdict;
  } catch {
    return null;                                // API unreachable. Not remembered, so the next page tries again
  }
}