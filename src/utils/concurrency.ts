// A minimal counting semaphore. Used to cap how many outbound HTTP requests
// (npm/PyPI registry checks, OSV.dev queries) are in flight at once.
//
// Verified need: firing 200 fully-concurrent requests at OSV.dev during testing
// produced a 403 on one request. Our lookups fail-open (treat a non-OK response
// as "no vulnerability found" rather than blocking the scan) -- which means, without
// a concurrency cap, a large monorepo scan could silently produce false negatives
// under load rather than a visible error. Capping concurrency avoids triggering
// that throttling in the first place.
export class Semaphore {
  private available: number;
  private queue: Array<() => void> = [];

  constructor(concurrency: number) {
    this.available = concurrency;
  }

  async run<T>(fn: () => Promise<T>): Promise<T> {
    await this.acquire();
    try {
      return await fn();
    } finally {
      this.release();
    }
  }

  private acquire(): Promise<void> {
    if (this.available > 0) {
      this.available--;
      return Promise.resolve();
    }
    return new Promise((resolve) => this.queue.push(resolve));
  }

  private release(): void {
    const next = this.queue.shift();
    if (next) {
      next();
    } else {
      this.available++;
    }
  }
}

// One retry with a short backoff on throttling-style responses (429/403), since
// these are exactly the codes observed under high concurrency in testing and are
// usually transient rather than "this endpoint is permanently unavailable."
export async function fetchWithRetry(url: string, options?: RequestInit, retries = 1): Promise<Response> {
  const res = await fetch(url, options);
  if ((res.status === 429 || res.status === 403) && retries > 0) {
    await new Promise((r) => setTimeout(r, 300));
    return fetchWithRetry(url, options, retries - 1);
  }
  return res;
}
