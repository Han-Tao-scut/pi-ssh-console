/**
 * Run async work with a fixed number of tasks in flight.
 *
 * The host monitor talks to several machines at once. Opening every connection
 * at the same time looks like a connection flood to sshd, so the monitor uses
 * this helper to keep the burst bounded while preserving input order.
 */

export async function mapWithConcurrency<T, R>(
  items: ReadonlyArray<T>,
  limit: number,
  run: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];

  const width = Math.max(1, Math.min(Math.floor(limit) || 1, items.length));
  const results = new Array<R>(items.length);
  let next = 0;
  let failed = false;

  async function worker(): Promise<void> {
    while (!failed) {
      const index = next++;
      if (index >= items.length) return;
      try {
        results[index] = await run(items[index], index);
      } catch (error) {
        failed = true;
        throw error;
      }
    }
  }

  await Promise.all(Array.from({ length: width }, () => worker()));
  return results;
}