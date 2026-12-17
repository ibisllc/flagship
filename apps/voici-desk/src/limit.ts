/**
 * One budget for one identifier, counted once worldwide. The object is named by a keyed hash (a number, an address),
 * keeps only the times it let through, and erases itself one window after the last of them.
 */
export interface LimitState {
  storage: {
    get<T>(key: string): Promise<T | undefined>;
    put<T>(key: string, value: T): Promise<void>;
    setAlarm(at: number): Promise<void>;
    deleteAll(): Promise<void>;
  };
}

export class DeskLimit {
  constructor(private readonly state: LimitState, _env?: unknown, private readonly now: () => number = Date.now) {}

  async fetch(request: Request): Promise<Response> {
    const { limit, windowSec } = (await request.json()) as { limit: number; windowSec: number };
    const now = this.now();
    const kept = ((await this.state.storage.get<number[]>("log")) ?? []).filter((t) => t > now - windowSec * 1000);
    if (kept.length >= limit) return Response.json({ ok: false });
    kept.push(now);
    await this.state.storage.put("log", kept);
    await this.state.storage.setAlarm(now + windowSec * 1000);
    return Response.json({ ok: true });
  }

  async alarm(): Promise<void> {
    await this.state.storage.deleteAll();
  }
}
