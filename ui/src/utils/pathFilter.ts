const MAX_PATH_FILTER_LEN = 256;

/**
 * Recognizes a path query like "/sign-in", "/nest-", or "/fare-trends/*" typed into the Events
 * search box. Partial paths typed into search get a trailing "*" so prefix typing ("/nest-")
 * matches "/nest-a", "/nest-b", etc. both client-side and server-side, while exact "/" stays root.
 */
export function parsePathQuery(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.length > MAX_PATH_FILTER_LEN || /\s/.test(trimmed)) {
    return null;
  }
  if (trimmed === '/' || trimmed.endsWith('*') || trimmed.endsWith('/')) {
    return trimmed;
  }
  return trimmed.length < MAX_PATH_FILTER_LEN ? `${trimmed}*` : trimmed;
}

/** Matches an event path against a path or prefix filter (mirrors pkg/engine/history.go eventMatchesPath). */
export function pathMatchesFilter(evPath: string | undefined, filter: string): boolean {
  if (!evPath) return false;
  if (filter === '/') return evPath === '/';
  if (filter.endsWith('*')) {
    const prefix = filter.slice(0, -1);
    if (prefix === '/') return evPath.startsWith('/');
    if (prefix.endsWith('/')) {
      const base = prefix.slice(0, -1);
      return evPath === base || evPath.startsWith(prefix);
    }
    return evPath.startsWith(prefix);
  }
  if (filter.endsWith('/')) {
    return evPath.startsWith(filter);
  }
  return evPath === filter || evPath.startsWith(`${filter}/`);
}
