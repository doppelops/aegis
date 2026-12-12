import Bowser from 'bowser';

// Browser and operating system from a User-Agent string, read with Bowser (MIT), the standard
// parser, so the Console does not guess at user agents with its own patterns.

export interface UAInfo {
  browser: string;
  platform: string;
}

const cache = new Map<string, UAInfo>();

export function parseUserAgent(ua?: string): UAInfo {
  if (!ua) return { browser: '', platform: '' };
  const hit = cache.get(ua);
  if (hit) return hit;
  let info: UAInfo = { browser: '', platform: '' };
  try {
    const r = Bowser.getParser(ua).getResult();
    const b = r.browser.name ? `${r.browser.name}${r.browser.version ? ` ${r.browser.version.split('.')[0]}` : ''}` : '';
    const p = r.os.name ? `${r.os.name}${r.os.versionName || r.os.version ? ` ${r.os.versionName ?? r.os.version}` : ''}` : r.platform.type ?? '';
    info = { browser: b, platform: p };
  } catch {
    // An odd string just has no parsed browser or platform.
  }
  if (cache.size > 2000) cache.clear();
  cache.set(ua, info);
  return info;
}
