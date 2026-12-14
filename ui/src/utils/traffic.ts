/** Plain names for the kinds of client Aegis labels each request with. The label comes from the
 *  User-Agent, which anyone can claim, unless it is marked verified. */
export const TRAFFIC_CLASSES: Record<string, { label: string; color: string; tip: string }> = {
  browser: { label: 'Browser', color: 'gray', tip: 'Looks like a person using a web browser.' },
  'search-crawler': { label: 'Search crawler', color: 'gray', tip: 'A search engine or AI search index (Googlebot, Bingbot, OAI-SearchBot, PerplexityBot).' },
  'ai-assistant': { label: 'AI assistant', color: 'gray', tip: 'An AI assistant fetching a page because a person asked (ChatGPT-User, Claude-User, Perplexity-User).' },
  'ai-training': { label: 'AI training', color: 'gray', tip: 'A crawler collecting content to train AI models (GPTBot, ClaudeBot, CCBot, Bytespider).' },
  'signed-bot': { label: 'Signed bot', color: 'teal', tip: 'A bot whose signature checked out against a directory you trust.' },
  agent: { label: 'Agent', color: 'gray', tip: 'A client of a site marked as an MCP server, A2A agent, or agent API.' },
  'link-preview': { label: 'Link preview', color: 'gray', tip: 'A chat or social app building a link preview (Slack, Discord, Facebook).' },
  script: { label: 'Script', color: 'gray', tip: 'A command-line tool or HTTP library (curl, python-requests, Go).' },
  automation: { label: 'Automation', color: 'red', tip: 'A scraping framework or headless browser.' },
  bot: { label: 'Other bot', color: 'gray', tip: 'Calls itself a bot, crawler, or spider, but is not one Aegis knows.' },
  unknown: { label: 'Unknown', color: 'gray', tip: 'No User-Agent, or one Aegis does not recognize.' },
};

export const trafficMeta = (c: string) => TRAFFIC_CLASSES[c] ?? { label: c, color: 'gray', tip: '' };
