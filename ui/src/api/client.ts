export interface NodeStatus {
  ready: boolean;
  mode: string;
  enforcement: string;
  routes: number;
  uptime_seconds: number;
}

export interface Capabilities {
  api_version: string;
  writable: boolean;
  config_writable: boolean;
  scopes: string[];
  endpoints: string[];
}

export interface StoredDecision {
  scope: 'ip' | 'prefix' | 'asn' | 'ja4';
  key: string;
  action: string;
  reason?: string;
  automated?: boolean;
  created_at: string;
  expires_at?: string;
}

export interface AegisEvent {
  _seq?: number;
  kind: string;
  timestamp: string;
  client_ip?: string;
  prefix?: string;
  asn?: number;
  country?: string;
  ja4?: string;
  route?: string;
  action?: string;
  mode?: string;
  score: number;
  reason?: string;
  token_id?: string;
}

export const CANONICAL_EVENT_KINDS = [
  'request.allowed',
  'request.denied',
  'challenge.issued',
  'challenge.solved',
  'challenge.failed',
  'token.binding_mismatch',
  'token.replayed',
] as const;

export interface ExplainRequest {
  client_ip: string;
  method?: string;
  path?: string;
  host?: string;
  user_agent?: string;
  asn?: number;
  country?: string;
  ja4?: string;
  route?: string;
  profile?: string;
  headers?: Record<string, string>;
}

export interface AuditEntry {
  provider: string;
  rule_id?: string;
  reason?: string;
  error?: string;
  tags?: string[];
  delta: number;
  action?: string;
}

export interface DecisionResult {
  action: string;
  mode: string;
  score: number;
  difficulty?: number;
  reason?: string;
  evaluated_at?: string;
  audit?: AuditEntry[] | null;
}

export interface ValidateConfigResponse {
  valid: boolean;
  error?: string;
  warnings?: string[];
}

export interface ApplyConfigResponse {
  applied: boolean;
  error?: string;
  warnings?: string[];
}

export interface AuthState {
  auth_required: boolean;
  authenticated: boolean;
}

export class APIError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function reqJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { credentials: 'same-origin', ...init });
  if (res.status === 204) {
    return undefined as T;
  }
  const text = await res.text();
  let parsed: unknown = undefined;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text };
    }
  }
  if (!res.ok) {
    const msg =
      typeof parsed === 'object' && parsed !== null && 'error' in parsed && typeof (parsed as { error: unknown }).error === 'string'
        ? (parsed as { error: string }).error
        : `HTTP ${res.status}`;
    throw new APIError(res.status, msg);
  }
  return parsed as T;
}

export const api = {
  getAuth: () => reqJSON<AuthState>('/auth/me'),
  login: (password: string) =>
    reqJSON<AuthState>('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    }),
  logout: () => reqJSON<void>('/auth/logout', { method: 'POST' }),

  getStatus: () => reqJSON<NodeStatus>('/api/v1/status'),
  getCapabilities: () => reqJSON<Capabilities>('/api/v1/capabilities'),
  getEvents: (limit = 200) => reqJSON<{ events: AegisEvent[] }>(`/api/v1/events?limit=${limit}`),
  getDecisions: () => reqJSON<{ decisions: StoredDecision[] }>('/api/v1/decisions'),
  addDecision: (payload: { scope: string; key: string; action: 'deny'; ttl?: string; reason?: string }) =>
    reqJSON<StoredDecision>('/api/v1/decisions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteDecision: (scope: string, key: string) =>
    reqJSON<void>(`/api/v1/decisions?scope=${encodeURIComponent(scope)}&key=${encodeURIComponent(key)}`, {
      method: 'DELETE',
    }),
  explain: (payload: ExplainRequest) =>
    reqJSON<DecisionResult>('/api/v1/explain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  getConfig: () => reqJSON<Record<string, unknown>>('/api/v1/config'),
  validateConfig: (yamlText: string) =>
    reqJSON<ValidateConfigResponse>('/api/v1/config/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/yaml' },
      body: yamlText,
    }),
  applyConfig: (yamlText: string) =>
    reqJSON<ApplyConfigResponse>('/api/v1/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/yaml' },
      body: yamlText,
    }),
};

export function actionColor(action?: string): string {
  switch (action) {
    case 'allow':
      return 'teal';
    case 'deny':
      return 'red';
    case 'pow':
    case 'pow-sha256':
      return 'orange';
    case 'metarefresh':
      return 'yellow';
    default:
      return 'gray';
  }
}

export function eventKindColor(kind: string): string {
  switch (kind) {
    case 'request.allowed':
    case 'challenge.solved':
      return 'teal';
    case 'request.denied':
    case 'token.replayed':
    case 'challenge.failed':
      return 'red';
    case 'challenge.issued':
    case 'token.binding_mismatch':
      return 'orange';
    default:
      return 'blue';
  }
}

export function formatUptime(sec: number): string {
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  if (m < 60) return `${m}m ${sec % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}
