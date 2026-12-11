export type ApiScope = {
  baseUrl: string;
  org: string;
  project: string;
  environment: string;
  app: string;
};

export type RequestState<T> = {
  data: T;
  error?: string;
};

export type HubFindingSummary = {
  openSeverityCounts?: Record<string, number>;
  severityCounts?: Record<string, number>;
  statusCounts?: Record<string, number>;
};

export type FindingsRequestState = RequestState<HubFinding[]> & {
  complete: boolean;
  nextCursor?: string;
  summary?: HubFindingSummary;
  total: number;
  totalExact: boolean;
};

export type FindingsQuery = {
  limit: number;
  q: string;
  severities: string[];
  statuses: string[];
};

export type FilteredFindingsPage = RequestState<HubFinding[]> & {
  complete: boolean;
  matchedTotal?: number;
  matchedTotalExact: boolean;
  nextCursor?: string;
};

export type Severity = "critical" | "high" | "medium" | "low" | "info" | string;

export type HubFinding = {
  id: string;
  rule_id: string;
  rule_version: string;
  dedupe_key: string;
  severity: Severity;
  confidence: string;
  title: string;
  summary?: string;
  description?: string;
  operator_action?: Record<string, unknown>;
  event_ids: string[];
  first_event_at: string;
  last_event_at: string;
  status: string;
  status_reason?: string;
  status_note?: string;
  status_actor?: string;
  status_updated_at: string;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

export type TimelineEvent = {
  id: string;
  batch_id: string;
  app?: string;
  service?: string;
  host: string;
  hostname: string;
  agent: string;
  event_time: string;
  received_time: string;
  type: string;
  target: string;
  severity: Severity;
  message: string;
  region?: string;
  labels: Record<string, string>;
  payload: Record<string, unknown>;
};

export type CoverageRecord = {
  event_id: string;
  app?: string;
  host: string;
  hostname: string;
  agent: string;
  reported_at: string;
  received_time: string;
  site: string;
  site_kind: string;
  coverage_level: string;
  labels: Record<string, string>;
  payload: Record<string, unknown>;
};

export type MonitoredApp = {
  id: string;
  slug: string;
  name: string;
  kind: string;
  services?: Service[];
  created_at: string;
  updated_at: string;
};

export type InventoryEnvironment = {
  id: string;
  project_id: string;
  slug: string;
  name: string;
  apps: MonitoredApp[];
  hosts?: Host[];
  created_at: string;
  updated_at: string;
};

export type InventoryProject = {
  id: string;
  organization_id: string;
  slug: string;
  name: string;
  environments: InventoryEnvironment[];
  created_at: string;
  updated_at: string;
};

export type InventoryOrganization = {
  id: string;
  slug: string;
  name: string;
  projects: InventoryProject[];
  created_at: string;
  updated_at: string;
};

export type Service = {
  id: string;
  app_id: string;
  slug: string;
  name: string;
  role: string;
  created_at: string;
  updated_at: string;
};

export type Host = {
  id: string;
  slug: string;
  hostname: string;
  region?: string;
  labels: Record<string, string>;
  agents?: Agent[];
  created_at: string;
  updated_at: string;
};

export type Agent = {
  id: string;
  host_id: string;
  agent_id: string;
  fingerprint: string;
  version?: string;
  last_seen_at?: string;
  wire_protocol?: string;
  node_public_key?: string;
  created_at: string;
  updated_at: string;
};

export type NodeProvisioning = {
  host: Host;
  agent: Agent;
  node_id: string;
  node_secret: string;
  hub_public_key: string;
  sample_config: string;
};

export type Topology = {
  counts: Record<string, number>;
  apps: MonitoredApp[];
  services: Service[];
  hosts: Host[];
  agents: Agent[];
};

export type Deployment = {
  id: string;
  app_id?: string;
  version: string;
  commit_sha?: string;
  actor?: string;
  started_at: string;
  finished_at?: string;
  created_at: string;
};

export type TrafficStatusCount = {
  status_code: number;
  requests: number;
};

export type TrafficIPSummary = {
  ip: string;
  requests: number;
  error_requests: number;
  total_bytes: number;
  first_seen: string;
  last_seen: string;
  manual_policy: "neutral" | "trusted" | "blocked" | string;
  trusted: boolean;
  blocked: boolean;
  recognized_provider?: string;
  provider_verified: boolean;
};

export type TrafficPathSummary = {
  path: string;
  requests: number;
  error_requests: number;
  total_bytes: number;
  last_seen: string;
};

export type TrafficUserAgentSummary = {
  hash: string;
  user_agent: string;
  family: string;
  browser_family?: string;
  browser_version?: string;
  os_family?: string;
  os_version?: string;
  device_family?: string;
  actor_type: string;
  known_actor?: string;
  is_bot: boolean;
  is_tool: boolean;
  risk_score: number;
  requests: number;
  verified_requests: number;
  unique_ips: number;
  error_requests: number;
  first_seen: string;
  last_seen: string;
};

export type TrafficTimelineBucket = {
  start: string;
  requests: number;
  error_requests: number;
  bot_requests: number;
  total_bytes: number;
};

export type TrafficOverview = {
  since: string;
  until: string;
  total_requests: number;
  unique_ips: number;
  total_bytes: number;
  error_requests: number;
  bot_requests: number;
  status_codes: TrafficStatusCount[];
  top_ips: TrafficIPSummary[];
  top_paths: TrafficPathSummary[];
  top_user_agents: TrafficUserAgentSummary[];
  timeline: TrafficTimelineBucket[];
  timeline_bucket: string;
};

export type TrafficRequestSample = {
  event_id: string;
  event_time: string;
  ip?: string;
  method: string;
  path: string;
  status_code?: number;
  response_bytes?: number;
  user_agent_hash?: string;
  user_agent?: string;
  user_agent_family?: string;
};

export type TrafficIPIntel = {
  ip: string;
  network_class: string;
  reverse_dns: string[];
  dns_verified: boolean;
  provider_family?: string;
  recognized_provider?: string;
  provider_actor_type?: string;
  provider_verified: boolean;
  lookup_status: string;
  last_lookup_at: string;
  expires_at: string;
  last_error?: string;
};

export type TrafficIPPolicy = {
  ip: string;
  policy: "neutral" | "trusted" | "blocked" | string;
  reason?: string;
  updated_by?: string;
  created_at?: string;
  updated_at?: string;
};

export type TrafficIPDetail = {
  ip: string;
  since: string;
  until: string;
  requests: number;
  error_requests: number;
  total_bytes: number;
  first_seen: string;
  last_seen: string;
  status_codes: TrafficStatusCount[];
  top_paths: TrafficPathSummary[];
  user_agents: TrafficUserAgentSummary[];
  recent_requests: TrafficRequestSample[];
  intel: TrafficIPIntel;
  policy: TrafficIPPolicy;
  trusted: boolean;
  blocked: boolean;
};

export type TrafficUserAgentDetail = TrafficUserAgentSummary & {
  since: string;
  until: string;
  status_codes: TrafficStatusCount[];
  top_ips: TrafficIPSummary[];
  top_paths: TrafficPathSummary[];
  recent_requests: TrafficRequestSample[];
};

export type TrafficBotsResponse = {
  count?: number;
  since: string;
  until: string;
  bots: TrafficUserAgentSummary[];
  total_clients?: number;
  total_requests?: number;
  total_verified_requests?: number;
  total_error_requests?: number;
  returned?: number;
  truncated?: boolean;
};

export type TrafficLiveRequest = {
  event_id: string;
  event_time: string;
  event_type: string;
  app_slug?: string;
  app_name?: string;
  host?: string;
  ip?: string;
  method?: string;
  scheme?: string;
  path?: string;
  query_redacted?: string;
  protocol?: string;
  status_code?: number;
  response_bytes?: number;
  request_duration_ms?: number;
  referer_redacted?: string;
  user_agent?: string;
  user_agent_hash?: string;
  user_agent_family?: string;
  actor_type?: string;
  known_actor?: string;
  is_bot: boolean;
  is_tool: boolean;
  remote_is_tor: boolean;
  manual_policy: "neutral" | "trusted" | "blocked" | string;
  trusted: boolean;
  blocked: boolean;
  recognized_provider?: string;
  provider_verified: boolean;
  gate_action: "allowed" | "waf_detected" | "waf_blocked" | "waf_lockout" | string;
  waf_rule_id?: number;
  waf_class?: string;
  request_id?: string;
};

export type TrafficLiveRequestsResponse = {
  since: string;
  until: string;
  returned: number;
  requests: TrafficLiveRequest[];
};

export type HubRuleOverride = {
  id: string;
  rule_id: string;
  org?: string;
  project?: string;
  environment?: string;
  app?: string;
  action: "mute" | "override_severity" | string;
  override_severity?: Severity | "";
  reason?: string;
  created_by?: string;
  expires_at?: string;
  created_at: string;
};

export type HubMaintenanceWindow = {
  id: string;
  org?: string;
  project?: string;
  environment?: string;
  app?: string;
  label: string;
  starts_at: string;
  ends_at: string;
  created_by?: string;
  created_at: string;
};

export type BrowserScript = {
  event_id: string;
  app?: string;
  host: string;
  hostname: string;
  agent: string;
  event_time: string;
  received_time: string;
  type: string;
  target: string;
  severity: Severity;
  page_url?: string;
  final_url?: string;
  mode?: string;
  source_type?: string;
  url?: string;
  url_redacted?: string;
  domain?: string;
  path?: string;
  sha256?: string;
  inline_bytes?: number;
  inline_preview?: string;
  inline_preview_truncated?: boolean;
  tag_manager: boolean;
  tag_manager_ids?: string[];
  labels: Record<string, string>;
  payload: Record<string, unknown>;
};

export type BrowserAllowlistEntry = {
  id: string;
  app_id: string;
  page_url: string;
  kind: string;
  value: string;
  reason?: string;
  approved_by?: string;
  status: string;
  created_at: string;
  updated_at: string;
};

export type HubUser = {
  id: string;
  email: string;
  display_name: string;
  access_level: string;
  status: string;
  two_factor_required: boolean;
  two_factor_enabled: boolean;
  totp_enrolled_at?: string;
  has_password: boolean;
  identity_linked: boolean;
  last_login_at?: string;
  created_at: string;
  updated_at: string;
};

/** GET /api/v1/session: the shared sign-in answer plus what the dashboard needs. */
export type HubSession = {
  authenticated: boolean;
  login_configured: boolean;
  sso: boolean;
  auth_configured: boolean;
  setup_required: boolean;
  protocol?: string;
  csrf_token?: string;
  dashboard_ready: boolean;
  session_method?: "password" | "federation";
  user?: HubUser;
};

export type PushNotificationConfig = {
  enabled: boolean;
  public_key?: string;
};

export type ModelAnalysisReport = {
  id: string;
  app_id?: string;
  schema: string;
  status: string;
  model_provider?: string;
  model_name?: string;
  prompt_template_id: string;
  prompt_template_version: string;
  evidence_bundle_sha256: string;
  source_finding_ids: string[];
  analysis?: string;
  error?: string;
  total_duration_millis?: number;
  prompt_eval_count?: number;
  eval_count?: number;
  generated_at: string;
  created_at: string;
};

export type RuleDefinition = {
  id: string;
  version: string;
  title: string;
  category: string;
  platforms: string[];
  evidence_types: string[];
  action_hints: string[];
};

export type HubHealth = {
  status: string;
  service: string;
  mode?: string;
};

export type DashboardData = {
  health: RequestState<HubHealth | null>;
  findings: FindingsRequestState;
  timeline: RequestState<TimelineEvent[]>;
  coverage: RequestState<CoverageRecord[]>;
  scopes: RequestState<InventoryOrganization[]>;
  topology: RequestState<Topology>;
  browserScripts: RequestState<BrowserScript[]>;
  allowlist: RequestState<BrowserAllowlistEntry[]>;
  rules: RequestState<RuleDefinition[]>;
};
