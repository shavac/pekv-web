// Type definitions for pekv-web.js v0.1.0

export type StoreKind = 'persist' | 'memory';
export type SseMode = 'view' | 'manage' | 'admin';
export type ConnectionState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting';
export type AclLevel = 'none' | 'read' | 'write' | 'subscribe';
export type AclStatus = 'pending' | 'granted' | 'auto_granted' | 'denied';
export type DataType = 'number' | 'string' | 'bool' | 'enum' | 'list' | 'struct';
export type MutationOp = 'set' | 'delete' | 'mset' | 'clear';
export type PersistenceMode = 'auto' | 'persistent' | 'volatile';
export type ScopeAction = 'read' | 'write' | 'delete' | 'watch' | 'publish' | 'subscribe' | 'grant';

export type EnumOption = string | { value: string; label?: string };

export interface FieldSchema {
  type: DataType;
  meta?: DataMeta;
  optional?: boolean;
  nullable?: boolean;
}

export interface ItemSchema {
  type: DataType;
  meta?: DataMeta;
  nullable?: boolean;
}

export interface DataMeta {
  label?: string;
  description?: string;
  placeholder?: string;
  min?: number;
  max?: number;
  step?: number;
  max_length?: number;
  format?: string;
  options?: EnumOption[];
  max_items?: number;
  item?: ItemSchema;
  fields?: Record<string, FieldSchema>;
  [extra: string]: unknown;
}

export interface TypedEntry<T = unknown> {
  type: DataType;
  value: T;
  meta?: DataMeta;
  updated_at?: number;
}

export interface WriteEntryInput<T = unknown> {
  type?: DataType;
  value: T;
  meta?: DataMeta;
}

export interface ListEntriesOptions {
  prefix?: string;
  keys?: string[] | string;
  limit?: number;
  withSchema?: boolean;
}

export interface MsetOptions {
  typed?: boolean;
}

export interface WatchOptions {
  prefix?: string;
}

export interface DataChangedEvent<T = unknown> {
  store: StoreKind;
  owner: string;
  namespace: string;
  op: MutationOp;
  keys: string[];
  values?: Record<string, T>;
  by: string;
  ts: number;
}

export interface TopicMessageEvent<T = unknown> {
  owner: string;
  topic: string;
  payload: T;
  ts: number;
}

export interface AclChangedEvent {
  action: string;
  owner: string;
  requester: string;
  requester_display?: Record<string, unknown>;
  resource: string;
  level: AclLevel;
  status: AclStatus;
  requested_level?: AclLevel;
  reason?: string;
  note?: string;
  ts: number;
}

export interface RejectedSubscription {
  kind: 'watch' | 'topic';
  owner: string;
  target: string;
  code: string;
  message: string;
}

export interface NamespaceProxy {
  get<T = unknown>(key: string): Promise<T | null>;
  getEntry<T = unknown>(key: string): Promise<TypedEntry<T> | null>;
  set<T = unknown>(key: string, value: T, opts?: { type?: DataType; meta?: DataMeta }): Promise<unknown>;
  define<T = unknown>(key: string, schema: WriteEntryInput<T> & { type: DataType }): Promise<unknown>;
  delete(key: string): Promise<boolean>;
  list<T = unknown>(opts?: ListEntriesOptions & { withSchema?: false }): Promise<Record<string, T>>;
  list<T = unknown>(opts: ListEntriesOptions & { withSchema: true }): Promise<Record<string, TypedEntry<T>>>;
  entries<T = unknown>(opts?: Omit<ListEntriesOptions, 'withSchema'>): Promise<Record<string, TypedEntry<T>>>;
  mset<T = unknown>(kv: Record<string, T | WriteEntryInput<T>>, opts?: MsetOptions): Promise<Record<string, TypedEntry<T>>>;
  clear(): Promise<number>;
  clearNamespace(): Promise<number>;
  watch<T = unknown>(nsHandler: (event: DataChangedEvent<T>) => void, opts?: WatchOptions): () => void;
}

export interface StoreProxy {
  get<T = unknown>(ns: string, key: string): Promise<T | null>;
  getEntry<T = unknown>(ns: string, key: string): Promise<TypedEntry<T> | null>;
  set<T = unknown>(ns: string, key: string, value: T, opts?: { type?: DataType; meta?: DataMeta }): Promise<unknown>;
  define<T = unknown>(ns: string, key: string, schema: WriteEntryInput<T> & { type: DataType }): Promise<unknown>;
  delete(ns: string, key: string): Promise<boolean>;
  list<T = unknown>(ns: string, opts?: ListEntriesOptions & { withSchema?: false }): Promise<Record<string, T>>;
  list<T = unknown>(ns: string, opts: ListEntriesOptions & { withSchema: true }): Promise<Record<string, TypedEntry<T>>>;
  entries<T = unknown>(ns: string, opts?: Omit<ListEntriesOptions, 'withSchema'>): Promise<Record<string, TypedEntry<T>>>;
  namespaces(): Promise<string[]>;
  mset<T = unknown>(ns: string, kv: Record<string, T | WriteEntryInput<T>>, opts?: MsetOptions): Promise<Record<string, TypedEntry<T>>>;
  clear(ns: string): Promise<number>;
  clearNamespace(ns: string): Promise<number>;
  watch<T = unknown>(ns: string, handler: (event: DataChangedEvent<T>) => void, opts?: WatchOptions): () => void;
  useNamespace(ns: string): NamespaceProxy;
}

export interface TargetStoresProxy {
  persist: StoreProxy;
  memory: StoreProxy;
  subscribeTopic<T = unknown>(topicName: string, handler: (event: TopicMessageEvent<T>) => void): () => void;
}

export interface PlatformClientOptions {
  baseUrl?: string;
  apiBase?: string;
  caller?: string | (() => string);
  sseMode?: SseMode | (() => SseMode);
  callerHeader?: string;
  sseCallerParam?: string;
  baseReconnectDelayMs?: number;
  maxReconnectDelayMs?: number;
  errorFactory?: (status: number, code: string, message: string, details: unknown) => Error;
  withCredentials?: boolean;
}

export interface PlatformClient {
  readonly version: string;
  request<T = unknown>(method: string, path: string, body?: unknown, extraHeaders?: Record<string, string>): Promise<T>;
  persist: StoreProxy;
  memory: StoreProxy;
  store(owner: string): TargetStoresProxy;
  publishTopic<T = unknown>(name: string, payload: T, opts?: { public?: boolean; description?: string | null }): Promise<unknown>;
  configureTopic(name: string, opts?: { public?: boolean; description?: string | null }): Promise<unknown>;
  deleteTopic(name: string): Promise<boolean>;
  subscribeTopic<T = unknown>(owner: string, topic: string, handler: (event: TopicMessageEvent<T>) => void): () => void;
  checkAcl(target: string, resource: string): Promise<{ is_self: boolean; owner: string; resource: string; effective_level: string }>;
  listAcl(): Promise<{ incoming: unknown[]; outgoing: unknown[] }>;
  requestAcl(target: string, resource: string, level: AclLevel, reason?: string | null): Promise<unknown>;
  grantAcl(requester: string, resource: string, level: AclLevel, note?: string | null): Promise<unknown>;
  revokeAcl(requester: string, resource: string): Promise<boolean>;
  onAclChanged(handler: (event: AclChangedEvent) => void): () => void;
  connectSse(): void;
  disconnectSse(): void;
  getConnectionState(): ConnectionState;
  getClientId(): string | null;
  onConnectionChange(handler: (state: ConnectionState) => void): () => void;
  onSubscriptionRejected(handler: (rejected: RejectedSubscription[]) => void): () => void;
  onEvent<T = unknown>(eventName: string, handler: (payload: T) => void): () => void;
  registerAlias(alias: string, domain: string): void;
  resolveOwnerDomain(owner?: string): string;
  setCallerDomain(domain: string): void;
}

export interface RawClientOptions {
  baseUrl?: string;
  caller?: string;
  callerHeader?: string;
  sseCallerParam?: string;
  errorFactory?: (status: number, code: string, message: string, details: unknown) => Error;
  withCredentials?: boolean;
}

export interface RawKvRecord<T = unknown> {
  scope: string;
  value: T;
  mod_revision: number;
  create_revision: number;
  version: number;
  persistent: boolean;
  lease_id?: number | null;
}

export interface RawPutOptions {
  expected_mod_revision?: number;
  expectedModRevision?: number;
  lease?: number;
  persistence?: PersistenceMode;
}

export interface RawScanOptions {
  after?: string;
  limit?: number;
  keys_only?: boolean;
  keysOnly?: boolean;
}

export interface RawBatchOpInput<T = unknown> {
  scope: string;
  value: T;
  expected_mod_revision?: number;
  persistence?: PersistenceMode;
}

export interface RawAclRuleInput {
  caller?: string | null;
  pattern: string;
  actions: ScopeAction[];
  deny?: boolean;
  priority?: number;
}

export interface RawWatchEvent<T = unknown> {
  kind: 'put' | 'delete';
  scope: string;
  revision: number;
  value?: T;
  previous_value?: T;
}

export interface RawWatchOptions {
  startRevision?: number;
  start_revision?: number;
  caller?: string;
  onConnected?: (payload: { pattern?: string; current_revision?: number }) => void;
  onError?: (payload: { error?: { code?: string; message?: string; details?: unknown } }) => void;
}

export interface RawClient {
  readonly version: string;
  request<T = unknown>(method: string, path: string, body?: unknown, extraHeaders?: Record<string, string>): Promise<T>;
  health(): Promise<{ status: string; revision: number; security_mode: string }>;
  get<T = unknown>(scope: string): Promise<RawKvRecord<T> | null>;
  put<T = unknown>(scope: string, value: T, opts?: RawPutOptions): Promise<RawKvRecord<T>>;
  cas<T = unknown>(scope: string, expectedModRevision: number, value: T, opts?: Omit<RawPutOptions, 'expected_mod_revision' | 'expectedModRevision'>): Promise<RawKvRecord<T>>;
  delete(scope: string): Promise<unknown>;
  scan<T = unknown>(pattern: string, opts?: RawScanOptions): Promise<{ records?: RawKvRecord<T>[]; keys?: string[]; revision: number; has_more?: boolean; next_cursor?: string }>;
  deleteMatching(pattern: string): Promise<{ deleted: number; records: RawKvRecord[] }>;
  batch<T = unknown>(ops: RawBatchOpInput<T>[]): Promise<{ records: RawKvRecord<T>[] }>;
  publish<T = unknown>(scope: string, payload: T): Promise<{ delivered: boolean }>;
  grantLease(ttlMs: number): Promise<{ lease_id: number; ttl_ms: number }>;
  keepAliveLease(leaseId: number): Promise<{ lease_id: number; ttl_ms: number }>;
  revokeLease(leaseId: number): Promise<{ revoked: boolean }>;
  listAclRules(): Promise<{ rules: unknown[] }>;
  upsertAclRule(rule: RawAclRuleInput): Promise<unknown>;
  deleteAclRule(pattern: string, ruleCaller?: string): Promise<{ deleted: boolean }>;
  watch<T = unknown>(pattern: string, handler: (event: RawWatchEvent<T>) => void, opts?: RawWatchOptions): () => void;
}

export declare class PekvWebError extends Error {
  status: number;
  code: string;
  details: unknown;
  constructor(status: number, code: string, message?: string, details?: unknown);
}

export declare const VERSION: string;

export declare function createPlatformClient(options?: PlatformClientOptions): PlatformClient;
export declare function createRawClient(options?: RawClientOptions): RawClient;

export declare const utils: {
  isPlainObject(v: unknown): v is Record<string, unknown>;
  buildQuery(params?: Record<string, unknown>): string;
};

export as namespace PekvWeb;
