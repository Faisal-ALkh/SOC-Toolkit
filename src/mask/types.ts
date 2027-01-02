export type MaskConfig = Record<
  | "aliases"
  | "domains"
  | "publicDomains"
  | "prefixes"
  | "keywords"
  | "protectedTerms"
  | "owned"
  | "internal"
  | "subnets"
  | "rules",
  string[]
>;
export const emptyConfig: MaskConfig = {
  aliases: [],
  domains: [],
  publicDomains: [],
  prefixes: [],
  keywords: [],
  protectedTerms: [],
  owned: [],
  internal: [],
  subnets: [],
  rules: [],
};
export type IPInfo = {
  owner: string;
  side: string;
  range: string;
  family: string;
  net?: string;
};
export type Hit = {
  start: number;
  end: number;
  kind: string;
  identity?: string;
  priority?: number;
  suggestion?: string;
  review?: string;
  protected?: boolean;
  relation?: string;
  client?: boolean;
  ip?: IPInfo;
  secret?: boolean;
  manual?: string;
  fromRule?: boolean;
};
export type Nat = {
  original: number;
  translated: number;
  port: string;
  newPort: string;
  type: string;
  connection: string;
  time: string;
  firewall?: number;
  protocol: string;
  teardown?: string;
};
export type Id = string;
export type Edit = {
  label?: string;
  kind?: string;
  role?: string;
  keep?: boolean;
  merge?: Id;
  ip?: Partial<IPInfo>;
  link?: Id[];
};
export type Changes = {
  edits: Map<Id, Edit>;
  once: Map<number, boolean>;
  manual: Hit[];
};
export type Data = {
  text: string;
  config: MaskConfig;
  changes: Changes;
  sample?: boolean;
};
export const freshChanges = (): Changes => ({
  edits: new Map(),
  once: new Map(),
  manual: [],
});
export const fresh = (): Data => ({
  text: "",
  config: emptyConfig,
  changes: freshChanges(),
});
export type Entry = {
  id: Id;
  base: string;
  kind: string;
  originals: string[];
  ip?: IPInfo;
  client?: boolean;
  manual?: string;
};
export type Memory = {
  ids: Map<string, Entry>;
  numbers: Map<string, number>;
  nat: Map<string, string>;
};
export const emptyMemory = (): Memory => ({
  ids: new Map(),
  numbers: new Map(),
  nat: new Map(),
});
export type Row = {
  id: Id;
  group: Id;
  originals: string[];
  name: string;
  kind: string;
  sourceKind: string;
  ip?: IPInfo;
  classification: string;
  suggestion?: string;
  review?: string;
  secret?: boolean;
  protected?: boolean;
  kept: number;
  spans: number[];
  related: Id[];
};
export type Span = {
  start: number;
  end: number;
  outStart: number;
  outEnd: number;
  id: Id;
  kept: boolean;
};
export type Translation = Nat & { id: string };
export type Report = {
  text: string;
  rows: Row[];
  spans: Span[];
  nat: Translation[];
  warnings: string[];
  blocked: string[];
  context: string;
  decoded: string[];
  memory: Memory;
  reverse: Map<string, string[]>;
};
