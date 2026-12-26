export const DNS_RECORD_TYPES = ["A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "PTR"] as const;

export type DNSRecordType = (typeof DNS_RECORD_TYPES)[number] | string;

export interface DNSZone {
  id: string;
  name: string;
  status?: string;
  recordCount?: number;
}

export interface DNSRecord {
  id: string;
  zoneId?: string;
  domain: string;
  name: string;
  fullName: string;
  type: DNSRecordType;
  value: string;
  ttl: number;
  priority?: number;
  weight?: number;
  line?: string;
  proxied?: boolean;
  enabled?: boolean;
  remark?: string;
}

export interface DNSProviderCapabilities {
  canListZones: boolean;
  supportsProxy: boolean;
  supportsLine: boolean;
  supportsStatus: boolean;
  supportsRemark: boolean;
  supported: boolean;
  unsupportedReason?: string;
}
