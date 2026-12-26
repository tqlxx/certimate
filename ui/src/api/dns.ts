import { type DNSProviderCapabilities, type DNSRecord, type DNSZone } from "@/domain/dns";

import { get as httpGet, post as httpPost } from "./_api";

export const listProviders = () => {
  return httpGet<Record<string, DNSProviderCapabilities>>({
    url: "/api/dns/providers",
  });
};

export const listZones = (params: { accessId: string; keyword?: string }) => {
  return httpPost<{ zones: DNSZone[] }>({
    url: "/api/dns/zones/list",
    body: params,
  });
};

export const listRecords = (params: { accessId: string; zoneId?: string; domain: string; keyword?: string; type?: string }) => {
  return httpPost<{ records: DNSRecord[] }>({
    url: "/api/dns/records/list",
    body: params,
  });
};

export const createRecord = (params: {
  accessId: string;
  zoneId?: string;
  domain: string;
  name: string;
  type: string;
  value: string;
  ttl?: number;
  priority?: number;
  weight?: number;
  line?: string;
  proxied?: boolean;
  remark?: string;
}) => {
  return httpPost<DNSRecord>({
    url: "/api/dns/records/create",
    body: params,
  });
};

export const updateRecord = (params: {
  accessId: string;
  zoneId?: string;
  domain: string;
  recordId: string;
  name: string;
  type: string;
  value: string;
  ttl?: number;
  priority?: number;
  weight?: number;
  line?: string;
  proxied?: boolean;
  enabled?: boolean;
  remark?: string;
  oldName?: string;
  oldType?: string;
  oldValue?: string;
  oldTTL?: number;
  oldPriority?: number;
}) => {
  return httpPost<DNSRecord>({
    url: "/api/dns/records/update",
    body: params,
  });
};

export const deleteRecord = (params: {
  accessId: string;
  zoneId?: string;
  domain: string;
  recordId: string;
  name?: string;
  type?: string;
  value?: string;
  ttl?: number;
  priority?: number;
}) => {
  return httpPost<Record<string, never>>({
    url: "/api/dns/records/delete",
    body: params,
  });
};
