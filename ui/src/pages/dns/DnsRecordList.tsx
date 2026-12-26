import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";
import { IconEdit, IconPlus, IconReload, IconSearch, IconTrash, IconWorld } from "@tabler/icons-react";
import { Alert, App, Avatar, Button, Card, Input, Select, Skeleton, Space, Table, type TableProps, Tag, Tooltip, Typography } from "antd";

import { deleteRecord, listProviders, listRecords, listZones } from "@/api/dns";
import CopyableText from "@/components/CopyableText";
import DnsRecordEditModal from "@/components/dns/DnsRecordEditModal";
import Empty from "@/components/Empty";
import { type AccessModel } from "@/domain/access";
import { type DNSProviderCapabilities, type DNSRecord, type DNSZone, DNS_RECORD_TYPES } from "@/domain/dns";
import { ACCESS_USAGES, accessProvidersMap } from "@/domain/provider";
import { useZustandShallowSelector } from "@/hooks";
import { useAccessesStore } from "@/stores/access";
import { unwrapErrMsg } from "@/utils/error";

const TYPE_COLOR_MAP: Record<string, string> = {
  A: "blue",
  AAAA: "geekblue",
  CNAME: "purple",
  TXT: "gold",
  MX: "green",
  NS: "cyan",
  SRV: "magenta",
  CAA: "volcano",
  PTR: "orange",
};

const DnsRecordList = () => {
  const navigate = useNavigate();
  const { t } = useTranslation();
  const { message, modal, notification } = App.useApp();

  const { accesses, fetchAccesses } = useAccessesStore(useZustandShallowSelector(["accesses", "fetchAccesses"]));

  const [capabilitiesMap, setCapabilitiesMap] = useState<Record<string, DNSProviderCapabilities>>({});
  const [selectedAccessId, setSelectedAccessId] = useState<string>("");
  const [zones, setZones] = useState<DNSZone[]>([]);
  const [zonesLoading, setZonesLoading] = useState(false);
  const [selectedZoneId, setSelectedZoneId] = useState<string>("");
  const [domain, setDomain] = useState<string>("");
  const [customDomainInput, setCustomDomainInput] = useState<string>("");

  const [records, setRecords] = useState<DNSRecord[]>([]);
  const [recordsLoading, setRecordsLoading] = useState(false);
  const [recordsError, setRecordsError] = useState<unknown>(null);
  const [keyword, setKeyword] = useState<string>("");
  const [recordTypeFilter, setRecordTypeFilter] = useState<string>("");

  const [modalOpen, setModalOpen] = useState(false);
  const [modalMode, setModalMode] = useState<"create" | "edit">("create");
  const [editingRecord, setEditingRecord] = useState<DNSRecord | undefined>();

  const dnsAccesses = useMemo<AccessModel[]>(() => {
    return accesses.filter((e) => {
      if (e.reserve) return false;
      const p = accessProvidersMap.get(e.provider);
      return p?.usages?.includes(ACCESS_USAGES.DNS);
    });
  }, [accesses]);

  const selectedAccess = useMemo(() => dnsAccesses.find((e) => e.id === selectedAccessId), [dnsAccesses, selectedAccessId]);
  const selectedCapabilities = selectedAccess ? capabilitiesMap[selectedAccess.provider] : undefined;
  const isUnsupported = selectedCapabilities ? !selectedCapabilities.supported : false;

  useEffect(() => {
    Promise.all([fetchAccesses(false), listProviders().then((res) => setCapabilitiesMap(res.data ?? {}))]).catch((err) => {
      notification.error({ title: t("common.text.request_error"), description: unwrapErrMsg(err) });
    });
  }, [fetchAccesses, notification, t]);

  useEffect(() => {
    if (!selectedAccessId && dnsAccesses.length > 0) {
      setSelectedAccessId(dnsAccesses[0].id);
    }
  }, [dnsAccesses, selectedAccessId]);

  const loadZones = useCallback(
    async (accessId: string) => {
      if (!accessId) return;
      const acc = dnsAccesses.find((e) => e.id === accessId);
      const caps = acc ? capabilitiesMap[acc.provider] : undefined;
      if (!caps || !caps.supported || !caps.canListZones) {
        setZones([]);
        return;
      }
      setZonesLoading(true);
      try {
        const res = await listZones({ accessId });
        const list = res.data?.zones ?? [];
        setZones(list);
        if (list.length > 0) {
          setSelectedZoneId((prev) => (list.some((z) => z.id === prev) ? prev : list[0].id));
          setDomain((prev) => (list.some((z) => z.name === prev) ? prev : list[0].name));
          setCustomDomainInput((prev) => prev || list[0].name);
        }
      } catch (err) {
        notification.error({ title: t("common.text.request_error"), description: unwrapErrMsg(err) });
        setZones([]);
      } finally {
        setZonesLoading(false);
      }
    },
    [capabilitiesMap, dnsAccesses, notification, t]
  );

  const loadRecords = useCallback(
    async (opts?: { accessId?: string; zoneId?: string; domain?: string; keyword?: string; type?: string }) => {
      const aId = opts?.accessId ?? selectedAccessId;
      const dom = (opts?.domain ?? domain).trim();
      if (!aId || !dom || isUnsupported) {
        setRecords([]);
        return;
      }
      setRecordsLoading(true);
      setRecordsError(null);
      try {
        const res = await listRecords({
          accessId: aId,
          zoneId: opts?.zoneId ?? selectedZoneId,
          domain: dom,
          keyword: opts?.keyword ?? keyword,
          type: opts?.type ?? recordTypeFilter,
        });
        setRecords(res.data?.records ?? []);
      } catch (err) {
        setRecordsError(err);
        setRecords([]);
        notification.error({ title: t("common.text.request_error"), description: unwrapErrMsg(err) });
      } finally {
        setRecordsLoading(false);
      }
    },
    [domain, isUnsupported, keyword, notification, recordTypeFilter, selectedAccessId, selectedZoneId, t]
  );

  useEffect(() => {
    if (selectedAccessId && Object.keys(capabilitiesMap).length > 0) {
      setZones([]);
      setSelectedZoneId("");
      setDomain("");
      setCustomDomainInput("");
      setRecords([]);
      loadZones(selectedAccessId);
    }
  }, [selectedAccessId, capabilitiesMap]);

  useEffect(() => {
    if (selectedAccessId && domain && !isUnsupported) {
      loadRecords();
    }
  }, [selectedAccessId, selectedZoneId, domain, isUnsupported, recordTypeFilter]);

  const handleZoneChange = (zoneName: string) => {
    const z = zones.find((item) => item.name === zoneName);
    setSelectedZoneId(z?.id ?? "");
    setDomain(zoneName);
    setCustomDomainInput(zoneName);
  };

  const handleApplyCustomDomain = () => {
    const trimmed = customDomainInput.trim().replace(/\.$/, "");
    if (!trimmed) return;
    const z = zones.find((item) => item.name === trimmed);
    setSelectedZoneId(z?.id ?? "");
    setDomain(trimmed);
  };

  const handleDeleteRecord = (record: DNSRecord) => {
    modal.confirm({
      title: <span className="text-error">{t("dns.action.delete.title", { name: `${record.name}.${record.domain}` })}</span>,
      content: t("dns.action.delete.content", { type: record.type, value: record.value }),
      okText: t("common.button.confirm"),
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await deleteRecord({
            accessId: selectedAccessId,
            zoneId: record.zoneId || selectedZoneId,
            domain: record.domain || domain,
            recordId: record.id,
            name: record.name,
            type: record.type,
            value: record.value,
            ttl: record.ttl,
            priority: record.priority,
          });
          message.success(t("common.text.operation_succeeded"));
          loadRecords();
        } catch (err) {
          notification.error({ title: t("common.text.request_error"), description: unwrapErrMsg(err) });
        }
      },
    });
  };

  const tableColumns: TableProps<DNSRecord>["columns"] = [
    {
      key: "name",
      title: t("dns.props.name"),
      dataIndex: "name",
      width: 220,
      render: (_, record) => (
        <div className="flex flex-col">
          <Typography.Text strong ellipsis>
            {record.name || "@"}
          </Typography.Text>
          <Typography.Text type="secondary" className="text-xs" ellipsis>
            {record.fullName}
          </Typography.Text>
        </div>
      ),
    },
    {
      key: "type",
      title: t("dns.props.type"),
      dataIndex: "type",
      width: 96,
      render: (val: string) => <Tag color={TYPE_COLOR_MAP[val] ?? "default"}>{val}</Tag>,
    },
    {
      key: "value",
      title: t("dns.props.value"),
      dataIndex: "value",
      ellipsis: true,
      render: (val: string) => (
        <Tooltip title={val}>
          <div className="max-w-md truncate">
            <CopyableText className="font-mono">{val}</CopyableText>
          </div>
        </Tooltip>
      ),
    },
    {
      key: "ttl",
      title: t("dns.props.ttl"),
      dataIndex: "ttl",
      width: 100,
      render: (val: number) => (val === 1 && selectedCapabilities?.supportsProxy ? t("dns.props.ttl_auto") : val > 0 ? `${val}s` : "-"),
    },
    ...(selectedCapabilities?.supportsLine
      ? [
          {
            key: "line",
            title: t("dns.props.line"),
            dataIndex: "line",
            width: 110,
            render: (val?: string) => val || "-",
          },
        ]
      : []),
    ...(selectedCapabilities?.supportsProxy
      ? [
          {
            key: "proxied",
            title: t("dns.props.proxied"),
            dataIndex: "proxied",
            width: 100,
            render: (val?: boolean) =>
              val === undefined ? "-" : val ? <Tag color="orange">{t("dns.props.proxied_on")}</Tag> : <Tag>{t("dns.props.proxied_off")}</Tag>,
          },
        ]
      : []),
    ...(selectedCapabilities?.supportsStatus
      ? [
          {
            key: "enabled",
            title: t("dns.props.enabled"),
            dataIndex: "enabled",
            width: 90,
            render: (val?: boolean) =>
              val === undefined ? (
                "-"
              ) : val ? (
                <Tag color="success">{t("dns.props.status_enabled")}</Tag>
              ) : (
                <Tag color="default">{t("dns.props.status_disabled")}</Tag>
              ),
          },
        ]
      : []),
    {
      key: "extra",
      title: t("dns.props.extra"),
      width: 140,
      render: (_, record) => (
        <Space direction="vertical" size={0}>
          {record.priority ? (
            <Typography.Text type="secondary" className="text-xs">
              {t("dns.props.priority")}: {record.priority}
            </Typography.Text>
          ) : null}
          {record.remark ? (
            <Typography.Text type="secondary" className="text-xs" ellipsis>
              {record.remark}
            </Typography.Text>
          ) : null}
          {!record.priority && !record.remark ? "-" : null}
        </Space>
      ),
    },
    {
      key: "$action",
      title: t("dns.props.actions"),
      align: "right",
      fixed: "right",
      width: 120,
      render: (_, record) => (
        <Space size={4}>
          <Button
            icon={<IconEdit size="1em" />}
            size="small"
            type="text"
            onClick={() => {
              setModalMode("edit");
              setEditingRecord(record);
              setModalOpen(true);
            }}
          />
          <Button danger icon={<IconTrash size="1em" />} size="small" type="text" onClick={() => handleDeleteRecord(record)} />
        </Space>
      ),
    },
  ];

  return (
    <div className="px-6 py-4">
      <div className="container">
        <h1>{t("dns.page.heading")}</h1>
        <p className="text-base text-gray-500">{t("dns.page.subheading")}</p>
      </div>

      <div className="container flex flex-col gap-4">
        {dnsAccesses.length === 0 ? (
          <Card>
            <Empty
              className="py-16"
              icon={<IconWorld size={24} />}
              title={t("dns.empty.no_access_title")}
              description={t("dns.empty.no_access_desc")}
              extra={
                <Button icon={<IconPlus size="1.25em" />} type="primary" onClick={() => navigate("/accesses/new?usage=dns")}>
                  {t("dns.empty.add_access_button")}
                </Button>
              }
            />
          </Card>
        ) : (
          <>
            <Card size="small">
              <div className="flex flex-wrap items-center gap-3">
                <Select
                  className="min-w-64"
                  placeholder={t("dns.selector.access_placeholder")}
                  showSearch
                  optionFilterProp="label"
                  value={selectedAccessId || undefined}
                  options={dnsAccesses.map((acc) => {
                    const p = accessProvidersMap.get(acc.provider);
                    return {
                      value: acc.id,
                      label: `${acc.name} ${p ? t(p.name) : acc.provider}`,
                      render: (
                        <div className="flex items-center gap-2">
                          <Avatar shape="square" size={20} src={p?.icon} />
                          <span>{acc.name}</span>
                          <Typography.Text type="secondary" className="text-xs">
                            ({p ? t(p.name) : acc.provider})
                          </Typography.Text>
                        </div>
                      ),
                    };
                  })}
                  optionRender={(opt) => opt.data.render}
                  onChange={(val) => setSelectedAccessId(val)}
                />

                {selectedCapabilities?.canListZones && (
                  <Select
                    className="min-w-60"
                    loading={zonesLoading}
                    placeholder={t("dns.selector.zone_placeholder")}
                    showSearch
                    value={domain || undefined}
                    options={zones.map((z) => ({ value: z.name, label: z.name }))}
                    onChange={handleZoneChange}
                  />
                )}

                <Space.Compact>
                  <Input
                    className="w-56"
                    placeholder={t("dns.selector.custom_domain_placeholder")}
                    value={customDomainInput}
                    onChange={(e) => setCustomDomainInput(e.target.value)}
                    onPressEnter={handleApplyCustomDomain}
                  />
                  <Button icon={<IconSearch size="1em" />} onClick={handleApplyCustomDomain}>
                    {t("dns.selector.query_button")}
                  </Button>
                </Space.Compact>

                {selectedCapabilities?.canListZones && (
                  <Button icon={<IconReload size="1em" />} loading={zonesLoading} onClick={() => loadZones(selectedAccessId)}>
                    {t("dns.selector.refresh_zones")}
                  </Button>
                )}
              </div>
            </Card>

            {isUnsupported ? (
              <Alert showIcon type="warning" title={t("dns.unsupported.title")} description={selectedCapabilities?.unsupportedReason} />
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Input.Search
                      allowClear
                      className="w-64"
                      placeholder={t("dns.filter.keyword_placeholder")}
                      value={keyword}
                      onChange={(e) => setKeyword(e.target.value)}
                      onSearch={() => loadRecords()}
                    />
                    <Select
                      allowClear
                      className="w-36"
                      placeholder={t("dns.filter.type_placeholder")}
                      value={recordTypeFilter || undefined}
                      options={DNS_RECORD_TYPES.map((rt) => ({ label: rt, value: rt }))}
                      onChange={(val) => setRecordTypeFilter(val ?? "")}
                    />
                    <Button icon={<IconReload size="1em" />} loading={recordsLoading} onClick={() => loadRecords()} />
                  </div>

                  <Button
                    disabled={!domain}
                    icon={<IconPlus size="1.25em" />}
                    type="primary"
                    onClick={() => {
                      setModalMode("create");
                      setEditingRecord(undefined);
                      setModalOpen(true);
                    }}
                  >
                    {t("dns.action.create.button")}
                  </Button>
                </div>

                <Table<DNSRecord>
                  columns={tableColumns}
                  dataSource={records}
                  loading={recordsLoading}
                  locale={{
                    emptyText: recordsLoading ? (
                      <Skeleton />
                    ) : (
                      <Empty
                        className="py-16"
                        icon={<IconWorld size={24} />}
                        title={recordsError ? t("common.text.nodata_failed") : domain ? t("dns.empty.no_records_title") : t("dns.empty.select_domain_title")}
                        description={recordsError ? unwrapErrMsg(recordsError) : domain ? t("dns.empty.no_records_desc") : t("dns.empty.select_domain_desc")}
                      />
                    ),
                  }}
                  pagination={{ pageSize: 20, showSizeChanger: true }}
                  rowKey={(r) => `${r.id}|${r.name}|${r.type}|${r.value}`}
                  scroll={{ x: "max(100%, 880px)" }}
                />
              </>
            )}
          </>
        )}
      </div>

      <DnsRecordEditModal
        accessId={selectedAccessId}
        capabilities={selectedCapabilities}
        domain={domain}
        mode={modalMode}
        open={modalOpen}
        record={editingRecord}
        zoneId={selectedZoneId}
        onCancel={() => setModalOpen(false)}
        onSuccess={() => {
          setModalOpen(false);
          loadRecords();
        }}
      />
    </div>
  );
};

export default DnsRecordList;
