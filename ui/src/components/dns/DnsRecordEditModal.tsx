import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { App, Button, Form, Input, InputNumber, Modal, Select, Space, Switch } from "antd";
import { createSchemaFieldRule } from "antd-zod";
import { z } from "zod";

import { createRecord, updateRecord } from "@/api/dns";
import { type DNSProviderCapabilities, type DNSRecord, DNS_RECORD_TYPES } from "@/domain/dns";
import { unwrapErrMsg } from "@/utils/error";

export interface DnsRecordEditModalProps {
  open: boolean;
  mode: "create" | "edit";
  accessId: string;
  zoneId?: string;
  domain: string;
  record?: DNSRecord;
  capabilities?: DNSProviderCapabilities;
  onCancel: () => void;
  onSuccess: () => void;
}

const TTL_PRESETS = [60, 300, 600, 3600];

const DnsRecordEditModal = ({ open, mode, accessId, zoneId, domain, record, capabilities, onCancel, onSuccess }: DnsRecordEditModalProps) => {
  const { t } = useTranslation();
  const { message, notification } = App.useApp();
  const [form] = Form.useForm();
  const [submitting, setSubmitting] = useState(false);

  const watchedType = Form.useWatch("type", form) as string | undefined;

  const typeOptions = useMemo(() => {
    const base = new Set<string>(DNS_RECORD_TYPES);
    if (record?.type) {
      base.add(record.type.toUpperCase());
    }
    return Array.from(base).map((rt) => ({ label: rt, value: rt }));
  }, [record?.type]);

  const schema = useMemo(
    () =>
      z.object({
        type: z.string().min(1),
        name: z.string().min(1),
        value: z.string().min(1),
        ttl: z.number().int().min(1).optional(),
        priority: z.number().int().min(0).optional(),
        line: z.string().optional(),
        proxied: z.boolean().optional(),
        enabled: z.boolean().optional(),
        remark: z.string().optional(),
      }),
    []
  );
  const rule = createSchemaFieldRule(schema);

  useEffect(() => {
    if (!open) return;
    if (mode === "edit" && record) {
      form.setFieldsValue({
        type: record.type,
        name: record.name || "@",
        value: record.value,
        ttl: record.ttl > 0 ? record.ttl : 600,
        priority: record.priority ?? 0,
        line: record.line ?? "",
        proxied: record.proxied ?? false,
        enabled: record.enabled ?? true,
        remark: record.remark ?? "",
      });
    } else {
      form.setFieldsValue({
        type: "A",
        name: "@",
        value: "",
        ttl: capabilities?.supportsProxy ? 1 : 600,
        priority: 10,
        line: "",
        proxied: false,
        enabled: true,
        remark: "",
      });
    }
  }, [open, mode, record, capabilities?.supportsProxy, form]);

  const handleOk = async () => {
    try {
      const values = await form.validateFields();
      setSubmitting(true);
      if (mode === "create") {
        await createRecord({
          accessId,
          zoneId,
          domain,
          name: values.name.trim(),
          type: values.type,
          value: values.value,
          ttl: values.ttl,
          priority: values.priority,
          line: capabilities?.supportsLine ? values.line : undefined,
          proxied: capabilities?.supportsProxy ? values.proxied : undefined,
          remark: capabilities?.supportsRemark ? values.remark : undefined,
        });
      } else if (record) {
        await updateRecord({
          accessId,
          zoneId,
          domain,
          recordId: record.id,
          name: values.name.trim(),
          type: values.type,
          value: values.value,
          ttl: values.ttl,
          priority: values.priority,
          line: capabilities?.supportsLine ? values.line : undefined,
          proxied: capabilities?.supportsProxy ? values.proxied : undefined,
          enabled: capabilities?.supportsStatus ? values.enabled : undefined,
          remark: capabilities?.supportsRemark ? values.remark : undefined,
          oldName: record.name,
          oldType: record.type,
          oldValue: record.value,
          oldTTL: record.ttl,
          oldPriority: record.priority,
        });
      }
      message.success(t("common.text.operation_succeeded"));
      onSuccess();
    } catch (err: unknown) {
      if (err && typeof err === "object" && "errorFields" in err) {
        return;
      }
      notification.error({ title: t("common.text.request_error"), description: unwrapErrMsg(err) });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      centered
      confirmLoading={submitting}
      destroyOnHidden
      okText={t("common.button.save")}
      open={open}
      title={mode === "create" ? t("dns.modal.create_title") : t("dns.modal.edit_title")}
      width={560}
      onCancel={onCancel}
      onOk={handleOk}
    >
      <Form form={form} layout="vertical" className="mt-4">
        <Form.Item label={t("dns.props.type")} name="type" rules={[rule]}>
          <Select options={typeOptions} showSearch />
        </Form.Item>

        <Form.Item label={t("dns.props.name")} name="name" rules={[rule]} tooltip={t("dns.props.name_tooltip")}>
          <Input addonAfter={`.${domain}`} placeholder="@" />
        </Form.Item>

        <Form.Item label={t("dns.props.value")} name="value" rules={[rule]}>
          <Input.TextArea autoSize={{ minRows: 2, maxRows: 6 }} placeholder={t("dns.props.value_placeholder")} />
        </Form.Item>

        <Form.Item label={t("dns.props.ttl")} name="ttl" rules={[rule]}>
          <Space wrap>
            <InputNumber className="w-36" min={1} />
            {TTL_PRESETS.map((preset) => (
              <Button key={preset} size="small" onClick={() => form.setFieldValue("ttl", preset)}>
                {preset}s
              </Button>
            ))}
          </Space>
        </Form.Item>

        {(watchedType === "MX" || watchedType === "SRV") && (
          <Form.Item label={t("dns.props.priority")} name="priority" rules={[rule]}>
            <InputNumber className="w-36" min={0} />
          </Form.Item>
        )}

        {capabilities?.supportsLine && (
          <Form.Item label={t("dns.props.line")} name="line">
            <Input placeholder={t("dns.props.line_placeholder")} />
          </Form.Item>
        )}

        {capabilities?.supportsProxy && (
          <Form.Item label={t("dns.props.proxied")} name="proxied" valuePropName="checked">
            <Switch />
          </Form.Item>
        )}

        {mode === "edit" && capabilities?.supportsStatus && (
          <Form.Item label={t("dns.props.enabled")} name="enabled" valuePropName="checked">
            <Switch />
          </Form.Item>
        )}

        {capabilities?.supportsRemark && (
          <Form.Item label={t("dns.props.remark")} name="remark">
            <Input placeholder={t("dns.props.remark_placeholder")} />
          </Form.Item>
        )}
      </Form>
    </Modal>
  );
};

export default DnsRecordEditModal;
