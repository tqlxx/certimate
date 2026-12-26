import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useSearchParams } from "react-router-dom";
import { IconArrowRight, IconLock, IconLogin, IconMail } from "@tabler/icons-react";
import { Alert, App, Button, Card, Divider, Form, Input, Space, Spin, Typography } from "antd";
import { createSchemaFieldRule } from "antd-zod";
import { z } from "zod";

import { exchangeCasdoorTicket, getCasdoorConfig } from "@/api/auth";
import AppDocument from "@/components/AppDocument";
import AppLocale from "@/components/AppLocale";
import AppTheme from "@/components/AppTheme";
import AppVersion from "@/components/AppVersion";
import { useAntdForm, useBrowserTheme } from "@/hooks";
import { authWithPassword, getAuthStore } from "@/repository/admin";
import { unwrapErrMsg } from "@/utils/error";
import { withBasePath } from "@/utils/url";

const getCombinedParam = (hashParams: URLSearchParams, key: string): string | null => {
  const fromHash = hashParams.get(key);
  if (fromHash !== null) {
    return fromHash;
  }
  const searchParams = new URLSearchParams(window.location.search);
  return searchParams.get(key);
};

const Login = () => {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const { t } = useTranslation();

  const { notification } = App.useApp();
  const { theme: browserTheme } = useBrowserTheme();

  const isLocalMode = getCombinedParam(searchParams, "local") === "1";
  const casdoorTicket = getCombinedParam(searchParams, "casdoor_ticket");
  const casdoorErrorParam = getCombinedParam(searchParams, "casdoor_error");
  const isLoggedOut = getCombinedParam(searchParams, "logged_out") === "1";

  const [ssoMode, setSsoMode] = useState<"checking" | "redirecting" | "exchanging" | "logged_out" | "error" | "local">(() => {
    if (casdoorTicket) return "exchanging";
    if (isLocalMode) return "local";
    if (casdoorErrorParam) return "error";
    if (isLoggedOut) return "logged_out";
    return "checking";
  });
  const [ssoError, setSsoError] = useState<string | null>(casdoorErrorParam);
  const [ssoEnabled, setSsoEnabled] = useState<boolean>(true);
  const effectRanRef = useRef<string>("");

  const redirectToCasdoor = () => {
    window.location.href = withBasePath("/api/auth/casdoor/login");
  };

  const switchToLocalLogin = () => {
    setSsoError(null);
    setSsoMode("local");
    setSearchParams({ local: "1" }, { replace: true });
  };

  useEffect(() => {
    const key = `${isLocalMode}|${casdoorTicket ?? ""}|${casdoorErrorParam ?? ""}|${isLoggedOut}`;
    if (effectRanRef.current === key) {
      return;
    }
    effectRanRef.current = key;

    if (casdoorTicket) {
      setSsoMode("exchanging");
      setSsoError(null);
      exchangeCasdoorTicket(casdoorTicket)
        .then((res) => {
          getAuthStore().save(res.data.token, res.data.record as never);
          navigate("/", { replace: true });
        })
        .catch((err) => {
          setSsoError(unwrapErrMsg(err));
          setSsoMode("error");
        });
      return;
    }

    if (isLocalMode) {
      setSsoMode("local");
      getCasdoorConfig()
        .then((res) => setSsoEnabled(res.data.enabled))
        .catch(() => setSsoEnabled(false));
      return;
    }

    if (casdoorErrorParam) {
      setSsoError(casdoorErrorParam);
      setSsoMode("error");
      return;
    }

    if (isLoggedOut) {
      setSsoMode("logged_out");
      getCasdoorConfig()
        .then((res) => {
          setSsoEnabled(res.data.enabled);
          if (!res.data.enabled) {
            setSsoMode("local");
          }
        })
        .catch(() => {
          setSsoEnabled(false);
          setSsoMode("local");
        });
      return;
    }

    setSsoMode("checking");
    getCasdoorConfig()
      .then((res) => {
        setSsoEnabled(res.data.enabled);
        if (res.data.enabled) {
          setSsoMode("redirecting");
          redirectToCasdoor();
        } else {
          setSsoMode("local");
        }
      })
      .catch(() => {
        setSsoEnabled(false);
        setSsoMode("local");
      });
  }, [isLocalMode, casdoorTicket, casdoorErrorParam, isLoggedOut, navigate]);

  const bgStyle = useMemo<React.CSSProperties>(() => {
    let svg = "";
    let mask = "";
    if (browserTheme === "dark") {
      svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32" fill="none" stroke="rgb(202 78 13 / 0.12)"><path d="M0 .5H31.5V32"/></svg>`;
      mask = "white";
    } else {
      svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32" fill="none" stroke="rgb(249 115 22 / 0.08)"><path d="M0 .5H31.5V32"/></svg>`;
      mask = "black";
    }

    return {
      backgroundImage: `url('data:image/svg+xml;base64,${btoa(svg)}')`,
      maskImage: `linear-gradient(to bottom right, transparent, ${mask}, transparent)`,
    };
  }, [browserTheme]);

  const formSchema = z.object({
    username: z.email(),
    password: z.string().min(10).max(256),
  });
  const formRule = createSchemaFieldRule(formSchema);
  const {
    form: formInst,
    formPending,
    formProps,
  } = useAntdForm<z.infer<typeof formSchema>>({
    initialValues: {
      username: "",
      password: "",
    },
    onSubmit: async (values) => {
      try {
        await authWithPassword(values.username, values.password);
        await navigate("/");
      } catch (err) {
        notification.error({ title: t("common.text.request_error"), description: unwrapErrMsg(err) });

        throw err;
      }
    },
  });

  const renderBody = () => {
    if (ssoMode === "checking" || ssoMode === "redirecting" || ssoMode === "exchanging") {
      const tipKey = ssoMode === "exchanging" ? "login.casdoor.exchanging" : ssoMode === "redirecting" ? "login.casdoor.redirecting" : "login.casdoor.checking";
      return (
        <div className="flex flex-col items-center gap-6 py-6 text-center">
          <Spin size="large" />
          <Typography.Text type="secondary">{t(tipKey)}</Typography.Text>
          {ssoMode !== "exchanging" && (
            <div className="flex w-full flex-col gap-3">
              <Button block type="primary" icon={<IconLogin size="1.25em" />} size="large" onClick={redirectToCasdoor}>
                {t("login.casdoor.button")}
              </Button>
              <Button block type="link" onClick={switchToLocalLogin}>
                {t("login.casdoor.use_local")}
              </Button>
            </div>
          )}
        </div>
      );
    }

    if (ssoMode === "error") {
      return (
        <div className="flex flex-col gap-6">
          <Alert showIcon title={t("login.casdoor.error_title")} description={ssoError} type="error" />
          <div className="flex flex-col gap-3">
            <Button block type="primary" icon={<IconLogin size="1.25em" />} size="large" onClick={redirectToCasdoor}>
              {t("login.casdoor.retry_button")}
            </Button>
            <Button block type="link" onClick={switchToLocalLogin}>
              {t("login.casdoor.use_local")}
            </Button>
          </div>
        </div>
      );
    }

    if (ssoMode === "logged_out") {
      return (
        <div className="flex flex-col items-center gap-6 py-2 text-center">
          <Typography.Text type="secondary">{t("login.casdoor.logged_out")}</Typography.Text>
          <div className="flex w-full flex-col gap-3">
            <Button block type="primary" icon={<IconLogin size="1.25em" />} size="large" onClick={redirectToCasdoor}>
              {t("login.casdoor.button")}
            </Button>
            <Button block type="link" onClick={switchToLocalLogin}>
              {t("login.casdoor.use_local")}
            </Button>
          </div>
        </div>
      );
    }

    return (
      <>
        <Form {...formProps} form={formInst} disabled={formPending} layout="vertical" validateTrigger="onBlur">
          <Form.Item name="username" label={t("login.form.username.label")} rules={[formRule]}>
            <Space.Compact block>
              <Space.Addon>
                <IconMail size="1.25em" />
              </Space.Addon>
              <Input autoComplete="new-password" autoFocus placeholder={t("login.form.username.placeholder")} size="large" />
            </Space.Compact>
          </Form.Item>

          <Form.Item name="password" label={t("login.form.password.label")} rules={[formRule]}>
            <Space.Compact block>
              <Space.Addon>
                <IconLock size="1.25em" />
              </Space.Addon>
              <Input.Password autoComplete="new-password" placeholder={t("login.form.password.placeholder")} size="large" />
            </Space.Compact>
          </Form.Item>

          <Form.Item className="mt-8 mb-0">
            <Button block type="primary" htmlType="submit" icon={<IconArrowRight size="1.25em" />} iconPlacement="end" loading={formPending} size="large">
              {t("login.form.submit.button")}
            </Button>
          </Form.Item>
        </Form>

        {ssoEnabled && (
          <div className="mt-4 text-center">
            <Button block type="default" icon={<IconLogin size="1.25em" />} size="large" onClick={redirectToCasdoor}>
              {t("login.casdoor.button")}
            </Button>
          </div>
        )}
      </>
    );
  };

  return (
    <>
      <div className="pointer-events-none fixed min-h-screen w-full" style={bgStyle}></div>

      <div className="flex h-screen w-full flex-col items-center justify-center">
        <Card className="w-120 max-w-full rounded-md shadow-md max-sm:size-full max-sm:rounded-none">
          <div className="px-4 py-8">
            <div className="mb-12 flex items-center justify-center">
              <img src={withBasePath("/logo.svg")} className="w-16" />
            </div>

            {renderBody()}

            <div className="mt-12">
              <div className="block max-sm:hidden">
                <div className="flex items-center justify-center">
                  <Space align="center" separator={<Divider orientation="vertical" />} size={4}>
                    <AppLocale.LinkButton />
                    <AppTheme.LinkButton />
                    <AppDocument.LinkButton />
                    <AppVersion.LinkButton />
                  </Space>
                </div>
              </div>
              <div className="hidden max-sm:block">
                <div className="flex items-center justify-center">
                  <Space align="center" separator={<Divider orientation="vertical" />} size={4}>
                    <AppLocale.LinkButton />
                    <AppTheme.LinkButton />
                    <AppDocument.LinkButton />
                  </Space>
                </div>
                <div className="mt-6 flex items-center justify-center">
                  <Space align="center" separator={<Divider orientation="vertical" />} size={4}>
                    <AppVersion.LinkButton />
                  </Space>
                </div>
              </div>
            </div>
          </div>
        </Card>
      </div>
    </>
  );
};

export default Login;
