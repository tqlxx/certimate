import { get as httpGet, post as httpPost } from "./_api";

export interface CasdoorConfigResp {
  enabled: boolean;
  redirectUri: string;
}

export interface CasdoorExchangeResp {
  token: string;
  record: Record<string, unknown>;
}

export const getCasdoorConfig = () => {
  return httpGet<CasdoorConfigResp>({
    url: "/api/auth/casdoor/config",
  });
};

export const exchangeCasdoorTicket = (ticket: string) => {
  return httpPost<CasdoorExchangeResp>({
    url: "/api/auth/casdoor/exchange",
    body: { ticket },
  });
};
