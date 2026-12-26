package dtos

type CasdoorConfigResp struct {
	Enabled     bool   `json:"enabled"`
	RedirectUri string `json:"redirectUri"`
}

type CasdoorExchangeReq struct {
	Ticket string `json:"ticket"`
}

type CasdoorExchangeResp struct {
	Token  string `json:"token"`
	Record any    `json:"record"`
}
