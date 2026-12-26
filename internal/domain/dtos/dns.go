package dtos

type DNSListZonesReq struct {
	AccessId string `json:"accessId"`
	Keyword  string `json:"keyword,omitempty"`
}

type DNSListRecordsReq struct {
	AccessId string `json:"accessId"`
	ZoneId   string `json:"zoneId,omitempty"`
	Domain   string `json:"domain"`
	Keyword  string `json:"keyword,omitempty"`
	Type     string `json:"type,omitempty"`
}

type DNSCreateRecordReq struct {
	AccessId string `json:"accessId"`
	ZoneId   string `json:"zoneId,omitempty"`
	Domain   string `json:"domain"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Weight   int    `json:"weight,omitempty"`
	Line     string `json:"line,omitempty"`
	Proxied  *bool  `json:"proxied,omitempty"`
	Remark   string `json:"remark,omitempty"`
}

type DNSUpdateRecordReq struct {
	AccessId    string `json:"accessId"`
	ZoneId      string `json:"zoneId,omitempty"`
	Domain      string `json:"domain"`
	RecordId    string `json:"recordId"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Value       string `json:"value"`
	TTL         int    `json:"ttl,omitempty"`
	Priority    int    `json:"priority,omitempty"`
	Weight      int    `json:"weight,omitempty"`
	Line        string `json:"line,omitempty"`
	Proxied     *bool  `json:"proxied,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
	Remark      string `json:"remark,omitempty"`
	OldName     string `json:"oldName,omitempty"`
	OldType     string `json:"oldType,omitempty"`
	OldValue    string `json:"oldValue,omitempty"`
	OldTTL      int    `json:"oldTTL,omitempty"`
	OldPriority int    `json:"oldPriority,omitempty"`
}

type DNSDeleteRecordReq struct {
	AccessId string `json:"accessId"`
	ZoneId   string `json:"zoneId,omitempty"`
	Domain   string `json:"domain"`
	RecordId string `json:"recordId"`
	Name     string `json:"name,omitempty"`
	Type     string `json:"type,omitempty"`
	Value    string `json:"value,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
	Priority int    `json:"priority,omitempty"`
}
