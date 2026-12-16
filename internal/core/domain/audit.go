package domain

type AuditEvent struct {
	Timestamp  string `json:"timestamp"`
	KeyName    string `json:"key_name"`
	Action     string `json:"action"`
	SiteID     string `json:"site_id,omitempty"`
	ConfigHash string `json:"config_hash,omitempty"`
	Result     string `json:"result"`
	Error      string `json:"error,omitempty"`
}
