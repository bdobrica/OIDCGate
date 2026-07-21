package protocol

type ServiceMetadata struct {
	Version        int      `json:"version"`
	Issuer         string   `json:"issuer"`
	DeviceClientID string   `json:"device_client_id"`
	Scopes         []string `json:"scopes"`
	Audience       string   `json:"audience"`
	TokenTransport string   `json:"token_transport"`
	ServiceID      string   `json:"service_id"`
}
