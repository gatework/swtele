package swtele

// AccessSummary contains only per-port counts. Authentication alone does
// not establish authorization. Endpoint and session identifiers stay local
// to the decoder.
type AccessSummary struct {
	Dot1XAuthorized int `json:"dot1x_authorized"`
	MACAuthorized   int `json:"mac_authorized"`
	Failed          int `json:"failed"`
	Pending         int `json:"pending"`
}
