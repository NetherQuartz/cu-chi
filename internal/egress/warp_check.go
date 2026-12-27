package egress

// WarpCheck contains only normalized probe results. No response bodies or peer credentials.
type WarpCheck struct {
	Result     string
	TraceIP    string
	ExternalIP string
	Passed     int
	Tested     int
	// Controls lists successful checks in stable order (google, apple, aws).
	// WARP itself is confirmed only by the trace, even if all controls pass.
	Controls []string
}
