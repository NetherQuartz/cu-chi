package egress

// WarpCheck contains only normalized probe results. No response bodies or peer credentials.
type WarpCheck struct {
	Result     string
	TraceIP    string
	ExternalIP string
	Passed     int
	Tested     int
}
