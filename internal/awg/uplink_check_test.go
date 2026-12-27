package awg

import (
	"os/exec"
	"testing"
)

// Exercise the shared AWG and gateway helper without any network access.
// Only a bound query to a known numeric address can produce a valid answer.
func TestUplinkChecks(t *testing.T) {
	const fixture = `
set -eu
. ../../deploy/awg/uplink-check.sh
source_ip=192.0.2.1
dig() {
 case " $* " in
  *" -b $source_ip @$dns example.com. A "*) echo 192.0.2.2;;
  *) return 9;;
 esac
}
curl() {
 case " $* " in *" --noproxy * -4 --interface $source_ip --proto =https "*) ;; *) return 7;; esac
 case "$*" in
  *https://1.1.1.1/cdn-cgi/trace) state=$first;;
  *https://1.0.0.1/cdn-cgi/trace) state=$second;;
  *https://8.8.8.8/resolve*) [ "$google_state" = ok ] || return 28; printf '{"Status":0,"Answer":[]}\n200'; return;;
  *) return 7;;
 esac
 [ "$state" != failed ] || return 28
 printf 'warp=%s\n200' "$state"
}
dns=$1 first=$2 second=$3 google_state=$4
if uplink_dns "$source_ip"; then d=ok; else d=failed; fi
if uplink_https "$source_ip" "$5"; then h=ok; elif [ "$?" = 2 ]; then h=off; else h=failed; fi
printf '%s %s' "$d" "$h"
`
	for _, tc := range []struct {
		name, dns, primary, secondary, google, mode, want string
	}{
		{"primary", "1.1.1.1", "on", "failed", "failed", "warp", "ok ok"},
		{"secondary", "1.0.0.1", "failed", "plus", "failed", "warp", "ok ok"},
		{"independent DNS", "8.8.8.8", "failed", "on", "failed", "warp", "ok ok"},
		{"DNS loss", "none", "on", "plus", "ok", "warp", "failed ok"},
		{"gateway without Cloudflare", "8.8.8.8", "failed", "failed", "ok", "direct", "ok ok"},
		{"WARP must be verified", "8.8.8.8", "failed", "failed", "ok", "warp", "ok failed"},
		{"explicit off wins", "1.1.1.1", "on", "off", "ok", "warp", "ok off"},
		{"explicit off first", "1.1.1.1", "off", "plus", "ok", "warp", "ok off"},
		{"direct is allowed", "8.8.8.8", "off", "failed", "failed", "direct", "ok ok"},
		{"bad trace", "8.8.8.8", "unknown", "unknown", "failed", "warp", "ok failed"},
		{"unreachable", "none", "failed", "failed", "failed", "direct", "failed failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", "-c", fixture, "test", tc.dns, tc.primary, tc.secondary, tc.google, tc.mode)
			if out, err := cmd.CombinedOutput(); err != nil || string(out) != tc.want {
				t.Fatalf("got %q (%v), want %q", out, err, tc.want)
			}
		})
	}
}
