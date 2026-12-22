package httpapp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/store"
)

const hiddenSite = `{"transport":"xhttp","domain":" Site.Example ","published":false}`

func TestXHTTPWarpEgress(t *testing.T) {
	a, admin, id, _, _ := vpnSetup(t)
	ctx := context.Background()
	user := account(t, a, "user")
	dev := deviceFor(t, a, user, "Phone")
	route := "/api/admin/servers/" + id + "/xray"
	set := route + "/egress"
	const enable = `{"mode":"warp","accept_terms":true}`
	const disable = `{"mode":"direct"}`
	node := func() store.XNode {
		t.Helper()
		res := request(a, "GET", "/api/admin/xray", admin, "")
		requireStatus(t, res, 200)
		var nodes []store.XNode
		if err := json.Unmarshal(res.Body.Bytes(), &nodes); err != nil || len(nodes) != 1 {
			t.Fatal("missing node", err)
		}
		return nodes[0]
	}
	finish := func(mode, failure string) {
		t.Helper()
		w, err := a.db.XNext(ctx)
		if err != nil || w.ID != id || w.EgressMode != mode {
			t.Fatal("bad XHTTP snapshot", err)
		}
		if err = a.db.XFinish(ctx, w, w.Domain, failure); err != nil {
			t.Fatal(err)
		}
	}
	requireStatus(t, request(a, "POST", route, admin, hiddenSite), 204)
	requireStatus(t, request(a, "POST", set, admin, enable), 409)
	finish("direct", "")
	requireStatus(t, request(a, "POST", route+"-publication", admin, `{"published":true}`), 204)
	grant := "/api/devices/" + dev + "/xray"
	requireStatus(t, request(a, "POST", grant, user, ""), 204)
	finish("direct", "")
	links := func() string {
		t.Helper()
		r := request(a, "GET", grant+"/import", user, "")
		requireStatus(t, r, 200)
		var data struct {
			Links        []string
			Subscription string
		}
		if json.Unmarshal(r.Body.Bytes(), &data) != nil || len(data.Links) != 1 || data.Subscription == "" {
			t.Fatal("missing subscription")
		}
		return data.Subscription + data.Links[0]
	}
	before := links()
	noCSRF := admin
	noCSRF.csrf = ""
	for _, who := range []identity{user, noCSRF} {
		requireStatus(t, request(a, "POST", set, who, enable), 403)
	}
	for _, bad := range []string{`{"mode":"warp"}`, `{"mode":"invalid","accept_terms":true}`} {
		requireStatus(t, request(a, "POST", set, admin, bad), 400)
	}
	requireStatus(t, request(a, "POST", set, admin, enable), 202)
	requireStatus(t, request(a, "POST", set, admin, enable), 409)
	if n := node(); n.EgressMode != "warp" || n.AppliedEgressMode != "direct" || n.Applied >= n.Revision {
		t.Fatal("premature WARP confirmation")
	}
	finish("warp", "warp_egress_failed")
	if n := node(); n.EgressMode != "direct" || n.AppliedEgressMode != "direct" || n.EgressError != "warp_egress_failed" {
		t.Fatal("first failed apply should preserve last direct mode and report failure")
	}
	requireStatus(t, request(a, "POST", set, admin, enable), 202)
	finish("warp", "")
	if n := node(); n.EgressMode != "warp" || n.AppliedEgressMode != "warp" || n.EgressError != "" || n.Applied != n.Revision || !n.Published {
		t.Fatal("WARP not applied")
	}
	if before != links() {
		t.Fatal("egress switch changed device subscription")
	}
	if target, err := a.db.Target(ctx, id); err != nil || target.EgressMode != "direct" || target.AppliedEgressMode != "direct" {
		t.Fatal("AWG egress changed", err)
	}
	requireStatus(t, request(a, "POST", set, admin, disable), 202)
	finish("direct", "")
	if n := node(); n.AppliedEgressMode != "direct" || before != links() {
		t.Fatal("egress disable changed device credentials")
	}
}

func TestXHTTPPrivateTrialAndPublication(t *testing.T) {
	a, admin, id, _, _ := vpnSetup(t)
	ctx := context.Background()
	user := account(t, a, "user")
	other := account(t, a, "admin")
	device := deviceFor(t, a, admin, "Phone")
	foreign := deviceFor(t, a, user, "Phone")
	trial := "/api/admin/servers/" + id + "/xray"
	preview := trial + "-preview/" + device
	profile := "/api/devices/" + device + "/xray"
	publish := func(value bool, status int) {
		t.Helper()
		body := `{"published":false}`
		if value {
			body = `{"published":true}`
		}
		requireStatus(t, request(a, "POST", trial+"-publication", admin, body), status)
	}
	inbox := func(count int) {
		t.Helper()
		events, err := a.db.Inbox(ctx, user.user)
		if err != nil || len(events) != count || count > 0 && events[0].Kind != "xray_available" {
			t.Fatalf("inbox got %d want %d: %v", len(events), count, err)
		}
	}
	finish := func() store.XWork {
		t.Helper()
		job, err := a.db.XNext(ctx)
		if err != nil || job.Transport != "xhttp" || job.Domain != "site.example" {
			t.Fatalf("unexpected worker payload: %v", err)
		}
		if err = a.db.XFinish(ctx, job, job.Domain, ""); err != nil {
			t.Fatal(err)
		}
		return job
	}

	requireStatus(t, request(a, "POST", trial, user, hiddenSite), 403)
	requireStatus(t, request(a, "POST", trial, admin, hiddenSite), 204)
	publish(true, 409)
	requireStatus(t, request(a, "POST", profile, admin, ""), 409)
	finish()
	inbox(0)
	for _, who := range []identity{user, admin} {
		r := request(a, "GET", "/api/xray", who, "")
		requireStatus(t, r, 200)
		var data struct {
			Servers []store.XNode
			Preview bool `json:"preview_available"`
		}
		if json.Unmarshal(r.Body.Bytes(), &data) != nil || len(data.Servers) != 0 || data.Preview != (who.user.Role == "admin") || strings.Contains(r.Body.String(), "site.example") {
			t.Fatal("hidden node visibility")
		}
	}

	// With no public servers, the only permitted grant is an admin's own device.
	for _, who := range []identity{user, admin} {
		requireStatus(t, request(a, "POST", "/api/devices/"+foreign+"/xray", who, ""), 409)
	}
	requireStatus(t, request(a, "POST", profile, admin, ""), 204)
	requireStatus(t, request(a, "GET", preview, admin, ""), 404)
	publish(true, 409)
	job := finish()
	if len(job.Clients) != 1 || job.Clients[0].ID != device {
		t.Fatal("trial device missing from deployment")
	}
	requireStatus(t, request(a, "GET", profile+"/import", admin, ""), 409)
	requireStatus(t, request(a, "GET", preview, identity{}, ""), 401)
	requireStatus(t, request(a, "GET", preview, user, ""), 403)
	requireStatus(t, request(a, "GET", preview+"?qr=1", other, ""), 404)
	requireStatus(t, request(a, "GET", preview, other, ""), 404)
	r := request(a, "GET", preview, admin, "")
	requireStatus(t, r, 200)
	var data struct{ Link string }
	if err := json.Unmarshal(r.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(data.Link)
	if err != nil || link.Scheme != "vless" || link.Host != "site.example:443" || link.Query().Get("security") != "tls" || link.Query().Get("type") != "xhttp" || link.User.Username() == "" {
		t.Fatal("invalid preview")
	}
	if r.Header().Get("Cache-Control") != "no-store" || strings.Contains(r.Body.String(), "subscription") {
		t.Fatal("unsafe preview response")
	}
	r = request(a, "GET", preview+"?qr=1", admin, "")
	requireStatus(t, r, 200)
	if r.Header().Get("Content-Type") != "image/png" || r.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(r.Body.String(), "\x89PNG") {
		t.Fatal("missing private QR")
	}
	r = request(a, "GET", "/api/admin/xray", admin, "")
	requireStatus(t, r, 200)
	if !strings.Contains(r.Body.String(), `"transport":"xhttp"`) || !strings.Contains(r.Body.String(), `"domain":"site.example"`) || strings.Contains(r.Body.String(), link.User.Username()) || strings.Contains(r.Body.String(), strings.Trim(link.Query().Get("path"), "/")) {
		t.Fatal("incorrect admin metadata")
	}
	inbox(0)

	publish(true, 204)
	publish(true, 204)
	inbox(1)
	requireStatus(t, request(a, "GET", preview, admin, ""), 404)
	r = request(a, "GET", profile+"/import", admin, "")
	requireStatus(t, r, 200)
	var exported struct {
		Subscription string
		Links        []string
	}
	if err = json.Unmarshal(r.Body.Bytes(), &exported); err != nil || len(exported.Links) != 1 || exported.Links[0] != data.Link {
		t.Fatal("published link differs from preview")
	}
	sub, err := url.Parse(exported.Subscription)
	if err != nil {
		t.Fatal(err)
	}
	r = request(a, "GET", sub.Path, identity{}, "")
	requireStatus(t, r, 200)
	decoded, err := base64.StdEncoding.DecodeString(r.Body.String())
	if err != nil || string(decoded) != data.Link {
		t.Fatal("unexpected subscription payload")
	}
	publish(false, 204)
	requireStatus(t, request(a, "GET", sub.Path, identity{}, ""), 503)
	requireStatus(t, request(a, "GET", preview, admin, ""), 200)
	requireStatus(t, request(a, "DELETE", profile, admin, ""), 204)
	requireStatus(t, request(a, "GET", preview, admin, ""), 404)
	finish()
	requireStatus(t, request(a, "GET", preview, admin, ""), 404)
	publish(true, 204)
	inbox(1)
}

func TestXHTTPValidationAndRetry(t *testing.T) {
	a, admin, id, _, _ := vpnSetup(t)
	ctx := context.Background()
	path := "/api/admin/servers/" + id
	deploy := func(body string, status int) {
		t.Helper()
		requireStatus(t, request(a, "POST", path+"/xray", admin, body), status)
	}
	for _, bad := range []string{
		`{"transport":"other"}`, `{"transport":"reality","domain":"site.example"}`,
		`{"transport":"xhttp","published":false}`, `{"transport":"xhttp","domain":"site.example","published":true}`,
		`{"transport":"xhttp","domain":"https://site.example","published":false}`,
		`{"transport":"xhttp","domain":"192.0.2.1","published":false}`,
	} {
		deploy(bad, 400)
	}

	deploy(hiddenSite, 204)
	corrected := strings.Replace(hiddenSite, "Site.Example", "fixed.example", 1)
	deploy(corrected, 409)
	deploy(`{"transport":"reality"}`, 409)
	first, err := a.db.XNext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.db.XFinish(ctx, first, "", "dns"); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(a, "POST", path+"/xray-publication", admin, `{"published":true}`), 409)
	guard, err := a.db.BeginServerUse(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	deploy(corrected, 409)
	guard.Rollback(ctx)
	deploy(corrected, 204)
	if err = a.db.XFinish(ctx, first, first.Domain, ""); err != nil {
		t.Fatal(err)
	}
	nodes, err := a.db.XNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].Applied != 0 || nodes[0].Domain != "fixed.example" {
		t.Fatal("stale result accepted", err)
	}
	// Legacy retry must preserve the identity, domain and hidden state.
	deploy("", 204)
	final, err := a.db.XNext(ctx)
	if err != nil || final.Domain != "fixed.example" || final.Transport != "xhttp" || string(first.Key) != string(final.Key) {
		t.Fatal("unexpected retry", err)
	}
	if err = a.db.XFinish(ctx, final, final.Domain, ""); err != nil {
		t.Fatal(err)
	}
	nodes, err = a.db.XNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].Published || nodes[0].Applied != final.Revision {
		t.Fatal("retry published the node", err)
	}
	deploy(hiddenSite, 409)
	edit := `{"edit_revision":1,"name":"Site","hostname":"vpn.example","ssh_user":"root","ssh_port":22,"endpoint":"vpn.example","ssh_auth_method":"key"}`
	requireStatus(t, request(a, "PUT", path, admin, edit), 400)
	if err = a.db.EditServer(ctx, admin.user, store.Server{ID: id, Endpoint: "vpn.example", EditRevision: 1, Hostname: "192.0.2.10", SSHPort: 443}, nil); err != store.ErrXrayHost {
		t.Fatal("SSH collision allowed", err)
	}
}

func TestXHTTPMixedSubscription(t *testing.T) {
	a, admin, id, _, _ := vpnSetup(t)
	ctx := context.Background()
	user := account(t, a, "user")
	dev := deviceFor(t, a, user, "Tablet")
	profile := "/api/devices/" + dev + "/xray"
	server := "/api/admin/servers/" + id + "/xray"
	requireStatus(t, request(a, "POST", server, admin, ""), 204)
	finish := func(mode string) {
		t.Helper()
		job, err := a.db.XNext(ctx)
		if err != nil || job.Transport != mode {
			t.Fatal("unexpected transport", err)
		}
		if err = a.db.XFinish(ctx, job, "site.example", ""); err != nil {
			t.Fatal(err)
		}
	}
	finish("reality")
	requireStatus(t, request(a, "POST", server, admin, hiddenSite), 409)
	requireStatus(t, request(a, "POST", profile, user, ""), 204)
	finish("reality")
	links := func(want int) []string {
		t.Helper()
		r := request(a, "GET", profile+"/import", user, "")
		requireStatus(t, r, 200)
		var result struct{ Links []string }
		if json.Unmarshal(r.Body.Bytes(), &result) != nil || len(result.Links) != want {
			t.Fatal("wrong number of subscription links")
		}
		return result.Links
	}
	original := links(1)[0]
	if !strings.Contains(original, "security=reality") {
		t.Fatal("legacy transport changed")
	}
	for _, host := range []string{"vpn.example", "2001:db8::1", "192.0.2.20"} {
		id := cryptobox.ID()
		_, err := a.db.CreateServer(ctx, admin.user, store.Server{ID: id, Hostname: host, Name: "Trial", Fingerprint: "test", SSHUser: "root", SSHPort: 22}, []byte("fixture"))
		if err != nil {
			t.Fatal(err)
		}
		trial := "/api/admin/servers/" + id + "/xray"
		if host != "192.0.2.20" {
			requireStatus(t, request(a, "POST", trial, admin, hiddenSite), 400)
			continue
		}
		requireStatus(t, request(a, "POST", trial, admin, hiddenSite), 204)
		finish("xhttp")
		requireStatus(t, request(a, "GET", trial+"-preview/"+dev, admin, ""), 404)
		if links(1)[0] != original {
			t.Fatal("trial changed existing link")
		}
		requireStatus(t, request(a, "POST", trial+"-publication", admin, `{"published":true}`), 204)
		mixed := links(2)
		if !strings.Contains(mixed[0], "type=xhttp") || mixed[1] != original {
			t.Fatal("existing REALITY subscription changed")
		}
	}
}
