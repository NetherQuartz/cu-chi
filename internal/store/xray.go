package store

import (
	"context"
	"errors"
	"net/netip"

	"github.com/NetherQuartz/cu-chi/internal/xray"
	"github.com/jackc/pgx/v5"
)

type XNode struct {
	ActivityEnabled bool   `json:"activity_enabled"`
	Transport       string `json:"transport"`
	Domain          string `json:"domain"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	Host            string `json:"-"`
	SNI             string `json:"sni"`
	Public, Short   string `json:"-"`
	Revision        int64  `json:"revision"`
	Applied         int64  `json:"applied"`
	Error           string `json:"error"`
	Published       bool   `json:"published"`
}
type XDevice struct {
	ID       string `json:"device_id"`
	Desired  bool   `json:"desired"`
	Revision int64  `json:"revision"`
	Secret   []byte `json:"-"`
}

func (s *Store) XNodes(ctx context.Context) ([]XNode, error) {
	rows, e := s.Pool.Query(ctx, `SELECT s.id,s.name,s.hostname,n.sni,n.public_key,n.short_id,n.revision,n.applied,n.error,n.published,n.transport,n.domain,n.activity_enabled FROM xray_nodes n JOIN servers s ON s.id=n.server_id ORDER BY s.created_at DESC`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []XNode{}
	for rows.Next() {
		var n XNode
		if e = rows.Scan(&n.ID, &n.Name, &n.Host, &n.SNI, &n.Public, &n.Short, &n.Revision, &n.Applied, &n.Error, &n.Published, &n.Transport, &n.Domain, &n.ActivityEnabled); e != nil {
			return nil, e
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

var (
	ErrXrayHost      = errors.New("XHTTP requires IPv4 and a separate SSH port")
	ErrXrayConfig    = errors.New("invalid Xray transport or domain")
	ErrXrayImmutable = errors.New("Xray configuration is locked")
	ErrXrayHidden    = errors.New("XHTTP must start unpublished")
	ErrXrayPending   = errors.New("XHTTP is not ready for publication")
)

func validXHTTPHost(host string, port int) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is4() && port != 443
}

type XDeployment struct {
	Transport string `json:"transport"`
	Domain    string `json:"domain"`
	Published bool   `json:"published"`
}

func (s *Store) XDeploy(ctx context.Context, u User, id string, key []byte, pub, short string, published bool) error {
	return s.XDeployConfigured(ctx, u, id, key, pub, short, XDeployment{Published: published})
}

// An omitted transport retries the existing mode. Only a new node defaults to REALITY.
func (s *Store) XDeployConfigured(ctx context.Context, u User, id string, key []byte, pub, short string, opt XDeployment) error {
	switch opt.Transport {
	case "", "reality":
		if opt.Domain != "" {
			return ErrXrayConfig
		}
	case "xhttp":
		if !xray.ValidDomain(opt.Domain) {
			return ErrXrayConfig
		}
		if opt.Published {
			return ErrXrayHidden
		}
	default:
		return ErrXrayConfig
	}
	tx, e := vpnTx(ctx, s)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = checkGuardProtocol(ctx, tx, id, true); e != nil {
		return e
	}
	var host, transport, domain string
	var port int
	var canCorrect bool
	e = tx.QueryRow(ctx, `SELECT s.hostname,s.ssh_port,COALESCE(n.transport,''),COALESCE(n.domain,''),
 COALESCE(n.applied=0 AND NOT n.published AND n.error<>'' AND n.retry_at>clock_timestamp(),false)
 FROM servers s LEFT JOIN xray_nodes n ON n.server_id=s.id WHERE s.id=$1 AND s.deleted_at IS NULL`, id).Scan(&host, &port, &transport, &domain, &canCorrect)
	if errors.Is(e, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if e != nil {
		return e
	}
	if opt.Transport == "" {
		opt.Transport, opt.Domain = transport, domain
		if opt.Transport == "" {
			opt.Transport = "reality"
		}
	}
	if transport != "" && transport != opt.Transport {
		return ErrXrayImmutable
	}
	if opt.Transport == "xhttp" && !validXHTTPHost(host, port) {
		return ErrXrayHost
	}
	if transport != "" && domain != opt.Domain {
		// Before the first success, only allow corrections inside the retry
		// delay. XNext uses the same queue lock and cannot claim this revision.
		if !canCorrect {
			return ErrXrayImmutable
		}
		if e = lockServerEdit(ctx, tx, id); e != nil {
			return e
		}
	}
	_, e = tx.Exec(ctx, `INSERT INTO xray_nodes(server_id,identity,public_key,short_id,published,transport,domain)
 VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT(server_id) DO UPDATE SET domain=excluded.domain,revision=nextval('xray_revision'),retry_at=now(),error=''`, id, key, pub, short, opt.Published, opt.Transport, opt.Domain)
	if e != nil {
		return e
	}
	if e = audit(ctx, tx, u.ID, "xray.deploy", id); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// Announce once per server, in the same transaction that makes it available.
// The marker survives inbox retention, later reconciles, and visibility changes.
func announceXrayAvailability(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `WITH first_publication AS (
   UPDATE xray_nodes SET availability_announced=true
   WHERE server_id=$1 AND published AND applied=revision AND applied>0 AND error='' AND NOT availability_announced
   RETURNING server_id
 )
 INSERT INTO notifications(user_id,event_key,kind,severity,server_id)
 SELECT u.id,'xray:available:'||n.server_id::text,'xray_available','info',n.server_id
 FROM first_publication n CROSS JOIN users u WHERE u.role IN ('admin','user')`, id)
	return err
}

func (s *Store) XPublish(ctx context.Context, id string, published bool) error {
	tx, err := vpnTx(ctx, s)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if published {
		var pending bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM xray_nodes WHERE server_id=$1 AND transport='xhttp'
   AND (applied=0 OR applied<>revision OR error<>''))`, id).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return ErrXrayPending
		}
	}
	tag, err := tx.Exec(ctx, "UPDATE xray_nodes SET published=$2 WHERE server_id=$1", id, published)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err = announceXrayAvailability(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) XDevices(ctx context.Context, u User) ([]XDevice, error) {
	rows, e := s.Pool.Query(ctx, `SELECT x.device_id,x.desired,x.revision FROM xray_devices x JOIN devices d ON d.id=x.device_id WHERE d.user_id=$1 OR $2`, u.ID, u.Role == "admin")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []XDevice{}
	for rows.Next() {
		var d XDevice
		if e = rows.Scan(&d.ID, &d.Desired, &d.Revision); e != nil {
			return nil, e
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
func (s *Store) XChange(ctx context.Context, u User, id string, issue bool, secret []byte, hash string) error {
	tx, e := vpnTx(ctx, s)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var allowed bool
	if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM devices WHERE id=$1 AND platform<>'gateway' AND (user_id=$2 OR $3))`, id, u.ID, u.Role == "admin").Scan(&allowed); e != nil {
		return e
	}
	if !allowed {
		return ErrNotFound
	}
	var rev int64
	if e = tx.QueryRow(ctx, "SELECT nextval('xray_revision')").Scan(&rev); e != nil {
		return e
	}
	action := "xray.revoked_requested"
	if issue {
		var ready bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM xray_nodes WHERE applied>0
 AND (published OR (transport='xhttp' AND applied=revision AND error='' AND
 EXISTS(SELECT 1 FROM devices d JOIN users u ON u.id=d.user_id
 WHERE d.id=$1 AND u.id=$2 AND u.role='admin'))))`, id, u.ID).Scan(&ready); e != nil {
			return e
		}
		if !ready {
			return ErrConflict
		}
		action = "xray.issued"
		tag, e := tx.Exec(ctx, `INSERT INTO xray_devices(device_id,secret,token_hash,revision) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, id, secret, hash, rev)
		if e != nil {
			return e
		}
		if tag.RowsAffected() == 0 {
			return ErrConflict
		}
	} else {
		tag, e := tx.Exec(ctx, "UPDATE xray_devices SET desired=false,revision=$2 WHERE device_id=$1 AND desired", id, rev)
		if e != nil {
			return e
		}
		if tag.RowsAffected() == 0 {
			return ErrConflict
		}
	}
	if _, e = tx.Exec(ctx, "UPDATE xray_nodes SET revision=$1,retry_at=now(),error=''", rev); e != nil {
		return e
	}
	if !issue {
		if e = pruneRevokedXDevices(ctx, tx); e != nil {
			return e
		}
	}
	if e = audit(ctx, tx, u.ID, action, id); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (s *Store) ArchivedXServers(ctx context.Context, u User) (map[string][]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT a.device_id,s.display_name FROM archived_xray_devices a
 JOIN servers s ON s.id=a.server_id JOIN devices d ON d.id=a.device_id
 WHERE d.user_id=$1 OR $2 ORDER BY s.display_name,s.id`, u.ID, u.Role == "admin")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var id, name string
		if err = rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = append(out[id], name)
	}
	return out, rows.Err()
}

type XWork struct {
	ID, SNI, Transport, Domain string
	Revision                   int64
	Key                        []byte
	Clients                    []XDevice
	StatsLabels                map[string]string
}

func (s *Store) XNext(ctx context.Context) (w XWork, err error) {
	tx, e := vpnTx(ctx, s)
	if e != nil {
		return w, e
	}
	defer tx.Rollback(ctx)
	e = tx.QueryRow(ctx, `SELECT server_id,sni,revision,identity,transport,domain FROM xray_nodes WHERE revision>applied AND retry_at<=now() ORDER BY retry_at,server_id LIMIT 1`).Scan(&w.ID, &w.SNI, &w.Revision, &w.Key, &w.Transport, &w.Domain)
	if e != nil {
		return w, e
	}
	rows, e := tx.Query(ctx, `SELECT device_id,secret FROM xray_devices WHERE desired
 UNION ALL SELECT g.device_id,p.secret FROM gateway_xray_peers p
 JOIN gateways g ON g.id=p.gateway_id WHERE p.server_id=$1
 ORDER BY device_id`, w.ID)
	if e != nil {
		return w, e
	}
	for rows.Next() {
		var d XDevice
		if e = rows.Scan(&d.ID, &d.Secret); e != nil {
			rows.Close()
			return w, e
		}
		w.Clients = append(w.Clients, d)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return w, e
	}
	return w, tx.Commit(ctx)
}
func (s *Store) XFinish(ctx context.Context, w XWork, sni, failure string) error {
	tx, e := vpnTx(ctx, s)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if failure != "" {
		_, e = tx.Exec(ctx, "UPDATE xray_nodes SET error=$3,retry_at=now()+interval '3 minutes' WHERE server_id=$1 AND revision=$2", w.ID, w.Revision, failure)
	} else {
		tag, err := tx.Exec(ctx, "UPDATE xray_nodes SET applied=$2,sni=$3,error='',activity_enabled=$5 WHERE server_id=$1 AND domain=$4 AND applied<=$2", w.ID, w.Revision, sni, w.Domain, w.StatsLabels != nil)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		e = replaceXrayCounters(ctx, tx, w)
		if e == nil {
			e = announceXrayAvailability(ctx, tx, w.ID)
		}
		if e == nil {
			e = pruneRevokedXDevices(ctx, tx)
		}
	}
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func pruneRevokedXDevices(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "DELETE FROM xray_devices d WHERE NOT desired AND NOT EXISTS(SELECT 1 FROM xray_nodes n WHERE n.applied<d.revision)")
	return err
}
func (s *Store) XSecret(ctx context.Context, u User, id, hash string) (XDevice, error) {
	var d XDevice
	e := s.Pool.QueryRow(ctx, `SELECT x.device_id,x.revision,x.secret FROM xray_devices x JOIN devices d ON d.id=x.device_id JOIN users u ON u.id=d.user_id WHERE x.desired AND u.role<>'denied' AND (($1<>'' AND x.token_hash=$1) OR (d.id::text=$2 AND (d.user_id::text=$3 OR $4)))`, hash, id, u.ID, u.Role == "admin").Scan(&d.ID, &d.Revision, &d.Secret)
	if errors.Is(e, pgx.ErrNoRows) {
		e = ErrNotFound
	}
	return d, e
}

// XPreview deliberately excludes other users' devices, even for an administrator.
// Node visibility, confirmation and device ownership are checked in one snapshot.
func (s *Store) XPreview(ctx context.Context, u User, server, device string) (XNode, XDevice, error) {
	var n XNode
	var d XDevice
	err := s.Pool.QueryRow(ctx, `SELECT n.server_id,s.name,n.transport,n.domain,n.short_id,x.device_id,x.secret
 FROM xray_nodes n JOIN servers s ON s.id=n.server_id
 JOIN xray_devices x ON x.device_id=$2 JOIN devices d ON d.id=x.device_id JOIN users u ON u.id=d.user_id
 WHERE n.server_id=$1 AND s.deleted_at IS NULL AND n.transport='xhttp' AND NOT n.published
 AND n.applied>0 AND n.applied=n.revision AND n.error='' AND n.applied>=x.revision
 AND u.id=$3 AND u.role='admin' AND x.desired AND d.platform<>'gateway'`, server, device, u.ID).Scan(&n.ID, &n.Name, &n.Transport, &n.Domain, &n.Short, &d.ID, &d.Secret)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return n, d, err
}
