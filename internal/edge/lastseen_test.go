package edge

import (
	"testing"
	"time"

	"github.com/oyaguma3/radsec-edge/internal/db"
)

// radsecproxy 1.11.2 の LogLevel 2 の行（設計概要 §18.1 の V4。段階 3 の結合の試験で見た形）。先頭は Docker の時刻。
const sampleLogs = `2027-01-15T08:00:00.000000001Z Fri Jan 15 08:00:00 2027: Global LogLevel 2
2027-01-15T08:00:01.000000000Z Fri Jan 15 08:00:01 2027: tlsservernew: TLS connection from 172.18.0.1, client tenant-a-ap-001, subject CN=tenant-a-ap-001, TLSv1.3 with cipher TLS_AES_128_GCM_SHA256 up
2027-01-15T08:00:02.000000000Z Fri Jan 15 08:00:02 2027: tlsservernew: TLS connection from 172.18.0.1, client tenant-a-probe, subject CN=tenant-a-probe, TLSv1.3 with cipher TLS_AES_128_GCM_SHA256 up
2027-01-15T08:00:03.000000000Z Fri Jan 15 08:00:03 2027: verify error: num=23:certificate revoked:depth=0:CN=tenant-a-ap-002
2027-01-15T08:00:03.000000001Z Fri Jan 15 08:00:03 2027: tlsservernew: SSL accept from tenant-a-ap-001 (172.18.0.1) failed: error:0A000086:SSL routines::certificate verify failed
2027-01-15T08:00:04.000000000Z Fri Jan 15 08:00:04 2027: tlsserverrd: connection from 172.18.0.1, client tenant-a-ap-001 lost
2027-01-15T08:00:05.000000000Z Fri Jan 15 08:00:05 2027: tlsservernew: TLS connection from 172.18.0.9, client tenant-a-unknown, subject CN=x, TLSv1.3 up
not a log line
`

func TestParseSeen(t *testing.T) {
	events, last := parseSeen(sampleLogs, map[string]string{"tenant-a-ap-001": "ap-001", "tenant-a-ap-002": "ap-002"})
	want := []struct {
		ap   string
		kind db.SeenKind
		ip   string
	}{{"ap-001", db.SeenUp, "172.18.0.1"}, {"ap-002", db.SeenReject, ""}, {"ap-001", db.SeenDown, "172.18.0.1"}}
	if len(events) != len(want) {
		t.Fatalf("events = %+v", events)
	}
	for i, w := range want {
		if e := events[i]; e.AP != w.ap || e.Kind != w.kind || e.IP != w.ip {
			t.Errorf("event %d = %+v, want %+v", i, e, w)
		}
	}
	if !last.Equal(time.Date(2027, 1, 15, 8, 0, 5, 0, time.UTC)) {
		t.Errorf("last = %v", last)
	}
}

func TestRefreshLastSeen(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.readyTenant(t, "tenant-a")
	e.svc.PutAP(ctx, e.user, "tenant-a", "ap-001", nil)
	e.svc.PutAP(ctx, e.user, "tenant-a", "ap-002", nil)
	if _, err := e.svc.Apply(ctx, e.user, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2027, 1, 15, 7, 59, 0, 0, time.UTC)
	e.agent.Containers["tenant-a"].StartedAt = started
	e.agent.LogsText["tenant-a"] = sampleLogs
	if err := e.svc.RefreshLastSeen(ctx); err != nil {
		t.Fatal(err)
	}
	// 初めて読むときは、コンテナの起動の少し前から読む。
	if got := e.agent.Since[0]; !got.Equal(started.Add(-time.Second)) {
		t.Errorf("first since = %v", got)
	}
	seen, err := e.svc.APSeen(ctx, "tenant-a", started)
	if err != nil {
		t.Fatal(err)
	}
	if a := seen["ap-001"]; !a.Known || a.Up || a.LastIP != "172.18.0.1" || a.LastDown.IsZero() {
		t.Errorf("ap-001 = %+v", a)
	}
	if b := seen["ap-002"]; b.LastReject.IsZero() {
		t.Errorf("ap-002 = %+v", b)
	}
	// 次は前回の続き（最後の行の時刻）から読む。
	e.agent.LogsText["tenant-a"] = "2027-01-15T09:00:00Z x: tlsservernew: TLS connection from 172.18.0.2, client tenant-a-ap-001, subject CN=tenant-a-ap-001, TLSv1.3 up\n"
	if err := e.svc.RefreshLastSeen(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.agent.Since[1]; !got.Equal(time.Date(2027, 1, 15, 8, 0, 5, 0, time.UTC)) {
		t.Errorf("second since = %v", got)
	}
	seen, _ = e.svc.APSeen(ctx, "tenant-a", started)
	if a := seen["ap-001"]; !a.Up || a.LastIP != "172.18.0.2" {
		t.Errorf("ap-001 after reconnect = %+v", a)
	}
	// コンテナを起動し直したら、その前の接続は切れたものとして扱う。
	seen, _ = e.svc.APSeen(ctx, "tenant-a", time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC))
	if seen["ap-001"].Up {
		t.Error("a connection before the restart is shown as up")
	}
	// 止まっているコンテナは読まない。
	e.agent.Containers["tenant-a"].Running = false
	n := len(e.agent.Since)
	e.svc.RefreshLastSeen(ctx)
	if len(e.agent.Since) != n {
		t.Error("logs of a stopped container were read")
	}
}

// グループはブロックの名前（grp-<グループ>）と CN（<slug>-<グループ>）で引く。共通のブロックは送信元の IP ごとの出来事にする（§24.3）。
func TestParseSeenGroupAndShared(t *testing.T) {
	logs := `2027-01-15T08:00:01.000000000Z Fri Jan 15 08:00:01 2027: tlsservernew: TLS connection from 192.0.2.7, client grp-unifi, subject CN=tenant-a-unifi, TLSv1.3 with cipher TLS_AES_128_GCM_SHA256 up
2027-01-15T08:00:02.000000000Z Fri Jan 15 08:00:02 2027: verify error: num=23:certificate revoked:depth=0:CN=tenant-a-unifi
2027-01-15T08:00:03.000000000Z Fri Jan 15 08:00:03 2027: tlsservernew: TLS connection from 198.51.100.9, client shared, subject CN=aabbccddeeff, TLSv1.3 with cipher TLS_AES_128_GCM_SHA256 up
2027-01-15T08:00:04.000000000Z Fri Jan 15 08:00:04 2027: tlsserverrd: connection from 198.51.100.9, client shared lost
2027-01-15T08:00:05.000000000Z Fri Jan 15 08:00:05 2027: tlsserverrd: connection from 192.0.2.7, client grp-unifi lost
2027-01-15T08:00:06.000000000Z Fri Jan 15 08:00:06 2027: verify error: num=23:certificate revoked:depth=0:CN=aabbccddeeff
`
	events, _ := parseSeen(logs, map[string]string{"tenant-a-unifi": "unifi", "grp-unifi": "unifi"})
	want := []db.SeenEvent{
		{AP: "unifi", Kind: db.SeenUp, IP: "192.0.2.7"},
		{AP: "unifi", Kind: db.SeenReject},
		{Shared: true, Kind: db.SeenUp, IP: "198.51.100.9"},
		{Shared: true, Kind: db.SeenDown, IP: "198.51.100.9"},
		{AP: "unifi", Kind: db.SeenDown, IP: "192.0.2.7"},
	}
	if len(events) != len(want) {
		t.Fatalf("events = %+v", events)
	}
	for i, w := range want {
		e := events[i]
		if e.AP != w.AP || e.Shared != w.Shared || e.Kind != w.Kind || e.IP != w.IP {
			t.Errorf("event %d = %+v, want %+v", i, e, w)
		}
	}
}

// 接続が終わる行は 3 つある（radsecproxy 1.11.5 の tlsserverrd）。要求のない接続を閉じた行と、メッセージの検証の失敗で閉じた行
// （client の名前が出ない）も切断として読む。改行で終わっていない最後の行（agent が大きさの上限で切った行）は読まない。
func TestParseSeenClosing(t *testing.T) {
	logs := `2027-01-15T08:00:01.000000000Z Fri Jan 15 08:00:01 2027: tlsserverrd: timeout from 192.0.2.7, client grp-unifi (no requests), closing connection
2027-01-15T08:00:02.000000000Z Fri Jan 15 08:00:02 2027: tlsserverrd: timeout from 198.51.100.9, client shared (no requests), closing connection
2027-01-15T08:00:03.000000000Z Fri Jan 15 08:00:03 2027: tlsserverrd: message authentication/validation failed, closing connection from 192.0.2.8
2027-01-15T08:00:04.000000000Z Fri Jan 15 08:00:04 2027: tlsserverrd: timeout from 192.0.2.1, client tenant-a-probe (no requests), closing connection
2027-01-15T08:00:05.000000000Z Fri Jan 15 08:00:05 2027: tlsserverrd: connection from 192.0.2.7, client grp-unifi lost`
	events, last := parseSeen(logs, map[string]string{"tenant-a-unifi": "unifi", "grp-unifi": "unifi"})
	want := []db.SeenEvent{
		{AP: "unifi", Kind: db.SeenDown, IP: "192.0.2.7"},
		{Shared: true, Kind: db.SeenDown, IP: "198.51.100.9"},
		{ByIP: true, Kind: db.SeenDown, IP: "192.0.2.8"},
	}
	if len(events) != len(want) {
		t.Fatalf("events = %+v", events)
	}
	for i, w := range want {
		e := events[i]
		if e.AP != w.AP || e.Shared != w.Shared || e.ByIP != w.ByIP || e.Kind != w.Kind || e.IP != w.IP {
			t.Errorf("event %d = %+v, want %+v", i, e, w)
		}
	}
	// 途中で切れた最後の行の手前までを読んだことにする（切れた行は次の回に読む）。
	if !last.Equal(time.Date(2027, 1, 15, 8, 0, 4, 0, time.UTC)) {
		t.Errorf("last = %v", last)
	}
	if ev, last := parseSeen("2027-01-15T08:00:05Z x: tlsserverrd: connection from 192.0.2.7, client grp-unifi lost", map[string]string{"grp-unifi": "unifi"}); len(ev) != 0 || !last.IsZero() {
		t.Errorf("a line without a newline was read: %+v, %v", ev, last)
	}
}

// 1 台で 2 本（認証と Accounting）張る AP は、1 本切れても接続中（接続は数で持つ）。
// ログは前回の最後の行の時刻から読むので、その行がもう一度返っても二重に数えない。コンテナを起動し直したら 0 から数え直す。
func TestRefreshLastSeenConnections(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.readyTenant(t, "tenant-a")
	e.svc.PutAP(ctx, e.user, "tenant-a", "ap-001", nil)
	if _, err := e.svc.Apply(ctx, e.user, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2027, 1, 15, 7, 59, 0, 0, time.UTC)
	e.agent.Containers["tenant-a"].StartedAt = started
	const (
		up   = " x: tlsservernew: TLS connection from 172.18.0.1, client tenant-a-ap-001, subject CN=tenant-a-ap-001, TLSv1.3 up\n"
		lost = " x: tlsserverrd: connection from 172.18.0.1, client tenant-a-ap-001 lost\n"
	)
	read := func(name, logs string, wantUp bool, conns int) {
		t.Helper()
		e.agent.LogsText["tenant-a"] = logs
		if err := e.svc.RefreshLastSeen(ctx); err != nil {
			t.Fatal(err)
		}
		seen, err := e.svc.APSeen(ctx, "tenant-a", e.agent.Containers["tenant-a"].StartedAt)
		if a := seen["ap-001"]; err != nil || a.Up != wantUp || a.Connections != conns {
			t.Errorf("%s: ap-001 = %+v, %v, want up %v with %d connections", name, a, err, wantUp, conns)
		}
	}
	read("two connections", "2027-01-15T08:00:01Z"+up+"2027-01-15T08:00:02Z"+up, true, 2)
	// 短い接続が来て切れても（3 本目）、残りの 2 本はつながっている。
	read("a short third connection", "2027-01-15T08:00:02Z"+up+"2027-01-15T08:00:03Z"+up+"2027-01-15T08:00:04Z"+lost, true, 2)
	read("one is lost", "2027-01-15T08:00:04Z"+lost+"2027-01-15T08:00:05Z"+lost, true, 1)
	// 前回の最後の行だけが返っても、読んだ位置は戻らず、数も変わらない。
	read("only the last line again", "2027-01-15T08:00:05Z"+lost, true, 1)
	read("both are lost", "2027-01-15T08:00:06Z"+lost, false, 0)
	read("connected again", "2027-01-15T08:00:07Z"+up+"2027-01-15T08:00:08Z"+up, true, 2)

	// コンテナを起動し直した後は、前の接続を数えない（切断の行は出ない）。起動の直前（1 秒以内）に読んだ接続も数えない。
	read("just before the restart", "2027-01-15T08:59:59.5Z"+up, true, 3)
	e.agent.Containers["tenant-a"].StartedAt = time.Date(2027, 1, 15, 9, 0, 0, 0, time.UTC)
	if seen, _ := e.svc.APSeen(ctx, "tenant-a", e.agent.Containers["tenant-a"].StartedAt); seen["ap-001"].Up || seen["ap-001"].Connections != 0 {
		t.Errorf("before the first read after the restart: %+v", seen["ap-001"])
	}
	// 起動の後の行がまだなければ、読んだ位置を進めない（次の回も数え直しとして読む）。
	read("no line after the restart yet", "2027-01-15T08:59:59.5Z"+up, false, 0)
	read("after the restart", "2027-01-15T08:59:59.5Z"+up+"2027-01-15T09:00:01Z"+up, true, 1)
	read("the second connection after the restart", "2027-01-15T09:00:01Z"+up+"2027-01-15T09:00:02Z"+up, true, 2)
}
