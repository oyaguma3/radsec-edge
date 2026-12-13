package edge

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/oyaguma3/radsec-edge/internal/names"
	"github.com/oyaguma3/radsec-edge/internal/pki/pkitest"
	"github.com/oyaguma3/radsec-edge/internal/rsconf"
)

// TestDockerConnections は、同じ証明書の接続を本物の radsecproxy に複数張って、AP の接続の数え方を確かめる。
// 1 台で 2 本（認証と Accounting）張る AP は、1 本切れても接続中（真偽 1 つで持っていたときは、切断の行 1 つで未接続になった）。
// 接続が終わるときの radsecproxy のログの 3 つの行（lost、要求のない接続を閉じた、メッセージの検証の失敗で閉じた）と、
// コンテナの起動し直し、Docker のログの「この時刻から」の読み方も、ここで本物を相手に確かめる。
func TestDockerConnections(t *testing.T) {
	e := dockerEnv(t)
	ctx := t.Context()
	e.readyTenant(t, "tenant-a")
	tn, err := e.svc.UpdateTenant(ctx, e.user, "tenant-a", TenantInput{Port: 20994, Auth: authUp, Acct: acctUp})
	if err != nil {
		t.Fatal(err)
	}
	ap := issueTo(t, e.ca, pkitest.Leaf{CN: "tenant-a-ap-001", URI: names.SANURI("example", "tenant-a", "ap-001")})
	if _, err := e.svc.PutAP(ctx, e.user, "tenant-a", "ap-001", nil); err != nil {
		t.Fatal(err)
	}
	if rec, err := e.svc.Apply(ctx, e.user, "tenant-a"); err != nil {
		t.Fatalf("Apply = %+v, %v", rec, err)
	}
	logs := func() string {
		out, _ := e.svc.Agent.Logs(ctx, "tenant-a", 60)
		return out
	}
	dial := func() *rsConn {
		t.Helper()
		var c *rsConn
		var err error
		for range 10 {
			if c, err = dialRS(tn.Port, ap); err == nil {
				t.Cleanup(c.close)
				return c
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("dial: %v\n%s", err, logs())
		return nil
	}
	state := func() SeenState {
		t.Helper()
		if err := e.svc.RefreshLastSeen(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := e.svc.Agent.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := st.Container("tenant-a")
		seen, err := e.svc.APSeen(ctx, "tenant-a", c.StartedAt)
		if err != nil {
			t.Fatal(err)
		}
		return seen["ap-001"]
	}
	// ログは少し遅れて届くので、その数になるのを待つ。
	wait := func(what string, conns int) {
		t.Helper()
		var last SeenState
		for range 30 {
			if last = state(); last.Connections == conns && last.Up == (conns > 0) {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("%s: ap-001 = %+v, want %d connections\n%s", what, last, conns, logs())
	}

	c1, c2 := dial(), dial()
	wait("two connections", 2)
	// 続けて読んでも数は変わらない（前回の最後の行を、二重に数えない）。
	for range 3 {
		if s := state(); s.Connections != 2 {
			t.Fatalf("read again: ap-001 = %+v\n%s", s, logs())
		}
	}
	c1.close()
	wait("one is closed", 1)
	for range 3 {
		if s := state(); s.Connections != 1 || !s.Up {
			t.Fatalf("read again after a close: ap-001 = %+v\n%s", s, logs())
		}
	}

	// Message-Authenticator の合わない Access-Request（共有の秘密の違う AP と同じ）を送ると、radsecproxy は接続を閉じる。
	// そのときの行には client の名前が出ないので、送信元の IP から持ち主を決める。
	bad := append([]byte{1, 1, 0, 38}, make([]byte, 16)...)
	rand.Read(bad[4:20])
	bad = append(bad, 80, 18)
	bad = append(bad, make([]byte, 16)...)
	if _, err := c2.c.Write(bad); err != nil {
		t.Fatal(err)
	}
	wait("closed after a bad message", 0)
	if l := logs(); !strings.Contains(l, "message authentication/validation failed, closing connection from") {
		t.Errorf("no line of the validation failure:\n%s", l)
	}

	// コンテナを起動し直すと、前の接続の切断の行は出ない。0 から数え直す。
	dial()
	wait("connected again", 1)
	if err := e.svc.Agent.Restart(ctx, tn.ID); err != nil {
		t.Fatal(err)
	}
	dial()
	wait("after a restart", 1)

	// 要求のない接続を IdleTimeout で閉じたときの行（ひな形の版 1 のテナントで出る。版 2 は IdleTimeout 0 で閉じない）も切断として数える。
	_, b, err := e.svc.Store.Current("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	conf := string(b[rsconf.FileConf])
	if !strings.Contains(conf, "\n    IdleTimeout 0\n") {
		t.Fatalf("no IdleTimeout 0 in the config:\n%s", conf)
	}
	b[rsconf.FileConf] = []byte(strings.ReplaceAll(conf, "\n    IdleTimeout 0\n", "\n    IdleTimeout 2\n"))
	gen, err := e.svc.Store.Stage(tn.Slug, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.Activate(tn.Slug, gen); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Agent.Restart(ctx, tn.ID); err != nil {
		t.Fatal(err)
	}
	dial()
	wait("closed by the idle timeout", 0)
	if l := logs(); !strings.Contains(l, "(no requests), closing connection") {
		t.Errorf("no line of the idle timeout:\n%s", l)
	}
	if s := state(); s.LastUp.IsZero() || s.LastDown.Before(s.LastUp) {
		t.Errorf("times after the idle timeout: %+v", s)
	}
}
