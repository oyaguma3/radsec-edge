package edge

import (
	"bufio"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/oyaguma3/radsec-edge/internal/agent"
	"github.com/oyaguma3/radsec-edge/internal/db"
	"github.com/oyaguma3/radsec-edge/internal/names"
	"github.com/oyaguma3/radsec-edge/internal/rsconf"
)

// radsecproxy のログの行（LogLevel 2。設計概要 §18.1 の V4）。
//
//	tlsservernew: TLS connection from <IP>, client <名前>, subject CN=<CN>, TLSv1.3 ... up
//	tlsserverrd: connection from <IP>, client <名前> lost
//	tlsserverrd: timeout from <IP>, client <名前> (no requests), closing connection
//	tlsserverrd: message authentication/validation failed, closing connection from <IP>
//	verify error: num=<番号>:<理由>:depth=0:CN=<CN>
//
// 接続が終わる行は 3 つ（radsecproxy 1.11.5 の tlsserverrd）。lost は相手か回線が切ったとき（失効した証明書の接続を
// SIGHUP の後に閉じたときも）、timeout は要求のない接続を IdleTimeout で閉じたとき、最後の行は RADIUS のメッセージの
// 検証（共有の秘密の違いなど）に失敗して閉じたときで、この行だけ client の名前が出ない。
// client の名前は NAS-Identifier（§10.3）。拒否の行の「SSL accept from <名前>」の名前は送信元 IP が一致した最初の client で、
// 証明書の持ち主ではないので使わず、直前の verify error の CN（AP の証明書の CN は NAS-Identifier）で持ち主を決める。
var (
	upPattern     = regexp.MustCompile(`TLS connection from ([^,\s]+), client ([^,\s]+),.*\bup\s*$`)
	lostPattern   = regexp.MustCompile(`connection from ([^,\s]+), client ([^,\s]+) lost\s*$`)
	idlePattern   = regexp.MustCompile(`timeout from ([^,\s]+), client ([^,\s]+) \(no requests\), closing connection\s*$`)
	closedPattern = regexp.MustCompile(`message authentication/validation failed, closing connection from (\S+)\s*$`)
	rejectPattern = regexp.MustCompile(`verify error: .*\bCN\s*=\s*([^,/\s]+)`)
)

// parseSeen は、Docker の時刻を先頭に付けたログ（agent の LogsSince）から、AP とグループの接続の出来事を読む。nasToAP は
// ブロックの名前と証明書の CN から AP かグループの名前を引く（ヘルスチェック用の probe と、登録のない名前は読み飛ばす）。
// 共通のブロックの接続は、送信元の IP ごとの出来事にする（§24.3）。最後に読んだ行の時刻を返す。
// 改行で終わっていない最後の行は読まない（agent は大きさの上限でログを切るので、行の途中で切れていることがある。
// 接続は数で持つので、行を 1 つ読み落とすと数がずれる。切れた行は次の回に読む）。
func parseSeen(logs string, nasToAP map[string]string) ([]db.SeenEvent, time.Time) {
	var out []db.SeenEvent
	var last time.Time
	logs = logs[:strings.LastIndexByte(logs, '\n')+1]
	sc := bufio.NewScanner(strings.NewReader(logs))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		ts, line, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		last = at
		switch {
		case upPattern.MatchString(line):
			m := upPattern.FindStringSubmatch(line)
			if m[2] == rsconf.SharedBlock {
				out = append(out, db.SeenEvent{Shared: true, Kind: db.SeenUp, At: at, IP: m[1]})
			} else if ap, ok := nasToAP[m[2]]; ok {
				out = append(out, db.SeenEvent{AP: ap, Kind: db.SeenUp, At: at, IP: m[1]})
			}
		case lostPattern.MatchString(line), idlePattern.MatchString(line):
			m := lostPattern.FindStringSubmatch(line)
			if m == nil {
				m = idlePattern.FindStringSubmatch(line)
			}
			if m[2] == rsconf.SharedBlock {
				out = append(out, db.SeenEvent{Shared: true, Kind: db.SeenDown, At: at, IP: m[1]})
			} else if ap, ok := nasToAP[m[2]]; ok {
				out = append(out, db.SeenEvent{AP: ap, Kind: db.SeenDown, At: at, IP: m[1]})
			}
		case closedPattern.MatchString(line):
			// ヘルスチェック用の probe の接続もこの行で閉じうるが、その IP の AP が見つからなければ何もしない。
			out = append(out, db.SeenEvent{ByIP: true, Kind: db.SeenDown, At: at, IP: closedPattern.FindStringSubmatch(line)[1]})
		case rejectPattern.MatchString(line):
			m := rejectPattern.FindStringSubmatch(line)
			if ap, ok := nasToAP[m[1]]; ok {
				out = append(out, db.SeenEvent{AP: ap, Kind: db.SeenReject, At: at})
			}
		}
	}
	return out, last
}

// RefreshLastSeen は、動いているテナントのコンテナのログの続きを読み、AP の接続の状態を書き換える（§12.1）。
// 初めて読むテナントは、コンテナが起動したところから読む（その前の接続は、もう切れている）。
func (s *Service) RefreshLastSeen(ctx context.Context) error {
	st, err := s.Agent.Status(ctx)
	if err != nil {
		return err
	}
	tenants, err := s.DB.Tenants(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range tenants {
		c, ok := st.Container(t.ID)
		if !ok || !c.Running {
			continue
		}
		if err := s.refreshSeen(ctx, t, c); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Service) refreshSeen(ctx context.Context, t db.Tenant, c agent.Container) error {
	since, err := s.DB.LogCursor(ctx, t.ID)
	if err != nil {
		return err
	}
	// コンテナを起動し直すと切断の行は出ないので、接続の数を 0 から数え直す。前回の最後の行が起動より前なら、起動し直している
	// （初めて読むテナントも同じ）。起動の少し前から読み、起動より前の行（前のプロセスの行）は数えない。
	restarted := since.Before(c.StartedAt)
	if restarted {
		since = c.StartedAt.Add(-time.Second)
	}
	logs, err := s.Agent.LogsSince(ctx, t.ID, since)
	if err != nil {
		return err
	}
	aps, err := s.DB.APs(ctx, t.ID)
	if err != nil {
		return err
	}
	nasToAP := map[string]string{}
	for _, a := range aps {
		nasToAP[names.NASIdentifier(t.Slug, a.Name)] = a.Name
		if a.Kind == db.KindGroup {
			nasToAP[rsconf.GroupBlock(a.Name)] = a.Name
		}
	}
	events, last := parseSeen(logs, nasToAP)
	if last.IsZero() {
		return nil
	}
	if restarted {
		events = slices.DeleteFunc(events, func(e db.SeenEvent) bool { return e.At.Before(c.StartedAt) })
		if last.Before(c.StartedAt) {
			// 起動の後の行がまだない。読んだ位置は進めず、次の回も数え直しとして読む。
			return nil
		}
	} else {
		// 前回の最後の行（その時刻から読むので、もう一度返ることがある）を二重に数えない。
		events = slices.DeleteFunc(events, func(e db.SeenEvent) bool { return !e.At.After(since) })
		if last.Before(since) {
			last = since
		}
	}
	return s.DB.ApplySeen(ctx, t.ID, events, last, restarted)
}

// SeenState は画面に出す AP の接続の状態。
type SeenState struct {
	db.Seen
	// Known は記録があるか。Up は今つながっているか（コンテナを起動した後に接続して、1 本以上が切断していない）。
	// Up でなければ Connections は 0。
	Known, Up bool
}

// SharedSeen はテナントの共通のブロックの接続の状態を、最後の接続の新しい順に返す。コンテナの起動より前の接続は切れたものとして扱う。
func (s *Service) SharedSeen(ctx context.Context, tenantID string, startedAt time.Time) ([]db.SharedSeen, error) {
	seen, err := s.DB.SharedSeens(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for i := range seen {
		if !sinceStart(seen[i].LastUp, startedAt) {
			seen[i].Connections = 0
		}
	}
	return seen, nil
}

// APSeen はテナントの AP の接続の状態を返す。コンテナを再起動すると切断の行は出ないので、コンテナの起動より前の接続は
// 切れたものとして扱う（startedAt がゼロなら、コンテナがない・止まっているので、すべて切れている）。
func (s *Service) APSeen(ctx context.Context, tenantID string, startedAt time.Time) (map[string]SeenState, error) {
	seen, err := s.DB.Seen(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := map[string]SeenState{}
	for ap, v := range seen {
		up := v.Connections > 0 && sinceStart(v.LastUp, startedAt)
		if !up {
			v.Connections, v.Connected = 0, false
		}
		out[ap] = SeenState{Seen: v, Known: true, Up: up}
	}
	return out, nil
}

// sinceStart は、最後の接続 lastUp が、動いているコンテナの起動 startedAt より後か（startedAt がゼロなら動いていない）。
// 記録の時刻はミリ秒までなので、起動の時刻もミリ秒に切り捨てて比べる。
func sinceStart(lastUp, startedAt time.Time) bool {
	return !startedAt.IsZero() && !lastUp.Before(startedAt.Truncate(time.Millisecond))
}
