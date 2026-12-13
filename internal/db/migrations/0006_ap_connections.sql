-- AP とグループの接続を、真偽 1 つでなく数で持つ。1 台で 2 本（認証と Accounting）張る AP や、複数の機器が同じ名前でつなぐ
-- グループは、1 本切れても残りがつながっている（共通のブロックの shared_seen.connections と同じ形）。
-- connected は「数が 1 以上」として書き続ける。
ALTER TABLE ap_seen ADD COLUMN connections INTEGER NOT NULL DEFAULT 0;
UPDATE ap_seen SET connected = 0;
-- これまでの記録からは今の数が分からないので、ログを読んだ位置を消して、コンテナの起動したところから数え直す
-- （初めて読むテナントと同じ道。最後の接続の時刻などは読み直しで同じ値になる）。
DELETE FROM log_cursors;
