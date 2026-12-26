-- 停止の解除の理由（ADR 0130。SQLite の 00085）。既存の行は空（理由を残していなかった）。

-- +goose Up
ALTER TABLE authn_suspensions ADD COLUMN lift_reason TEXT COLLATE "C" NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE authn_suspensions DROP COLUMN lift_reason;
