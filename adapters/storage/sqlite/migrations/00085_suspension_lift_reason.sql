-- 停止の解除の理由（ADR 0130）。既存の行は空（理由を残していなかった）。

-- +goose Up
ALTER TABLE authn_suspensions ADD COLUMN lift_reason TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE authn_suspensions DROP COLUMN lift_reason;
