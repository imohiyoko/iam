// Package export は本人のデータの書き出し（フィーチャー data_export。ADR 0160）の、フィーチャーとファイルの形を持つ。
// 中身は本人の API の応答をそのまま使うので、server/app が集める。
package export

import (
	"time"

	"github.com/imohiyoko/iam/shared/feature"
)

// Feature は本人のデータの書き出し（既定オフ）。持つデータは無い。
var Feature = feature.Feature{Name: feature.DataExport, DataVersion: 1}

// Format はファイルの形の名前と版。項目を足すだけなら変えず、読み手が壊れる変更で数を上げる。
const Format = "iam-data-export/1"

// EventExported は本人がデータを書き出したこと（監査ログ）。
const EventExported = "user.data_exported"

// Filename はブラウザが保存するときの名前。
func Filename(at time.Time) string { return "iam-data-" + at.UTC().Format("20060102-150405") + ".json" }
