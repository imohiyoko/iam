package config

import (
	"os"
	"regexp"
	"testing"
)

// 設定の例は、そのままでも、アダプタの例の注釈を外しても読める（項目は driver と同じ段に書く）。
func TestExampleFile(t *testing.T) {
	b, err := os.ReadFile("../../iam.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
	b = regexp.MustCompile(`(?m)^( *)# ?((?:  )?(?:format|pii|pseudonym_key_env|sms_sender|push_sender|driver: (?:twilio|webhook)|account_sid|auth_token_env|from: "\+|sms_body|url: https://push|secret_env: IAM_PUSH))`).ReplaceAll(b, []byte("$1$2"))
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.EventSink.Options["format"] != "iam" || c.SMSSender.Options["account_sid"] == "" || c.PushSender.Options["url"] == "" {
		t.Fatalf("%+v %+v %+v", c.EventSink, c.SMSSender, c.PushSender)
	}
}
