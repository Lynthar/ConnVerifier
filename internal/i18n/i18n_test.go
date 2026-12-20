package i18n

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestCatalogsHaveSameKeys(t *testing.T) {
	base, err := Load(Default)
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range Supported {
		c, err := Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(c.Keys(), base.Keys()) {
			t.Errorf("%s keys differ from %s", lang, Default)
		}
	}
}

func TestDetect(t *testing.T) {
	const notAsked = "\x00" // the system language must not be read when a variable is set
	tests := []struct {
		name   string
		env    map[string]string
		system string
		want   string
	}{
		{"nothing known", nil, "", "zh-CN"},
		{"system english", nil, "en-US", "en"},
		{"system chinese", nil, "zh-Hans-US", "zh-CN"},
		{"system unsupported", nil, "de-DE", "zh-CN"},
		{"empty variable is unset", map[string]string{"LC_ALL": ""}, "en-GB", "en"},
		{"LANG english", map[string]string{"LANG": "en_US.UTF-8"}, notAsked, "en"},
		{"LANG chinese", map[string]string{"LANG": "zh_CN.UTF-8"}, notAsked, "zh-CN"},
		{"LC_ALL wins", map[string]string{"LC_ALL": "en_GB.UTF-8", "LANG": "zh_CN.UTF-8"}, notAsked, "en"},
		{"LC_MESSAGES before LANG", map[string]string{"LC_MESSAGES": "en", "LANG": "zh_TW"}, notAsked, "en"},
		{"C locale is English", map[string]string{"LC_ALL": "C", "LANG": "zh_CN.UTF-8"}, notAsked, "en"},
		{"C.UTF-8 is English", map[string]string{"LANG": "C.UTF-8"}, notAsked, "en"},
		{"unsupported variable falls back", map[string]string{"LANG": "de_DE.UTF-8"}, notAsked, "zh-CN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			system := func() string {
				if tt.system == notAsked {
					t.Fatal("system language read although a locale variable is set")
				}
				return tt.system
			}
			if got := Detect(func(k string) string { return tt.env[k] }, system); got != tt.want {
				t.Fatalf("Detect = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNormalize(t *testing.T) {
	for tag, want := range map[string]string{"zh": "zh-CN", "zh-CN": "zh-CN", "zh_Hans": "zh-CN", "EN": "en", "en-US": "en", "C": "en", "C.UTF-8": "en", "POSIX": "en"} {
		if got, ok := Normalize(tag); !ok || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", tag, got, ok, want)
		}
	}
	for _, tag := range []string{"", "fr_FR", "de"} {
		if _, ok := Normalize(tag); ok {
			t.Errorf("Normalize(%q) accepted an unsupported tag", tag)
		}
	}
}

func TestText(t *testing.T) {
	c := &Catalog{msgs: map[string]string{"k": "{a} and {b}"}}
	if got := c.Text("k", map[string]any{"a": 1, "b": "{a}"}); got != "1 and {a}" {
		t.Fatalf("Text = %q; substituted values must not be substituted again", got)
	}
	if got := c.Text("missing.key", nil); got != "missing.key" {
		t.Fatalf("missing key rendered as %q, want the key itself", got)
	}
}

func TestErrorText(t *testing.T) {
	err := Errorf("config.baseline.rate", map[string]any{"max": 50})
	if got := err.Error(); got != "rate must be 1 to 50" {
		t.Fatalf("Error() = %q", got)
	}
	cat, loadErr := Load("zh-CN")
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{err, "rate 必须在 1 到 50 之间"},
		{fmt.Errorf("validation: %w", err), "rate 必须在 1 到 50 之间"},
		{errors.New("ordinary error"), "ordinary error"},
	} {
		if got := Text(cat, tc.err); got != tc.want {
			t.Errorf("Text(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	cause := Errorf("config.protocol.decoded_length", map[string]any{"want": 32, "got": 31})
	pin := Errorf("config.protocol.invite_pin", map[string]any{"error": cause})
	if got := Text(cat, pin); got != "邀请码中的公钥指纹有误（需要 32 字节，实际为 31 字节）" || !errors.Is(pin, cause) {
		t.Errorf("invite diagnostic lost its localized cause: %q", got)
	}
}
