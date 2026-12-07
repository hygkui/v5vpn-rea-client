package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestThemeRoundTripAndLegacyDefault covers the migration path that matters:
// setting.xml files written before the theme setting existed must keep the
// original dark UI, must not gain a theme attribute on the next save (so the
// original V5VPN client can still read them), and an explicit light choice
// must survive a save/load cycle.
func TestThemeRoundTripAndLegacyDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), SettingXMLFilename)
	legacy := `<?xml version="1.0" encoding="UTF-8"?>
<SETTING_INFO><COMMON remember="1" autologin="0"></COMMON><GATEWAY LastUseGateway="gw"></GATEWAY></SETTING_INFO>`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	cfg, err := LoadSettingXML(path)
	if err != nil {
		t.Fatalf("load legacy config: %v", err)
	}
	if cfg.Theme != "" {
		t.Fatalf("legacy config theme = %q, want empty", cfg.Theme)
	}
	if got := EffectiveTheme(cfg.Theme); got != ThemeDark {
		t.Errorf("legacy EffectiveTheme = %q, want %q", got, ThemeDark)
	}

	if err := cfg.SaveSettingXML(path); err != nil {
		t.Fatalf("save legacy config: %v", err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if strings.Contains(string(saved), "theme=") {
		t.Errorf("saving an untouched legacy config must not emit theme=; got:\n%s", saved)
	}

	cfg.Theme = ThemeLight
	if err := cfg.SaveSettingXML(path); err != nil {
		t.Fatalf("save light config: %v", err)
	}
	reloaded, err := LoadSettingXML(path)
	if err != nil {
		t.Fatalf("reload light config: %v", err)
	}
	if reloaded.Theme != ThemeLight || EffectiveTheme(reloaded.Theme) != ThemeLight {
		t.Errorf("theme after reload = %q (effective %q), want %q", reloaded.Theme, EffectiveTheme(reloaded.Theme), ThemeLight)
	}
	if got := EffectiveTheme("unsupported"); got != ThemeDark {
		t.Errorf("EffectiveTheme(unsupported) = %q, want %q", got, ThemeDark)
	}
}
