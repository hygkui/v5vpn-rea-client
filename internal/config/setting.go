package config

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hygkui/v5vpn-rea-client/internal/crypto"
)

// Configuration filenames for local directory
const (
	SettingXMLFilename = "setting.xml"
)

// Raw XML structures matching V5VPN setting.xml
type SettingInfoXML struct {
	XMLName xml.Name    `xml:"SETTING_INFO"`
	Common  CommonXML   `xml:"COMMON"`
	Gateway GatewayList `xml:"GATEWAY"`
}

type CommonXML struct {
	OffRelogin int `xml:"offRelogin,attr"`
	HideToTray int `xml:"HideToTray,attr"`
	LoginDebug int `xml:"LoginDebug,attr"`
	Language   int `xml:"language,attr"`
	Remember   int `xml:"remember,attr"`
	AutoLogin  int `xml:"autologin,attr"`
	TrayNotify int `xml:"trayNotify,attr"`
	// Theme is an application-level UI preference. Omitted when unset so
	// files written by this client stay compatible with the original
	// V5VPN client, and an absent attribute keeps the historical dark UI.
	Theme string `xml:"theme,attr,omitempty"`
}

type GatewayList struct {
	LastUseGateway string       `xml:"LastUseGateway,attr"`
	Gateways       []GatewayXML `xml:",any"`
}

type GatewayXML struct {
	XMLName xml.Name `xml:""`
	Name    string   `xml:"Name,attr"`
	IP      string   `xml:"Ip,attr"`
	Port    int      `xml:"Port,attr"`
	Algo    int      `xml:"algo,attr"` // 0: Standard, 1: GM/国密
	// Protocol selects the backend for this gateway. Omitted when empty so
	// the file stays readable by the original V5VPN client, which has no
	// such attribute; and an absent attribute means V5VPN on read-back,
	// which is exactly the zero-value semantics GatewayProfile relies on.
	Protocol string   `xml:"protocol,attr,omitempty"`
	User     UserList `xml:"USER"`
}

type UserList struct {
	LastUserName  string `xml:"LastUserName,attr"`
	AuthType      int    `xml:"authtype,attr"`
	CertType      int    `xml:"certtype,attr"`
	CertAutoLogin int    `xml:"certautologin,attr"`
	// CertWithPassword marks a "password + certificate" login: the gateway
	// requires both factors. authtype stays 0 (password) so the original
	// client still reads the entry the way it wrote it; this attribute is
	// omitted when false.
	CertWithPassword int `xml:"certwithpwd,attr,omitempty"`
	// CertID records the certificate selected for certificate login. The
	// original client has no such attribute; it is omitted when empty so the
	// file stays readable by it.
	CertID string    `xml:"certid,attr,omitempty"`
	Users  []UserXML `xml:",any"`
}

type UserXML struct {
	XMLName xml.Name `xml:""`
	Name    string   `xml:"Name,attr"` // base64
	Pwd     string   `xml:"Pwd,attr"`  // DES-CBC base64
	RPwd    int      `xml:"rpwd,attr"`
	Auto    int      `xml:"auto,attr"`
}

// UserAccount represents a decrypted user profile
type UserAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Remember bool   `json:"remember"`
	Auto     bool   `json:"auto"`
}

// GatewayProfile represents a VPN Gateway configuration
type GatewayProfile struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	IP            string `json:"ip"`
	Port          int    `json:"port"`
	Algo          int    `json:"algo"` // 0: Standard, 1: 国密
	LastUserName  string `json:"lastUserName"`
	AuthType      int    `json:"authType"`      // 0: password, 1: certificate, 2: anonymous
	CertType      int    `json:"certType"`      // 0: file, 2: USB key (1 was the system store, removed)
	CertAutoLogin bool   `json:"certAutoLogin"` // remember the certificate login
	// CertWithPassword selects the third login method: the gateway demands a
	// password and a client certificate at the same time.
	CertWithPassword bool          `json:"certWithPassword"`
	SelectedCertID   string        `json:"selectedCertId"`
	SavedAccounts    []UserAccount `json:"savedAccounts"`

	// Protocol selects which backend serves this gateway.
	//
	// Empty means V5VPN. That zero value is deliberate: existing
	// setting.xml files have no such field, so they deserialize to ""
	// and keep working without any migration. Only an explicit "atrust"
	// / "univpn" routes the gateway to the matching backend.
	//
	// Protocol is a property of the *gateway*, not a global switch —
	// that is what lets the backends coexist in one install without
	// V5VPN's path being touched (see ATRUST_PROTOCOL_ANALYSIS.md §14.5;
	// UniVPN 侧同理，见 docs/auth-flow.md 与 .backup/univpn/spec/08)。
	Protocol string `json:"protocol,omitempty"`
}

// Gateway protocol values. Empty string is V5VPN by convention, not by
// constant, so that untouched config files keep working.
const (
	ProtocolV5VPN  = "v5vpn"
	ProtocolATrust = "atrust"
	ProtocolUniVPN = "univpn"
)

// EffectiveProtocol returns the protocol to use for this gateway,
// normalizing the empty string to ProtocolV5VPN.
func (g GatewayProfile) EffectiveProtocol() string {
	switch g.Protocol {
	case ProtocolATrust:
		return ProtocolATrust
	case ProtocolUniVPN:
		return ProtocolUniVPN
	default:
		return ProtocolV5VPN
	}
}

// IsATrust reports whether this gateway is served by the aTrust backend.
func (g GatewayProfile) IsATrust() bool {
	return g.EffectiveProtocol() == ProtocolATrust
}

// UI theme values. An empty string is historical "dark": every config file
// written before this setting existed had no theme attribute, and defaulting
// to dark keeps those installs visually unchanged after an update.
const (
	ThemeDark  = "dark"
	ThemeLight = "light"
)

// EffectiveTheme normalizes the stored preference to one of the two themes
// the UI actually implements. Unknown values fall back to dark instead of
// leaving the page in an unstyled in-between state.
func EffectiveTheme(theme string) string {
	if theme == ThemeLight {
		return ThemeLight
	}
	return ThemeDark
}

// IsUniVPN reports whether this gateway is served by the UniVPN backend.
func (g GatewayProfile) IsUniVPN() bool {
	return g.EffectiveProtocol() == ProtocolUniVPN
}

// AppConfig represents application settings used by the client
type AppConfig struct {
	SourcePath     string           `json:"sourcePath"`
	LastUseGateway string           `json:"lastUseGateway"`
	AutoLogin      bool             `json:"autoLogin"`
	Remember       bool             `json:"remember"`
	HideToTray     bool             `json:"hideToTray"`
	Gateways       []GatewayProfile `json:"gateways"`
	// Theme is the UI color scheme. Empty means dark (legacy configs).
	Theme string `json:"theme,omitempty"`
}

// userDataDir is the per-user application data directory where the
// production build (mygo.App.Path(PathUserData)) writes and reads
// setting.xml. It defaults to "" which means "no candidate" so the
// callers fall back to the working directory / exe directory /
// configs/ candidates. main.go sets this once on startup via
// SetUserDataDir.
var userDataDir string

// SetUserDataDir tells the config package which directory to prefer when
// loading setting.xml. The directory is created if it does not already
// exist. Pass an empty string to fall back to the legacy candidates.
func SetUserDataDir(dir string) {
	userDataDir = dir
}

// configCandidates returns the paths searched, in order, for a config file.
// Production installs prefer the per-user data directory (mygo
// PathUserData) so an auto-update does not stomp the saved credentials
// when the application directory is replaced. The working directory,
// the executable directory, and configs/ remain as fallbacks so the
// developer workflow and tests still work out of the box.
func configCandidates() []string {
	candidates := []string{}
	if userDataDir != "" {
		candidates = append(candidates, filepath.Join(userDataDir, SettingXMLFilename))
	}
	candidates = append(candidates, SettingXMLFilename)
	if exePath, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exePath), SettingXMLFilename))
	}
	return append(candidates, filepath.Join("configs", SettingXMLFilename))
}

// UserDataDir returns the configured per-user data directory, or the
// empty string if none has been set.
func UserDataDir() string { return userDataDir }

// SaveSettingXML writes the config back to the file it was loaded from.
//
// Writing back to cfg.SourcePath (when the loader found one) is what makes
// portable deployments work: read exe/setting.xml, edit it, and the edit must
// land in that same file. Preferring userDataDir unconditionally would create
// a second copy there that then shadows the portable file on the next start,
// which looks exactly like "my changes disappeared after a restart".
func (cfg *AppConfig) saveToConfiguredPath(targetPath string) error {
	if targetPath == "" && cfg.SourcePath != "" {
		targetPath = cfg.SourcePath
	}
	if targetPath == "" && userDataDir != "" {
		if err := os.MkdirAll(userDataDir, 0o700); err != nil {
			return fmt.Errorf("cannot create user data dir %s: %w", userDataDir, err)
		}
		targetPath = filepath.Join(userDataDir, SettingXMLFilename)
	}
	return cfg.saveToPath(targetPath)
}
func LoadSettingXML(path string) (*AppConfig, error) {
	if path == "" {
		for _, candidate := range configCandidates() {
			if _, err := os.Stat(candidate); err == nil {
				path = candidate
				break
			}
		}
	}
	if path == "" {
		path = SettingXMLFilename
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("unable to open %s: %w", path, err)
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("unable to read %s: %w", path, err)
	}

	// Standardize encoding to UTF-8
	data = EnsureUTF8(data)

	var raw SettingInfoXML
	if err := xml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("failed to parse XML in %s: %w", path, err)
	}

	cfg := &AppConfig{
		SourcePath:     path,
		LastUseGateway: raw.Gateway.LastUseGateway,
		AutoLogin:      raw.Common.AutoLogin == 1,
		Remember:       raw.Common.Remember == 1,
		HideToTray:     raw.Common.HideToTray == 1,
		Gateways:       make([]GatewayProfile, 0, len(raw.Gateway.Gateways)),
		Theme:          raw.Common.Theme,
	}

	for idx, gw := range raw.Gateway.Gateways {
		id := fmt.Sprintf("gw-%d", idx)
		name := gw.Name
		if name == "" {
			name = gw.IP
		}

		profile := GatewayProfile{
			ID:               id,
			Name:             name,
			IP:               gw.IP,
			Port:             gw.Port,
			Algo:             gw.Algo,
			Protocol:         gw.Protocol,
			LastUserName:     gw.User.LastUserName,
			AuthType:         gw.User.AuthType,
			CertType:         gw.User.CertType,
			CertAutoLogin:    gw.User.CertAutoLogin == 1,
			CertWithPassword: gw.User.CertWithPassword == 1,
			SelectedCertID:   gw.User.CertID,
			SavedAccounts:    make([]UserAccount, 0, len(gw.User.Users)),
		}

		for _, u := range gw.User.Users {
			decUser := crypto.DecodeSettingUsername(u.Name)
			decPwd, _ := crypto.DecryptSettingPassword(u.Pwd)
			profile.SavedAccounts = append(profile.SavedAccounts, UserAccount{
				Username: decUser,
				Password: decPwd,
				Remember: u.RPwd == 1,
				Auto:     u.Auto == 1,
			})
		}

		cfg.Gateways = append(cfg.Gateways, profile)
	}

	return cfg, nil
}

// SaveSettingXML serializes AppConfig back to setting.xml. With no target
// path it writes to the file the config was loaded from (cfg.SourcePath), so
// a portable setting.xml next to the executable keeps receiving edits; a
// config with no source file is created in the per-user data directory
// configured via SetUserDataDir. Together this keeps an updater-driven
// replacement of the application directory from erasing saved credentials.
func (cfg *AppConfig) SaveSettingXML(targetPath string) error {
	if targetPath == "" {
		return cfg.saveToConfiguredPath("")
	}
	return cfg.saveToPath(targetPath)
}

// saveToPath serializes AppConfig back to setting.xml at the given path.
func (cfg *AppConfig) saveToPath(targetPath string) error {
	if targetPath == "" {
		targetPath = cfg.SourcePath
	}
	if targetPath == "" {
		targetPath = SettingXMLFilename
	}

	raw := SettingInfoXML{
		Common: CommonXML{
			HideToTray: boolToInt(cfg.HideToTray),
			Remember:   boolToInt(cfg.Remember),
			AutoLogin:  boolToInt(cfg.AutoLogin),
			Theme:      cfg.Theme,
		},
		Gateway: GatewayList{
			LastUseGateway: cfg.LastUseGateway,
			Gateways:       make([]GatewayXML, 0, len(cfg.Gateways)),
		},
	}

	for i, gw := range cfg.Gateways {
		gwTag := fmt.Sprintf("Gateway%d", i)
		gwXML := GatewayXML{
			XMLName:  xml.Name{Local: gwTag},
			Name:     gw.Name,
			IP:       gw.IP,
			Port:     gw.Port,
			Algo:     gw.Algo,
			Protocol: gw.Protocol,
			User: UserList{
				LastUserName:     gw.LastUserName,
				AuthType:         gw.AuthType,
				CertType:         gw.CertType,
				CertAutoLogin:    boolToInt(gw.CertAutoLogin),
				CertWithPassword: boolToInt(gw.CertWithPassword),
				CertID:           gw.SelectedCertID,
				Users:            make([]UserXML, 0, len(gw.SavedAccounts)),
			},
		}

		for j, acc := range gw.SavedAccounts {
			uTag := fmt.Sprintf("User%d", j)
			encUser := crypto.EncodeSettingUsername(acc.Username)
			encPwd, _ := crypto.EncryptSettingPassword(acc.Password)
			gwXML.User.Users = append(gwXML.User.Users, UserXML{
				XMLName: xml.Name{Local: uTag},
				Name:    encUser,
				Pwd:     encPwd,
				RPwd:    boolToInt(acc.Remember),
				Auto:    boolToInt(acc.Auto),
			})
		}

		raw.Gateway.Gateways = append(raw.Gateway.Gateways, gwXML)
	}

	out, err := xml.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}

	header := []byte(xml.Header)
	content := append(header, out...)
	return os.WriteFile(targetPath, content, 0644)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// FindGateway retrieves a gateway by name or ID
func (cfg *AppConfig) FindGateway(identifier string) *GatewayProfile {
	for i := range cfg.Gateways {
		if strings.EqualFold(cfg.Gateways[i].Name, identifier) || cfg.Gateways[i].ID == identifier || cfg.Gateways[i].IP == identifier {
			return &cfg.Gateways[i]
		}
	}
	return nil
}

// Clone returns a deep copy of the gateway profile. SavedAccounts is the only
// reference field; slices.Clone keeps nil as nil, so an absent account list
// stays distinguishable from an empty one for SaveGateway's preservation rule.
func (gw GatewayProfile) Clone() GatewayProfile {
	clone := gw
	clone.SavedAccounts = slices.Clone(gw.SavedAccounts)
	return clone
}

// Snapshot returns a deep copy of the configuration. Callers that expose the
// config outside the lock (the HTTP API, the tray menu) must use this instead
// of sharing the live pointer with the writers that mutate it.
func (cfg *AppConfig) Snapshot() *AppConfig {
	if cfg == nil {
		return nil
	}
	snapshot := *cfg
	if cfg.Gateways != nil {
		snapshot.Gateways = make([]GatewayProfile, len(cfg.Gateways))
		for i, gw := range cfg.Gateways {
			snapshot.Gateways[i] = gw.Clone()
		}
	}
	return &snapshot
}
