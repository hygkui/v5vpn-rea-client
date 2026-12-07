# UI 主题设计

客户端提供深/浅两套配色，V5VPN、aTrust 与 UniVPN 三套独立前端都支持。

## 决策

- **持久化在 `setting.xml`**：`<COMMON theme="dark|light">`。缺省属性等价于 `dark`，
  因此升级旧安装不会突然变色；`omitempty` 让尚未选择主题的安装继续写出不带
  `theme` 的文件，原厂 V5VPN 客户端仍能读取。
- **`localStorage` 只是首帧缓存**：`index.html` 的内联脚本在样式加载前套用缓存值，
  避免深色闪一下；`app.js` 拿到 `/api/config` 后用后端值覆盖。清掉浏览器数据只会
  失去首帧优化，不会丢失偏好。
- **不跟随 `prefers-color-scheme`**：VPN 客户端常在共享/远程桌面上使用，系统主题
  与用户期望不一致时自动切换会造成困扰；显式切换 + 显式持久化更可预测。
- **IPC 与 HTTP 等价**：`VPNService.SetTheme` 经 `mygo.BindAs` 暴露给 WebView，
  `/api/theme` 供浏览器/测试回退路径使用。HTTP 端点要求 `Content-Type: application/json`，
  与 `/api/web-proxy/config` 一致，阻止跨站简单请求改写配置。
- **三套 CSS 各自维护覆盖块**：`ui_structure_test.go` 约束各套界面不得共享样式文件，
  所以浅色变量与少量硬编码颜色的覆盖规则在 `v5vpn/style.css`、`atrust/style.css`
  与 `univpn/style.css` 中各写一份，改动时必须同步。

## 反面案例

- 只把主题写进 `localStorage`：换用户数据目录、清理站点数据或改用浏览器直连时偏好丢失，
  且三套界面之间无法保证一致。
- 把整个样式表复制成 `style-light.css`：三套界面 × 两套主题 = 六份样式，后续任何控件改动
  都要改六处；现在只覆盖语义变量和十几个写死的深色值。

## 守卫测试

- `internal/config/theme_test.go`：旧配置无 `theme` → 深色、保存不写入 `theme=`、显式
  浅色往返保留。
- `internal/cmd/api_routes_test.go` 的 `TestThemeRoutesExposeAndPersistPreference`：
  `/api/config` 暴露归一化主题、`/api/theme` 持久化、`text/plain` 请求被 415 拒绝。
- `test/e2e_ui_test.js` 步骤 1：点击切换后断言 `data-theme`、背景色变化和
  `/api/config` 已持久化，再切回深色作为后续截图基线。
