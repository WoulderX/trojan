package web

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"trojan/core"
	"trojan/util"
)

// 通过 Casdoor (https://sso.example.com) 标准 OIDC 接入飞书 SSO.
// Casdoor 背后已对接飞书, 这里只走标准 OAuth2 authorization_code 流程.

const defaultSSOEndpoint = "https://sso.example.com"

type ssoConf struct {
	Endpoint     string
	ClientID     string
	ClientSecret string
	RedirectURI  string
}

func (c *ssoConf) authorizeURL() string { return strings.TrimRight(c.Endpoint, "/") + "/login/oauth/authorize" }
func (c *ssoConf) tokenURL() string {
	return strings.TrimRight(c.Endpoint, "/") + "/api/login/oauth/access_token"
}
func (c *ssoConf) userInfoURL() string { return strings.TrimRight(c.Endpoint, "/") + "/api/userinfo" }

// getSSOConf 从 leveldb 读取 SSO(Casdoor) 配置
func getSSOConf() (*ssoConf, error) {
	endpoint, _ := core.GetValue("sso_endpoint")
	if endpoint == "" {
		endpoint = defaultSSOEndpoint
	}
	clientID, _ := core.GetValue("sso_client_id")
	clientSecret, _ := core.GetValue("sso_client_secret")
	redirect, _ := core.GetValue("sso_redirect_uri")
	if clientID == "" || clientSecret == "" {
		return nil, fmt.Errorf("飞书SSO未配置, 请先执行: trojan feishu --client-id xxx --client-secret xxx")
	}
	return &ssoConf{Endpoint: endpoint, ClientID: clientID, ClientSecret: clientSecret, RedirectURI: redirect}, nil
}

// redirectURI 计算回调地址: 优先用配置, 否则按当前请求 Host 自适应
func (cfg *ssoConf) redirectURI(c *gin.Context) string {
	if cfg.RedirectURI != "" {
		return cfg.RedirectURI
	}
	scheme := "https"
	if c.Request.TLS == nil && c.GetHeader("X-Forwarded-Proto") != "https" {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s/auth/feishu/callback", scheme, c.Request.Host)
}

// FeishuLogin 跳转到 Casdoor 授权页(Casdoor 再跳飞书)
func FeishuLogin(c *gin.Context) {
	cfg, err := getSSOConf()
	if err != nil {
		c.String(500, err.Error())
		return
	}
	// state 走 URL 传输, 必须用 URL 安全字符(util.ALL 含 +/=%() 会被 URL 编解码破坏, 导致回传后比对失败)
	state := util.RandString(16, util.LETTER+util.DIGITS)
	c.SetCookie("feishu_state", state, 300, "/", "", false, true)
	q := url.Values{}
	q.Set("client_id", cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", cfg.redirectURI(c))
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	c.Redirect(http.StatusFound, cfg.authorizeURL()+"?"+q.Encode())
}

// FeishuCallback 处理回调: 换 token -> 取用户信息 -> 建/查用户 -> 签发JWT -> 跳订阅页
func FeishuCallback(c *gin.Context) {
	cfg, err := getSSOConf()
	if err != nil {
		c.String(500, err.Error())
		return
	}
	// 1. 校验 state 防 CSRF
	state := c.Query("state")
	cookieState, _ := c.Cookie("feishu_state")
	if state == "" || state != cookieState {
		c.String(400, "state 校验失败, 请重新登录")
		return
	}
	code := c.Query("code")
	if code == "" {
		c.String(400, "缺少授权 code")
		return
	}
	// 2. code 换 access_token (标准 OAuth2 authorization_code)
	token, err := ssoAccessToken(cfg, code, cfg.redirectURI(c))
	if err != nil {
		c.String(500, "获取令牌失败: "+err.Error())
		return
	}
	// 3. 取用户信息 (Casdoor /api/userinfo, 标准 OIDC claims)
	name, email, sub, err := ssoUserInfo(cfg, token)
	if err != nil {
		c.String(500, "获取用户信息失败: "+err.Error())
		return
	}
	if sub == "" {
		c.String(500, "SSO 未返回用户唯一标识(sub)")
		return
	}
	// 4. 映射 trojan 用户 (确定性: 同一人复用同账号同密码)
	username := feishuUsername(name, email, sub)
	originPass := feishuPassword(sub)
	mysql := core.GetMysql()
	if user := mysql.GetUserByName(username); user == nil {
		base64Pass := base64.StdEncoding.EncodeToString([]byte(originPass))
		if e := mysql.CreateUser(username, base64Pass, originPass); e != nil {
			c.String(500, "创建用户失败: "+e.Error())
			return
		}
	}
	// 5. 免密签发 JWT (复用 gin-jwt TokenGenerator), 写 cookie
	tokenString, _, e := authMiddleware.TokenGenerator(&Login{Username: username})
	if e != nil {
		c.String(500, "签发令牌失败: "+e.Error())
		return
	}
	maxAge := int(authMiddleware.Timeout.Seconds())
	c.SetCookie("jwt", tokenString, maxAge, "/", "", false, true)
	c.SetCookie("feishu_state", "", -1, "/", "", false, true)
	// 6. 跳进 Vue 平台: 经前端 hash 路由把 token 存入 localStorage 再落地 /user
	c.Redirect(http.StatusFound, "/#/sso?token="+url.QueryEscape(tokenString))
}

// ssoAccessToken 用 code 换 access_token (Casdoor token endpoint, form-urlencoded)
func ssoAccessToken(cfg *ssoConf, code, redirectURI string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", cfg.ClientID)
	form.Set("client_secret", cfg.ClientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)

	req, _ := http.NewRequest("POST", cfg.tokenURL(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var r struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if e := json.Unmarshal(data, &r); e != nil {
		return "", fmt.Errorf("解析令牌响应失败: %s", string(data))
	}
	if r.AccessToken == "" {
		if r.Error != "" {
			return "", fmt.Errorf("%s: %s", r.Error, r.ErrorDescription)
		}
		return "", fmt.Errorf("响应无 access_token: %s", string(data))
	}
	return r.AccessToken, nil
}

// ssoUserInfo 用 access_token 取用户信息 (Casdoor /api/userinfo, OIDC claims)
func ssoUserInfo(cfg *ssoConf, accessToken string) (name, email, sub string, err error) {
	req, _ := http.NewRequest("GET", cfg.userInfoURL(), nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	fmt.Printf("[feishu] userinfo raw: %s\n", string(data))
	var r struct {
		Sub               string `json:"sub"`
		Name              string `json:"name"`
		DisplayName       string `json:"displayName"`
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
	}
	if e := json.Unmarshal(data, &r); e != nil {
		return "", "", "", fmt.Errorf("解析用户信息失败: %s", string(data))
	}
	// Casdoor 的显示名在 displayName, 标准 OIDC 在 name, 逐一兜底
	display := r.DisplayName
	if display == "" {
		display = r.Name
	}
	if display == "" {
		display = r.PreferredUsername
	}
	return display, r.Email, r.Sub, nil
}

var usernameSanitize = regexp.MustCompile(`[^a-zA-Z0-9_]`)

// feishuUsername 生成可读且唯一的用户名: 优先 email 前缀(英文), 否则显示名, 最后 fs 兜底, 再拼 sub 哈希
func feishuUsername(name, email, sub string) string {
	base := ""
	// 1. 优先用 email 前缀(公司邮箱多为英文, 最可读)
	if email != "" {
		base = usernameSanitize.ReplaceAllString(strings.SplitN(email, "@", 2)[0], "")
	}
	// 2. 退而用显示名(中文会被过滤掉, 故只在 email 不可用时尝试)
	if base == "" {
		base = usernameSanitize.ReplaceAllString(name, "")
	}
	// 3. 都不可用则 fs 兜底
	if base == "" || strings.EqualFold(base, "admin") {
		base = "fs"
	}
	if len(base) > 16 {
		base = base[:16]
	}
	h := sha256.Sum256([]byte(sub))
	return fmt.Sprintf("%s_%x", base, h[:3])
}

// feishuPassword 由 sub 确定性派生密码 (同一人每次相同)
func feishuPassword(sub string) string {
	sk, _ := core.GetValue("secretKey")
	h := sha256.Sum256([]byte(sub + sk))
	return fmt.Sprintf("%x", h[:6])
}
