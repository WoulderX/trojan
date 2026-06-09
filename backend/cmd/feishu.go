package cmd

import (
	"fmt"
	"trojan/core"
	"trojan/util"

	"github.com/spf13/cobra"
)

var (
	ssoClientID     string
	ssoClientSecret string
	ssoEndpoint     string
	ssoRedirect     string
	ssoShow         bool
)

// feishuCmd 配置飞书 SSO(经 Casdoor 中转) 登录凭证
var feishuCmd = &cobra.Command{
	Use:   "feishu",
	Short: "配置飞书 SSO(经 Casdoor 中转) 登录凭证",
	Run: func(cmd *cobra.Command, args []string) {
		if ssoShow {
			endpoint, _ := core.GetValue("sso_endpoint")
			id, _ := core.GetValue("sso_client_id")
			redirect, _ := core.GetValue("sso_redirect_uri")
			secret, _ := core.GetValue("sso_client_secret")
			masked := ""
			if secret != "" {
				if len(secret) > 4 {
					masked = secret[:4] + "****"
				} else {
					masked = "****"
				}
			}
			fmt.Printf("endpoint:      %s\n", endpoint)
			fmt.Printf("client_id:     %s\n", id)
			fmt.Printf("client_secret: %s\n", masked)
			fmt.Printf("redirect_uri:  %s\n", redirect)
			return
		}
		changed := false
		if ssoEndpoint != "" {
			core.SetValue("sso_endpoint", ssoEndpoint)
			changed = true
		}
		if ssoClientID != "" {
			core.SetValue("sso_client_id", ssoClientID)
			changed = true
		}
		if ssoClientSecret != "" {
			core.SetValue("sso_client_secret", ssoClientSecret)
			changed = true
		}
		if ssoRedirect != "" {
			core.SetValue("sso_redirect_uri", ssoRedirect)
			changed = true
		}
		if !changed {
			fmt.Println(util.Yellow("未提供任何参数, 使用 --client-id / --client-secret / --endpoint / --redirect 设置, 或 --show 查看"))
			return
		}
		fmt.Println(util.Green("飞书SSO配置已保存"))
	},
}

func init() {
	feishuCmd.Flags().StringVar(&ssoClientID, "client-id", "", "Casdoor 应用 Client ID")
	feishuCmd.Flags().StringVar(&ssoClientSecret, "client-secret", "", "Casdoor 应用 Client Secret")
	feishuCmd.Flags().StringVar(&ssoEndpoint, "endpoint", "", "Casdoor 地址, 默认 https://sso.example.com")
	feishuCmd.Flags().StringVar(&ssoRedirect, "redirect", "", "OAuth 回调地址, 如 https://域名/auth/feishu/callback (留空则按请求Host自适应)")
	feishuCmd.Flags().BoolVar(&ssoShow, "show", false, "查看当前飞书SSO配置")
	rootCmd.AddCommand(feishuCmd)
}
