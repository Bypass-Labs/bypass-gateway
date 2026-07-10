package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// runSetup runs an interactive setup wizard and returns a filled config.
func runSetup() (*wcfConfig, error) {
	adminEmail := strings.TrimSpace(os.Getenv("DEMO_ADMIN_EMAIL"))
	adminPassword := os.Getenv("DEMO_ADMIN_PASSWORD")
	if adminEmail == "" || adminPassword == "" {
		return nil, fmt.Errorf("built-in admin login requires DEMO_ADMIN_EMAIL and DEMO_ADMIN_PASSWORD; set both before running setup")
	}
	if err := validateAdminCredentials(adminEmail, adminPassword); err != nil {
		return nil, fmt.Errorf("invalid DEMO_ADMIN_EMAIL or DEMO_ADMIN_PASSWORD: %w", err)
	}

	sc := bufio.NewScanner(os.Stdin)
	ask := func(prompt, def string) (string, error) {
		if def != "" {
			fmt.Printf("%s [%s]: ", prompt, def)
		} else {
			fmt.Printf("%s: ", prompt)
		}
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				return "", err
			}
			return "", io.EOF
		}
		v := strings.TrimSpace(sc.Text())
		if v == "" {
			return def, nil
		}
		return v, nil
	}

	fmt.Println()
	fmt.Println("WebCook AI-Firewall — Setup")
	fmt.Println("─────────────────────────────────────────")
	fmt.Println()

	c := &wcfConfig{
		AdminEmail:    adminEmail,
		AdminPassword: adminPassword,
	}
	mode, err := ask("Mode (scripted/live)", "scripted")
	if err != nil {
		return nil, fmt.Errorf("read mode: %w", err)
	}
	switch strings.ToLower(mode) {
	case "scripted":
		c.ScriptedOnly = boolPtr(true)
	case "live":
		c.ScriptedOnly = boolPtr(false)
		c.AnthropicKey = strings.TrimSpace(os.Getenv("AIFW_DEMO_ANTHROPIC_KEY"))
		c.GroqKey = strings.TrimSpace(os.Getenv("AIFW_JUDGE_GROQ_KEY"))
		if c.AnthropicKey == "" || c.GroqKey == "" {
			return nil, fmt.Errorf("live mode requires AIFW_DEMO_ANTHROPIC_KEY and AIFW_JUDGE_GROQ_KEY in the environment")
		}
	default:
		return nil, fmt.Errorf("mode must be scripted or live")
	}
	c.DatabaseURL = strings.TrimSpace(os.Getenv("AIFW_DEMO_DATABASE_URL"))
	if c.DatabaseURL == "" {
		fmt.Println("PostgreSQL: disabled (set AIFW_DEMO_DATABASE_URL before setup to enable)")
	} else {
		fmt.Println("PostgreSQL: using AIFW_DEMO_DATABASE_URL")
	}
	if c.ListenAddr, err = ask("Listen address", "127.0.0.1:8081"); err != nil {
		return nil, fmt.Errorf("read listen address: %w", err)
	}
	defaultConfigs, _ := findConfigsDir("")
	if c.ConfigsDir, err = ask("Demo configuration directory", defaultConfigs); err != nil {
		return nil, fmt.Errorf("read configs directory: %w", err)
	}
	if err := prepareConfig(c); err != nil {
		return nil, err
	}

	fmt.Println()
	return c, nil
}
