package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// runSetup runs an interactive setup wizard and returns a filled config.
func runSetup() (*wcfConfig, error) {
	sc := bufio.NewScanner(os.Stdin)
	ask := func(prompt, def string) string {
		if def != "" {
			fmt.Printf("%s [%s]: ", prompt, def)
		} else {
			fmt.Printf("%s: ", prompt)
		}
		if !sc.Scan() {
			return def
		}
		v := strings.TrimSpace(sc.Text())
		if v == "" {
			return def
		}
		return v
	}

	fmt.Println()
	fmt.Println("WebCook AI-Firewall — Setup")
	fmt.Println("─────────────────────────────────────────")
	fmt.Println()

	c := &wcfConfig{}
	c.AnthropicKey = ask("Anthropic API key (sk-ant-…)", "")
	c.GroqKey = ask("Groq API key for threat judge (gsk_…)", "")
	c.DatabaseURL = ask("PostgreSQL URL (leave blank for none)", "")
	c.ListenAddr = ask("Listen address", "127.0.0.1:8081")

	fmt.Println()
	return c, nil
}
