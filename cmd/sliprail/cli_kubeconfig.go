package main

import (
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jusso-dev/sliprail/internal/k8sproxy"
)

func runCLIKubeconfig(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli kubeconfig", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	grantID := fs.String("grant", "", "Approved Kubernetes request ID")
	outPath := fs.String("out", "", "File to write (mode 0600)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	grant, out := strings.TrimSpace(*grantID), strings.TrimSpace(*outPath)
	if grant == "" || out == "" {
		fmt.Fprintln(streams.Err, "--grant and --out are required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}
	var res struct {
		Kubeconfig k8sproxy.KubeconfigResponse `json:"kubeconfig"`
	}
	endpoint := "/api/v1/requests/" + url.PathEscape(grant) + "/kubeconfig"
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, endpoint, nil, &res); err != nil {
		fmt.Fprintf(streams.Err, "kubeconfig failed: %v\n", err)
		return 1
	}
	if err := writePrivateOutputFile(out, []byte(res.Kubeconfig.Kubeconfig)); err != nil {
		fmt.Fprintf(streams.Err, "kubeconfig write error: %v\n", err)
		return 1
	}
	fmt.Fprintf(streams.Out, "Saved access to %s until %s\n", res.Kubeconfig.TargetName, res.Kubeconfig.ExpiresAt)
	fmt.Fprintf(streams.Out, "Run: kubectl --kubeconfig %s get pods\n", shellQuoteArg(out))
	return 0
}

// shellQuoteArg quotes a path so the printed command can be pasted into a shell.
func shellQuoteArg(s string) string {
	safe := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-", r)
	}
	if strings.IndexFunc(s, func(r rune) bool { return !safe(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
