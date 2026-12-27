package k8sproxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// behindNginx starts the real nginx with the settings file that comes with Sliprail, in front of this server.
func (e *env) behindNginx() {
	e.Helper()
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		e.Skip("nginx is not installed")
	}
	raw, err := os.ReadFile("../../deploy/nginx/sliprail.conf")
	if err != nil {
		e.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "slp-nginx") // t.TempDir is too long for some of nginx's files
	if err != nil {
		e.Fatal(err)
	}
	e.Cleanup(func() { _ = os.RemoveAll(dir) })
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			e.Fatal(err)
		}
		return path
	}
	plain := httptest.NewServer(e.server.Config.Handler)
	e.Cleanup(plain.Close)
	key, err := x509.MarshalPKCS8PrivateKey(e.server.TLS.Certificates[0].PrivateKey)
	if err != nil {
		e.Fatal(err)
	}
	conf := string(raw)
	conf = regexp.MustCompile(`(?s)server \{\s+listen 80;.*?\n\}\n`).ReplaceAllString(conf, "") // only sends people to HTTPS
	conf = regexp.MustCompile(`(?m)^\s*listen \[::\]:443.*$`).ReplaceAllString(conf, "")
	for from, to := range map[string]string{
		"listen 443 ssl":                         "listen ADDRESS ssl",
		"server 127.0.0.1:8080;":                 "server " + plain.Listener.Addr().String() + ";",
		"/etc/ssl/certs/sliprail.fullchain.pem":  write("cert.pem", certPEM(e.server)),
		"/etc/ssl/private/sliprail.privkey.pem;": write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})) + ";",
	} {
		if !strings.Contains(conf, from) {
			e.Fatalf("the settings no longer have %q", from)
		}
		conf = strings.Replace(conf, from, to, 1)
	}
	var folders strings.Builder
	for _, kind := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&folders, "%s_temp_path %s;\n", kind, filepath.Join(dir, kind))
	}
	conf = "daemon off;\nmaster_process off;\npid " + filepath.Join(dir, "pid") + ";\nevents {}\nhttp {\naccess_log off;\n" + folders.String() + conf + "}\n"
	for range 5 { // another program can take the port first
		if address := freeAddress(e.T); e.startNginx(nginx, dir, write("nginx.conf", []byte(strings.Replace(conf, "ADDRESS", address, 1))), address) {
			e.cfg.BaseURL = "https://" + address
			return
		}
	}
	problem, _ := os.ReadFile(filepath.Join(dir, "error.log"))
	e.Fatalf("nginx did not start: %s", problem)
}

func freeAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// startNginx reports whether nginx answers. It writes problems to error.log in the folder.
func (e *env) startNginx(nginx, dir, conf, address string) bool {
	cmd := exec.Command(nginx, "-p", dir, "-e", filepath.Join(dir, "error.log"), "-c", conf)
	if err := cmd.Start(); err != nil {
		e.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	e.Cleanup(func() { _ = cmd.Process.Kill(); <-ended })
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		if conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true}); err == nil { // only to see whether it listens
			conn.Close()
			return true
		}
		select {
		case <-ended:
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	return false
}

// People reach Sliprail through a reverse proxy, so the settings that we supply for one have to let kubectl through.
func TestKubectlThroughTheSuppliedNginxSettings(t *testing.T) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl is not installed")
	}
	e := newEnv(t, nil, nil)
	e.behindNginx()
	c := e.connect()
	dir := t.TempDir()
	config, ca := filepath.Join(dir, "config"), filepath.Join(dir, "ca.pem")
	for path, data := range map[string][]byte{config: []byte(c.config.Kubeconfig), ca: certPEM(e.server)} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := func(ctx context.Context, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, kubectl, append([]string{"--kubeconfig", config, "--certificate-authority", ca, "--cache-dir", dir}, args...)...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if out, err := command(ctx, "get", "pods", "-o", "name").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "pod/api-0" {
		t.Fatalf("get: %v\n%s", err, out)
	}
	if out, err := command(ctx, "exec", "api-0", "--", "id").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "ran: id" {
		t.Errorf("exec: %v\n%s", err, out)
	}

	// The first line has to arrive while the log is still open.
	follow := command(ctx, "logs", "-f", "api-0")
	out, err := follow.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := follow.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = follow.Process.Kill(); _ = follow.Wait() }()
	line := make(chan string, 1)
	go func() { text, _ := bufio.NewReader(out).ReadString('\n'); line <- text }()
	select {
	case got := <-line:
		if got != "first line\n" {
			t.Errorf("logs -f: %q", got)
		}
	case <-time.After(20 * time.Second):
		t.Error("logs -f shows nothing while the log is open")
	}
	if r := c.cluster.last(t); r.Method != http.MethodGet {
		t.Errorf("the last request was %s %s", r.Method, r.URL)
	}
}
