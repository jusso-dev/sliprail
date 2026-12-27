package demossh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// Config configures the built-in real SSH target server used for local demos and E2E tests.
type Config struct {
	ListenAddr       string
	Hostname         string
	AllowedUser      string
	AllowedPassword  string
	AuthorizedPubKey ssh.PublicKey
	TrustedUserCA    ssh.PublicKey
	HostKeySigner    ssh.Signer
	MaxConnections   int
}

// Server is a lightweight real SSH-2 server supporting PTY allocation, public-key and password auth,
// and an interactive sandbox shell for Sliprail demos and end-to-end automated tests.
type Server struct {
	cfg        Config
	sshCfg     *ssh.ServerConfig
	listener   net.Listener
	hostPubKey ssh.PublicKey

	mu          sync.Mutex
	closed      bool
	closedCh    chan struct{}
	activeConns map[net.Conn]struct{}
	wg          sync.WaitGroup
}

const (
	demoSSHHandshakeTimeout = 10 * time.Second
	maxDemoShellLineBytes   = 4096
	defaultMaxDemoConns     = 64
	maxDemoChannelsPerConn  = 8
)

// GenerateEd25519KeyPair returns an SSH signer, its OpenSSH private key PEM, and its public key.
func GenerateEd25519KeyPair() (ssh.Signer, []byte, ssh.PublicKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "sliprail-demo")
	if err != nil {
		return nil, nil, nil, err
	}
	pemBytes := pem.EncodeToMemory(block)
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	return signer, pemBytes, signer.PublicKey(), nil
}

// Start binds and serves the real SSH-2 server.
func Start(cfg Config) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "syd-prod-bastion-01"
	}
	if cfg.AllowedUser == "" {
		cfg.AllowedUser = "opsadmin"
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = defaultMaxDemoConns
	}
	hostSigner := cfg.HostKeySigner
	if hostSigner == nil {
		var err error
		hostSigner, _, _, err = GenerateEd25519KeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate demo sshd host key: %w", err)
		}
	}

	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if cfg.AllowedPassword == "" {
				return nil, fmt.Errorf("password auth disabled")
			}
			if c.User() == cfg.AllowedUser && subtle.ConstantTimeCompare(pass, []byte(cfg.AllowedPassword)) == 1 {
				return &ssh.Permissions{Extensions: map[string]string{"user": c.User()}}, nil
			}
			return nil, fmt.Errorf("invalid credentials")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if cfg.TrustedUserCA != nil {
				if _, isCert := key.(*ssh.Certificate); isCert {
					checker := &ssh.CertChecker{
						IsUserAuthority: func(auth ssh.PublicKey) bool {
							return subtle.ConstantTimeCompare(auth.Marshal(), cfg.TrustedUserCA.Marshal()) == 1
						},
					}
					if c.User() != cfg.AllowedUser {
						return nil, fmt.Errorf("unauthorised principal %q", c.User())
					}
					return checker.Authenticate(c, key)
				}
			}
			if cfg.AuthorizedPubKey == nil {
				return nil, fmt.Errorf("public key auth disabled")
			}
			if c.User() == cfg.AllowedUser && subtle.ConstantTimeCompare(key.Marshal(), cfg.AuthorizedPubKey.Marshal()) == 1 {
				return &ssh.Permissions{Extensions: map[string]string{"user": c.User()}}, nil
			}
			return nil, fmt.Errorf("unauthorised public key")
		},
	}
	sshCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen demo sshd on %s: %w", cfg.ListenAddr, err)
	}

	srv := &Server{
		cfg:         cfg,
		sshCfg:      sshCfg,
		listener:    ln,
		hostPubKey:  hostSigner.PublicKey(),
		closedCh:    make(chan struct{}),
		activeConns: make(map[net.Conn]struct{}),
	}
	srv.wg.Add(1)
	go srv.acceptLoop()
	return srv, nil
}

// Addr returns the bound TCP address (host:port).
func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

// HostKeyFingerprint returns the SHA256 host key fingerprint for strict host key pinning.
func (s *Server) HostKeyFingerprint() string {
	return ssh.FingerprintSHA256(s.hostPubKey)
}

// Close shuts down the listener, closes any active SSH connections, and waits for handlers to exit.
// Calling Close multiple times is safe and idempotent.
func (s *Server) Close() error {
	s.mu.Lock()
	alreadyClosed := s.closed
	if !s.closed {
		s.closed = true
		close(s.closedCh)
	}
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if alreadyClosed {
		s.wg.Wait()
		return nil
	}
	err := s.listener.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			// Back off briefly on transient accept errors (e.g. EMFILE) to avoid tight CPU spin.
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-s.closedCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *Server) handleConn(netConn net.Conn) {
	s.mu.Lock()
	if s.closed || len(s.activeConns) >= s.cfg.MaxConnections {
		s.mu.Unlock()
		_ = netConn.Close()
		return
	}
	s.activeConns[netConn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.activeConns, netConn)
		s.mu.Unlock()
		_ = netConn.Close()
	}()

	_ = netConn.SetDeadline(time.Now().Add(demoSSHHandshakeTimeout))
	sshConn, chans, reqs, err := ssh.NewServerConn(netConn, s.sshCfg)
	if err != nil {
		return
	}
	_ = netConn.SetDeadline(time.Time{})
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)

	var sessWG sync.WaitGroup
	defer sessWG.Wait()
	var openChannels atomic.Int32

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		if openChannels.Add(1) > maxDemoChannelsPerConn {
			openChannels.Add(-1)
			_ = newChan.Reject(ssh.ResourceShortage, "too many concurrent session channels on this connection")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			openChannels.Add(-1)
			continue
		}
		sessWG.Add(1)
		go func(c ssh.Channel, r <-chan *ssh.Request) {
			defer func() {
				openChannels.Add(-1)
				sessWG.Done()
			}()
			s.handleSession(c, r, sshConn.User())
		}(ch, requests)
	}
}

func (s *Server) handleSession(ch ssh.Channel, requests <-chan *ssh.Request, username string) {
	defer ch.Close()

	shellStarted := make(chan struct{}, 1)
	reqClosed := make(chan struct{})
	go func() {
		defer close(reqClosed)
		for req := range requests {
			switch req.Type {
			case "pty-req", "window-change", "env":
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			case "shell":
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				select {
				case shellStarted <- struct{}{}:
				default:
				}
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()

	shellTimer := time.NewTimer(5 * time.Second)
	defer shellTimer.Stop()
	select {
	case <-shellStarted:
	case <-reqClosed:
		return
	case <-s.closedCh:
		return
	case <-shellTimer.C:
		return
	}

	prompt := fmt.Sprintf("%s@%s:~$ ", username, s.cfg.Hostname)
	banner := fmt.Sprintf(
		"Welcome to %s. This is a demo host, so only a few commands work.\r\n"+
			"Type help to see them.\r\n\r\n%s",
		s.cfg.Hostname, prompt,
	)
	_, _ = io.WriteString(ch, banner)

	var lineBuf []byte
	awaitingSudoPass := false
	pendingSudoCmd := ""
	prevCR := false
	readBuf := make([]byte, 256)

	for {
		n, err := ch.Read(readBuf)
		if err != nil {
			clear(lineBuf)
			return
		}
		for _, b := range readBuf[:n] {
			if b == '\n' && prevCR {
				prevCR = false
				continue
			}
			prevCR = b == '\r'
			switch b {
			case '\r', '\n':
				_, _ = io.WriteString(ch, "\r\n")
				if awaitingSudoPass {
					clear(lineBuf)
					lineBuf = lineBuf[:0]
					awaitingSudoPass = false
					_, _ = fmt.Fprintf(ch, "sudo: %s: not available on the demo host\r\n%s", pendingSudoCmd, prompt)
					pendingSudoCmd = ""
					continue
				}
				line := strings.TrimSpace(string(lineBuf))
				clear(lineBuf)
				lineBuf = lineBuf[:0]

				if line == "exit" || line == "logout" {
					_, _ = io.WriteString(ch, "logout\r\n")
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				}
				if strings.HasPrefix(line, "sudo ") {
					awaitingSudoPass = true
					pendingSudoCmd = strings.TrimPrefix(line, "sudo ")
					_, _ = fmt.Fprintf(ch, "[sudo] password for %s: ", username)
					continue
				}
				if line != "" {
					out := s.execCommand(line, username)
					if out != "" {
						_, _ = io.WriteString(ch, out+"\r\n")
					}
				}
				_, _ = io.WriteString(ch, prompt)

			case 0x7f, 0x08: // Backspace
				if len(lineBuf) > 0 {
					lineBuf[len(lineBuf)-1] = 0
					lineBuf = lineBuf[:len(lineBuf)-1]
					if !awaitingSudoPass {
						_, _ = io.WriteString(ch, "\b \b")
					}
				}
			case 0x03: // Ctrl-C
				clear(lineBuf)
				lineBuf = lineBuf[:0]
				awaitingSudoPass = false
				pendingSudoCmd = ""
				_, _ = io.WriteString(ch, "^C\r\n"+prompt)
			case 0x04: // Ctrl-D
				if len(lineBuf) == 0 {
					_, _ = io.WriteString(ch, "logout\r\n")
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				}
			default:
				if b >= 0x20 && b < 0x7f && len(lineBuf) < maxDemoShellLineBytes {
					lineBuf = append(lineBuf, b)
					if !awaitingSudoPass {
						_, _ = ch.Write([]byte{b})
					}
				}
			}
		}
	}
}

func (s *Server) execCommand(line, username string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	switch fields[0] {
	case "whoami":
		return username
	case "hostname":
		return s.cfg.Hostname
	case "id":
		return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),27(sudo)", username, username, username)
	case "uname":
		return fmt.Sprintf("Linux %s 6.12.0-demo #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux", s.cfg.Hostname)
	case "pwd":
		return "/home/" + username
	case "ls":
		return "README.txt  firewall-rules.nft  maintenance-checklist.md"
	case "uptime":
		return "up 42 days, 07:14, 1 user, load average: 0.12, 0.08, 0.05"
	case "date":
		return time.Now().UTC().Format(time.RFC1123)
	case "cat":
		if len(fields) > 1 && fields[1] == "/etc/os-release" {
			return "NAME=\"Ubuntu\"\r\nVERSION=\"24.04 LTS (Noble Numbat)\""
		}
		if len(fields) < 2 {
			return ""
		}
		switch strings.TrimPrefix(fields[1], "./") {
		case "README.txt":
			return "Ask the platform team before you change anything on this host."
		case "maintenance-checklist.md":
			return "1. Check free space with df -h.\r\n2. Check that sshd runs with systemctl status sshd.\r\n3. Write what you did in the ticket."
		case "firewall-rules.nft":
			return "table inet filter {\r\n  chain input {\r\n    type filter hook input priority 0; policy drop;\r\n    ct state established,related accept\r\n    tcp dport 22 accept\r\n  }\r\n}"
		case "/etc/shadow", "/etc/gshadow", "/etc/sudoers":
			return fmt.Sprintf("cat: %s: Permission denied", fields[1])
		}
		return fmt.Sprintf("cat: %s: No such file or directory", fields[1])
	case "df":
		return "Filesystem      Size  Used Avail Use% Mounted on\r\n/dev/nvme0n1p1   40G   17G   21G  45% /\r\n/dev/nvme1n1    200G   96G   94G  51% /var"
	case "systemctl":
		if len(fields) > 2 && fields[1] == "status" && strings.HasPrefix(fields[2], "ssh") {
			return "* ssh.service - OpenBSD Secure Shell server\r\n     Loaded: loaded (/usr/lib/systemd/system/ssh.service; enabled)\r\n     Active: active (running) since Sat 2026-11-14 03:12:09 UTC\r\n   Main PID: 812 (sshd)"
		}
		return "systemctl: only systemctl status sshd works on the demo host"
	case "echo":
		return strings.TrimSpace(strings.TrimPrefix(line, "echo"))
	case "help":
		return "whoami, hostname, id, uname, pwd, ls, cat <file>, df, systemctl status sshd, uptime, date, echo <text>, sudo <command>, exit"
	default:
		return fmt.Sprintf("sh: %s: not found. Type help to see what works on the demo host.", fields[0])
	}
}
