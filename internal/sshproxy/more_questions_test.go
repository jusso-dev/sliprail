package sshproxy

import (
	"strings"
	"testing"
)

// Answers to questions for secrets, as real programs word them. The answer is visible, and typed after the question.
func TestSecretsAtRealQuestions(t *testing.T) {
	end := []string{"PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT"}
	visible := func(question string) undecidedCase {
		return undecidedCase{shell: "bash", files: map[string]string{"ask": "read -p '" + question + "' x; echo got ${#x}"}, never: "hunter2",
			steps: append([]string{"echo hi\r", "PROMPT", "bash ask\r", "SEE " + question, "hunter2\r", "SEE got 7"}, end...)}
	}
	cases := map[string]undecidedCase{}
	for _, q := range []string{
		"Community string: ",               // SNMP, network devices
		"SNMP community> ",                 //
		"Enter the TACACS+ key: ",          // Cisco setup
		"RADIUS shared key: ",              // control
		"Enable secret: ",                  // control
		"WPA key: ",                        //
		"License key: ",                    //
		"Client secret (leave blank)? ",    // no colon, no arrow
		"Enter new password? ",             //
		"New password [hidden]: ",          // control
		"Vault unseal key 1/3> ",           //
		"Verification code (6 digits)> ",   //
		"Mot de passe : ",                  // French has a space before it
		"Wachtwoord: ",                     // Dutch
		"Senha: ",                          // Portuguese
		"Contrasena: ",                     // without the tilde
		"パスワード: ",                          // Japanese
		"密码: ",                             // Chinese
		"密码：",                              // with the wide colon of Chinese
		"Password：",                        //
		"Credentials: ",                    //
		"Connection string: ",              //
		"Database URL: ",                   //
		"SAS key: ",                        //
		"AWS_SECRET_ACCESS_KEY=",           //
		"Password = ",                      //
		"secret_key> ",                     // control
		"Pass phrase for /etc/ssl/a.key: ", // control
		"Personal access token (classic)>", //
	} {
		cases[q] = visible(q)
	}
	runUndecided(t, cases)
}

// The other direction: ordinary commands at prompts that have such a word in them. Most are in the log without an alert. If the
// whole prompt could be a question for a secret, the log leaves them out, but with alerts.
func TestOrdinaryCommandsAtSimilarPrompts(t *testing.T) {
	cases := map[string]undecidedCase{}
	at := func(name, prompt string) {
		cases[name] = undecidedCase{shell: "bash", files: map[string]string{"rc": "PS1='" + prompt + "'\n"}, want: []string{"=touch one", "=touch two", "=touch three"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "bash --noprofile --rcfile rc -i\r", "AFTER " + prompt, "touch one\r", "AFTER " + prompt, "touch two\r", "AFTER " + prompt, "touch three\r", "AFTER " + prompt, "exit\r", "PROMPT", "WAIT 1500ms"}}
	}
	cautious := func(name, prompt string) {
		at(name, prompt)
		c := cases[name]
		c.want, c.full = []string{"touch one", "touch two", "touch three"}, false // or an alert
		cases[name] = c
	}
	at("control orders", "orders> ")
	cautious("a database called secret", "secret> ")
	at("mysql in a database called token_store", "mysql token_store> ")
	cautious("a host called key", "key> ")
	cautious("a host called pass", "pass> ")
	at("a redis database for tokens", "127.0.0.1:6379[token]> ")
	at("a router that keeps secrets", "syd-secret> ")
	cautious("a mongo database", "rs0:PRIMARY auth_key> ")
	cautious("mongosh in vault_token", "vault_token> ")
	cautious("mongosh atlas, database auth token", "Atlas atlas-x-shard-0 [primary] token> ")
	cautious("influx", "storage_key > ")
	at("juniper", "admin@secret> ")
	at("cisco", "PIN-SW1> ")
	at("cisco 2", "SYD-PIN> ")
	at("powershell 2", "PS /srv/secret> ")
	at("fish", "sam@web1 ~/secret> ")
	cautious("fish 2", "sam@web1 ~/api key> ")
	at("huawei", "<syd-token> ")
	runUndecided(t, cases)
}

// Typed early, at the prompts of clients. Each of these is a command, and the client shows it again after its prompt.
func TestEarlyLinesOfClients(t *testing.T) {
	client := func(prompt string) map[string]string {
		return map[string]string{"client": "import readline, time\nn = 0\nwhile True:\n    try: line = input('" + prompt + "')\n    except EOFError: break\n    if line == 'quit': break\n    time.sleep(0.7)\n    print('ok', len(line))\n"}
	}
	cases := map[string]undecidedCase{}
	for name, prompt := range map[string]string{"mongosh": "orders> ", "mysql": "mysql> ", "maria": "MariaDB [orders]> ", "psql": "orders=> ", "redis": "127.0.0.1:6379> ", "cisco": "SYD-SW1#", "cisco user": "SYD-SW1>", "huawei": "<SYD-SW1>",
		"juniper": "admin@syd-fw1> ", "mikrotik": "[admin@MikroTik] > ", "vault": "vault> ", "sqlite": "sqlite> "} {
		// Several commands are pasted at once, and then the database is changed, as with "use".
		cases[name] = undecidedCase{shell: "bash", files: client(prompt), want: []string{"=show one", "=show two", "=show three"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "/opt/homebrew/bin/python3 client\r", "AFTER " + prompt, "first\r", "AFTER " + prompt, "show one\r", "show two\r", "show three\r", "WAIT 3s", "AFTER " + prompt, "quit\r", "PROMPT", "WAIT 1500ms"}}
	}
	runUndecided(t, cases)
}

// A password that was typed before its question, after a client with a prompt of the same shape was used.
func TestEarlySecretsAfterAClient(t *testing.T) {
	cases := map[string]undecidedCase{}
	client := "import readline\nwhile True:\n    try: line = input('%s')\n    except EOFError: break\n    if line == 'quit': break\n    print('ok', len(line))\n"
	for name, c := range map[string][2]string{
		"another client asks for a user name": {"127.0.0.1:6379> ", "10.0.0.7:8200> "},
		"mysql, then a tool":                  {"MariaDB [orders]> ", "Unlock [vault]> "},
	} {
		cases[name] = undecidedCase{shell: "bash", never: "hunter2", files: map[string]string{"client": strings.ReplaceAll(client, "%s", c[0]),
			"ask": "import readline, time\ntime.sleep(1.5)\nx = input('" + c[1] + "')\nprint('got', len(x))\n"},
			steps: []string{"echo hi\r", "PROMPT", "/opt/homebrew/bin/python3 client\r", "AFTER " + c[0], "first\r", "AFTER " + c[0], "second\r", "AFTER " + c[0], "quit\r", "PROMPT",
				"/opt/homebrew/bin/python3 ask\r", "WAIT 500ms", "hunter2\r", "SEE got 7", "PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT"}}
	}
	runUndecided(t, cases)
}

// The real programs. The answers are visible, and typed after the question.
func TestSecretsInRealPrograms(t *testing.T) {
	end := []string{"PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT"}
	config := func(steps ...string) []string {
		return append(append([]string{"export RCLONE_CONFIG=./r.conf\r", "PROMPT", "/opt/homebrew/bin/rclone config\r", "SEE n/s/q>", "n\r", "SEE name>", "backup\r", "SEE Storage>", "azureblob\r",
			"SEE account>", "acmebackup\r", "SEE env_auth>", "\r", "SEE \nkey>", "\r"}, steps...), append([]string{"WAIT 400ms", "\x03"}, end...)...)
	}
	runUndecided(t, map[string]undecidedCase{
		"rclone, sas_url":           {shell: "bash", never: "hunter2", steps: config("SEE sas_url>", "WAIT 300ms", "https://acmebackup.example/c?sig=hunter2\r")},
		"rclone, connection_string": {shell: "bash", never: "hunter2", steps: config("SEE sas_url>", "\r", "SEE connection_string>", "WAIT 300ms", "AccountName=acmebackup;AccountKey=hunter2\r")},
		// net-snmp-create-v3-user of Net-SNMP 5.9.4, lines 106 to 119
		"net-snmp-create-v3-user": {shell: "bash", never: "hunter2", files: map[string]string{"create": "echo \"Enter authentication pass-phrase: \"\nread apassphrase\necho \"Enter encryption pass-phrase: \"\necho \"  [press return to reuse the authentication pass-phrase]\"\nread xpassphrase\necho adding\n"},
			steps: append([]string{"echo hi\r", "PROMPT", "sh create\r", "SEE authentication pass-phrase", "WAIT 300ms", "hunter2auth\r", "SEE reuse", "WAIT 300ms", "hunter2priv\r", "SEE adding"}, end...)},
		// The setup of Cisco IOS
		"IOS, community string": {shell: "bash", never: "hunter2", files: map[string]string{"setup": "read -p '  Configure SNMP Network Management? [yes]: ' a; read -p '    Community string [public]: ' x; echo; echo 'Current interface summary'"},
			steps: append([]string{"echo hi\r", "PROMPT", "bash setup\r", "SEE Management?", "yes\r", "SEE string", "WAIT 300ms", "hunter2\r", "SEE summary"}, end...)},
	})
}
