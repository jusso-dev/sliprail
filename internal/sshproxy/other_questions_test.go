package sshproxy

import "testing"

// Secrets that people type where the screen asks for them, or just before.
func TestSecretsAtOtherQuestions(t *testing.T) {
	hi := []string{"echo hi\r", "PROMPT"}
	with := func(steps ...string) []string { return append(append([]string{}, hi...), steps...) }
	end := []string{"PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT"}
	and := func(steps ...string) []string { return append(with(steps...), end...) }
	visible := func(question string) undecidedCase {
		return undecidedCase{shell: "bash", files: map[string]string{"ask": "read -p '" + question + "' x; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "SEE "+question, "hunter2\r", "SEE got 7")}
	}
	runUndecided(t, map[string]undecidedCase{
		"a1 rclone config, the real one": {shell: "bash", never: "hunter2",
			steps: and("export RCLONE_CONFIG=./r.conf\r", "PROMPT", "$BIN/rclone config\r", "SEE n/s/q>", "n\r", "SEE name>", "backup\r", "SEE Storage>", "s3\r",
				"SEE provider>", "AWS\r", "SEE env_auth>", "1\r", "SEE \naccess_key_id>", "AKIAEXAMPLE\r", "SEE secret_access_key>", "WAIT 300ms", "hunter2secret\r", "SEE region>", "\x03")},
		"a2 PIN>":                         visible("PIN> "),
		"a3 API key >":                    visible("API key > "),
		"a4 client_secret>":               visible("client_secret> "),
		"a5 Passwort>":                    visible("Passwort> "),
		"a8 rclone, key>":                 visible("key> "),
		"a9 other words before the arrow": visible("Enter the recovery code now > "),
		"b6 authorisation code":           visible("Authorisation code: "),
		"b7 an auth key":                  visible("Auth key: "),
		"a6 control: token>":              visible("token> "),
		"a7 control: API key:":            visible("API key: "),
		"b1 pre-shared key":               visible("Pre-shared key: "),
		"b2 authorization code":           visible("Enter authorization code: "),
		"b3 recovery key":                 visible("Recovery key: "),
		"b4 encryption key":               visible("Encryption key: "),
		"b5 control: private key:":        visible("Private key: "),
		"c1 arrow of a JavaScript prompt": visible("? Enter your API token › "),
		// A database client was used before. Then a tool with a line editor asks with the same kind of prompt.
		"d1 typed early, after a client with a prompt like that": {shell: "bash", files: map[string]string{"db": "while read -e -p 'orders> ' q; do [ \"$q\" = quit ] && break; echo ok; done", "ask": "sleep 1.5; read -e -p 'vault> ' x; echo got ${#x}"}, never: "hunter2",
			steps: and("bash db\r", "SEE orders>", "select 1;\r", "SEE ok", "WAIT 300ms", "quit\r", "PROMPT", "bash ask\r", "WAIT 300ms", "hunter2\r", "SEE got 7")},
		"d2 control: without that client": {shell: "bash", files: map[string]string{"ask": "sleep 1.5; read -e -p 'vault> ' x; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "WAIT 300ms", "hunter2\r", "SEE got 7")},
		// The question is known, and there are other words between it and the cursor.
		"d3 a question in German with an arrow": {shell: "bash", files: map[string]string{"ask": "read -p 'Passwort eingeben > ' x; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "SEE eingeben >", "hunter2\r", "SEE got 7")},
		"d4 a script that shows what it runs": {shell: "bash", files: map[string]string{"ask": "sleep 1.5; read -s -p 'Password: ' x; echo; set -x; true $x; set +x; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "WAIT 300ms", "hunter2\r", "SEE got 7")},
		"d5 early at a countdown, then a sudo question, run twice": {shell: "bash", files: map[string]string{"ask": "for i in 3 2 1; do printf '\\r%s ' $i; sleep .5; done; echo; read -s -p '[sudo] password for sam: ' x; echo; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "WAIT 300ms", "hunter2\r", "SEE got 7", "PROMPT", "bash ask\r", "WAIT 700ms", "hunter2\r", "WAIT 1500ms")},
	})
}

// Commands that ran must be in the log, or there must be an alert.
func TestCommandsAtOtherQuestions(t *testing.T) {
	first := []string{"echo hi\r", "PROMPT"}
	with := func(steps ...string) []string { return append(append([]string{}, first...), steps...) }
	runUndecided(t, map[string]undecidedCase{
		"a typed while busy": {shell: "bash", want: []string{"touch early1", "touch early2"}, full: true,
			steps: with("sleep 1.2\r", "touch early1\r", "touch early2\r", "WAIT 1500ms", "PROMPT", "echo end\r", "PROMPT")},
		"b typed while busy, in zsh": {shell: "zsh", want: []string{"touch early1", "touch early2"}, full: true,
			steps: with("sleep 1.2\r", "touch early1\r", "touch early2\r", "WAIT 1500ms", "PROMPT", "echo end\r", "PROMPT")},
		"c typed at a question about a secret, then Ctrl-C": {shell: "bash", files: map[string]string{"ask": "read -s -p 'Password: ' x"}, want: []string{"touch after1"}, full: true,
			steps: with("bash ask\r", "SEE Password:", "\x03", "PROMPT", "touch after1\r", "PROMPT", "echo end\r", "PROMPT")},
		"d the output ends in a question for a secret": {shell: "bash", want: []string{"touch after2"},
			steps: with("printf 'Password: '\r", "SEE Password: ready", "touch after2\r", "PROMPT", "echo end\r", "PROMPT")},
		"e the prompt is below a line with a secret": {shell: "bash", want: []string{"touch after3"},
			steps: with("PS1='> '\r", "WAIT 300ms", "echo 'Your API token:'\r", "WAIT 300ms", "touch after3\r", "WAIT 300ms", "echo end\r", "WAIT 300ms")},
		"f words that only look like secrets": {shell: "bash", files: map[string]string{"ask": "read -p 'Secretary: ' x; read -p 'Tokeniser > ' y; echo got $x $y"}, want: []string{"Alice Smith", "wordpiece"},
			steps: with("bash ask\r", "SEE Secretary:", "Alice Smith\r", "SEE Tokeniser", "wordpiece\r", "SEE got", "PROMPT", "echo end\r", "PROMPT")},
		"g a shell whose prompt has such a name": {shell: "bash", want: []string{"touch after4", "touch after5"}, full: true,
			steps: with("PS1='sam@token-server ~> '\r", "AFTER server ~> ", "touch after4\r", "WAIT 200ms", "AFTER server ~> ", "touch after5\r", "WAIT 200ms", "AFTER server ~> ", "echo end\r", "WAIT 200ms", "AFTER server ~> ")},
		"h a client whose prompt changes with the database": {shell: "bash", files: map[string]string{"db": "p=test; while read -e -p \"$p> \" q; do case $q in quit) break;; use*) p=${q#use };; esac; echo ok; done"},
			want: []string{"show tables", "use orders", "select 2", "select 3"}, full: true,
			steps: with("bash db\r", "SEE test>", "WAIT 300ms", "show tables\r", "SEE ok", "WAIT 300ms", "use orders\r", "SEE orders>", "WAIT 300ms", "select 2\r", "WAIT 400ms", "select 3\r", "WAIT 400ms", "quit\r", "PROMPT", "echo end\r", "PROMPT")},
	})
}
