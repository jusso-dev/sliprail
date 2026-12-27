package sshproxy

import "testing"

func TestPromptBook(t *testing.T) {
	var b promptBook
	enter := func(prompt, line string) { b.learn(prompt, line); b.entered(prompt, line) }
	enter("ops@syd-01:~$ ", "ls")
	enter("Continue? [y/N] ", "y")
	enter("name ", "ls")
	for prompt, want := range map[string]bool{
		"ops@syd-01:/var/log$ ": true, // another folder
		"root@syd-01:~# ":       false,
		" 45%":                  false,
		"Continue? [y/N] ":      false, // a program can ask once
		"name ":                 false,
		"":                      false,
	} {
		if got := b.knows(prompt); got != want {
			t.Errorf("knows(%q) = %v", prompt, got)
		}
	}
	for line, want := range map[string][2]string{
		"ops@syd-01:~$ cat payroll.csv":          {"ops@syd-01:~$ ", "cat payroll.csv"},
		"ops@syd-01:/etc$ cat payroll.csv":       {"ops@syd-01:/etc$ ", "cat payroll.csv"},
		"ops@syd-01:~$ ":                         {},
		"last line of a fileops@syd-01:~$ ":      {},
		"KEY=secret > more":                      {},
		"ops@syd-01:~$ first lineops@syd-01:~$ ": {},
	} {
		prompt, rest, ok := b.split(line)
		if ok != (want[0] != "") || ok && (prompt != want[0] || rest != want[1]) {
			t.Errorf("split(%q) = %q, %q, %v", line, prompt, rest, ok)
		}
	}
	for name, c := range map[string]struct {
		entered [][2]string
		prompt  string
		want    bool
	}{
		"two commands in a row":               {[][2]string{{"web01 ~ ", "ls"}, {"web01 ~ ", "id"}}, "web01 ~ ", true},
		"another folder":                      {[][2]string{{"web01:/etc ", "ls"}, {"web01:/usr ", "id"}}, "web01:/var ", true},
		"a clock":                             {[][2]string{{"10:15:01 ", "ls"}, {"10:15:09 ", "id"}}, "10:16:00 ", true},
		"a program that tries again":          {[][2]string{{"Connecting ", "hunter2"}, {"Connecting ", "hunter2"}}, "Connecting ", false},
		"something else in between":           {[][2]string{{"Connecting ", "hunter2"}, {"ops$ ", "ls"}, {"Connecting ", "hunter3"}}, "Connecting ", false},
		"two questions that are not the same": {[][2]string{{"First name: ", "Sam"}, {"Last name: ", "Lee"}}, "Vault name: ", false},
		"a question for a secret":             {[][2]string{{"Password: ", "a"}, {"Password: ", "b"}}, "Password: ", false},
	} {
		b = promptBook{}
		for _, e := range c.entered {
			enter(e[0], e[1])
		}
		if got := b.knows(c.prompt); got != c.want {
			t.Errorf("%s: known %v, want %v", name, got, c.want)
		}
	}
	enter("web01 ~ ", "ls")
	enter("web01 ~ ", "id")
	if b.distrust("web01 ~ "); b.knows("web01 ~ ") {
		t.Error("a question for a secret came after this text")
	}
	for i := range 3 * maxPrompts {
		enter(string(rune('!'+i%90))+string(rune('!'+i/90))+"$ ", "ls")
	}
	if len(b.used) > maxPrompts {
		t.Errorf("%d prompts are kept", len(b.used))
	}
}

// A prompt with a person, a host and a folder can be learned again. What a script writes about a host cannot.
func TestAccountPrompt(t *testing.T) {
	for text, want := range map[string]bool{
		"[root@esxi01:~] ":                true,
		"[root@esxi01:/vmfs/volumes] ":    true,
		"[sam@web1 ~] ":                   true,
		"sam@web1:/etc ":                  true,
		"sam@web1 ~/src ":                 true,
		"[deploy@web1] ":                  false,
		"[deploy@web1] Login password: ":  false,
		"[deploy@web1: password] ":        false,
		"[deploy@web1: enter password] ":  false,
		"root@web1's password: ":          false,
		"sam@web1 ":                       false,
		"Copying sam@web1:/etc ":          false,
		"[1/3] Unlocking ":                false,
		"Connecting to sam@web1:/backup ": false,
	} {
		if got := looksLikePrompt(text) || account.MatchString(text); got != want {
			t.Errorf("%q counts as a prompt: %v", text, got)
		}
	}
	var b promptBook
	b.learn("[1/3] Unlocking ", "a")
	b.entered("[1/3] Unlocking ", "a")
	b.distrust("[1/3] Unlocking ")
	for _, line := range []string{"b", "c", "d", "e"} {
		b.learn("[2/3] Unlocking ", line)
		b.entered("[2/3] Unlocking ", line)
	}
	if b.knows("[3/3] Unlocking ") {
		t.Error("text that came before a question for a secret is a prompt now")
	}
}

func TestRestOfStatement(t *testing.T) {
	for _, c := range []struct {
		prompt, last string
		want         bool
	}{
		{"sales-> ", "sales=> ", true},
		{"sales(> ", "sales=> ", true},
		{"sales'> ", "sales-> ", true},
		{"sales-*> ", "sales=*> ", true},
		{"my-db-> ", "my-db=> ", true},
		{"sales-# ", "sales=# ", true},
		{"    -> ", "mysql> ", true},
		{"    '> ", "MariaDB [sales]> ", true},
		{"   ...> ", "sqlite> ", true},
		{"(x1...> ", "sqlite> ", true},
		{"'  ...> ", "sqlite> ", true},
		// A script can ask for something at any of these.
		{"vault-> ", "sales=> ", false},
		{"vault-> ", "ready$ ", false},
		{"sales=> ", "sales=> ", false},
		{"token> ", "mysql> ", false},
		{"Paste it here -> ", "ready$ ", false},
		{"...> ", "ready$ ", false},
		{"", "sales=> ", false},
	} {
		if got := restOfStatement(c.prompt, c.last); got != c.want {
			t.Errorf("%q after %q: %v", c.prompt, c.last, got)
		}
	}
}
