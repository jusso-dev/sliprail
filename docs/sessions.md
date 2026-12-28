# Sessions and recordings

This guide explains what happens when someone connects: what is recorded, what is blocked, and what Sliprail cannot see. For Kubernetes, see [Kubernetes access](kubernetes.md). For remote desktops, see [Remote desktop](rdp-gateway.md).

## What is kept

| | Kept |
| --- | --- |
| Terminal output | All of it, as a recording that can be played back, searched, and downloaded |
| Commands | A list with times, checked against your rules |
| Files copied with `sftp` or `scp` | Path, direction, size, and SHA-256, but not the contents |
| Passwords | Not if the target hides them, as at a normal password question. A password that appears on the screen is in the recording, for example one that is part of a command, or one that is typed or pasted before the question comes |

When a session ends, its recording is sealed. Its SHA-256 goes into the audit log, so a later change to the recording can be found. Recordings are encrypted on the disk. If someone changes the file, the console still shows what comes before the change, and says that the recording was changed.

## What ends a session

- The approved time runs out. An approver can extend it.
- Someone selects **End session** under **Sessions**, revokes the access, disables the account, or freezes access with the option to end sessions.
- An administrator deletes the target, takes the person off its list, or [turns it into another system](#when-a-target-changes).
- Nobody types for 15 minutes (`SLIPRAIL_SSH_IDLE_TIMEOUT`). Output does not count, so a terminal left running `top` still ends.
- A command breaks a rule that blocks it.
- The recording reaches its size limit, or cannot be written.

Sliprail disconnects the target first, then tells the operator why. Start long jobs so that they survive this, for example with `tmux` or `systemd-run`.

### If a session does not start

The person reads what is wrong and whom to ask, for example that the target did not accept the stored credential. The **Audit log** has the event `session.failed` for it, with the error of the target itself. If the recording cannot begin, the session does not start either, and the event has high severity.

### When a target changes

People approve access to a certain system. If an administrator then changes the target's type, host, port, credential, namespace, or group, moves it to a stricter tier or to production, asks for more approvals, or allows more, such as copying files, Sliprail ends the access that was already approved, with any open session. Waiting requests stay, but have to be approved again from the start. The person who asked gets an email if [email is set up](deployment.md#tell-approvers-about-requests).

The same happens if a stored credential is changed to sign in as another user, points to another secret in Key Vault or Keyring, or is deleted. A new password or key for the same user, or a new version of the same secret in Key Vault, ends nothing. If you change who can approve a target, access that was approved by someone who is no longer on the list ends too.

If someone else changes a target while you edit it, Sliprail refuses your version, so that you do not undo their change. Close the form, look at the target again, and repeat your edit.

Access that two people had to approve cannot be extended. Make a new request instead.

## Use your own SSH client

People can use a terminal in the browser without any setup. To let them use their own SSH client as well, open the native SSH port:

```env
SLIPRAIL_SSH_LISTEN_ADDR=:22222
SLIPRAIL_SSH_PUBLIC_HOST=pam.example.com.au
```

After approval, the operator selects **Use my SSH client** and copies a command. It works once, for two minutes, and opens one recorded session. The [command line](cli.md) does the same in one step:

```sh
sliprail cli ssh --grant <request-id>
```

Port forwarding and commands without a terminal are refused, because they cannot be recorded properly.

A computer in FIPS mode cannot connect this way, because the SSH key of Sliprail itself is Ed25519. Use the terminal in the browser there.

## Copy files

Operators can use `sftp` or `scp` over the native SSH port if the target allows it. It is off by default. Turn it on under **Targets**, in the target's **Advanced settings**. The target needs an SFTP server, which OpenSSH includes.

| Setting | Operators can | Operators cannot |
| --- | --- | --- |
| Download only | List folders and copy files from the target | Change anything on the target |
| Upload only | List folders, copy files to the target, and rename, delete, or change permissions | Read what is in a file |
| Upload and download | All of the above | Use anything other than SFTP version 3 |

In a target import, the setting is `"metadata": {"file_transfer": "download"}`, with `off`, `download`, `upload`, or `both`.

```sh
sliprail cli scp --grant <request-id> report.csv :/srv/reports/
sliprail cli sftp --grant <request-id>
```

Each file is logged as `session.file_transferred`, and each refused attempt as `session.file_refused`. The recording lists every operation in order.

Command rules cover files too. They see each operation in this form, so a rule for `payroll\.csv` stops a download as well as `cat`:

```text
sftp get /var/log/app.log
sftp put /srv/reports/june.csv
sftp rm /srv/reports/may.csv
sftp rename /srv/a.csv /srv/b.csv
sftp chmod 0644 /srv/b.csv
```

Some limits:

- Sliprail does not scan files for malware.
- A transfer that was resumed or sent out of order has no SHA-256. Its size is still logged.
- A rule sees the path that was asked for. A symbolic link can point somewhere else. Creating one is logged, and so is each download through it.
- `rsync` and the older `scp -O` are refused, because they need a remote command.
- Each copy is a session of its own. If the target allows only one session at a time, close the terminal first.

## Find something in old sessions

- **All sessions** lists every session, with the open ones first. Search and filters cover all of them, not only the ones on the page.
- **Search recordings** finds a command, or text that was on the screen. A text search reads up to 200 recordings at a time, from the newest. It says how far back it has looked, and you can go on from there.

## Command rules

Add rules under **Sessions** > **Command rules**. A rule is a regular expression ([RE2 syntax](https://github.com/google/re2/wiki/Syntax)) that either raises an alert, or blocks the command and ends the session. Ten built-in rules raise alerts for commands such as reading `/etc/shadow` or clearing logs. Use **Try a command against the rules** to test one first.

Sliprail sends keys to the target as they are typed, but holds back Enter until the line has been checked.

**Rules are a guard rail, not a sandbox.** Someone with a shell can write a blocked command in another way, such as `cat pay*.csv`, or put it in a script, an alias, or an editor. The log shows what they typed, and the recording shows what appeared on the screen. To limit what people can do, limit the account that Sliprail signs in as.

## How the command log is made

Sliprail compares the keys with what the target shows on the screen. It logs a command only if the screen shows it at the cursor, in the place where typing began.

- **Recalled and completed commands.** After keys such as Up, Tab, or Ctrl-R, only the shell knows the result. The command is read from the screen. If the shell fills in a line by itself and it is not clear that it did, the log says that the line could not be read. An abbreviation is logged as the shell writes it out. If that only adds letters, such as `g` for `git`, the log has what was typed, with an alert, because another program could have written the rest. If the shell writes several rows, the log has what was typed, but can lack the other rows. A rule that matches one of those rows raises an alert, but does not block the line. A line such as `!!` or `!cat` is logged as it was typed, because the shell replaces it only after Enter. If you have a rule that blocks commands, it also raises an alert.
- **Hidden text.** Text that the target does not show, such as a password, is not logged. The log says `[REDACTED: typed without being shown on the screen]`. The answer to a question such as `Password:` or `Secret Access Key:` is not logged either, even if it is shown, and even if the question is on the row above. Rules still check both. There is also an alert if such an answer was visible, if a shell with its usual prompt showed nothing, or after three hidden answers in a row, because someone could keep commands out of the log in this way.
- **Text that was typed early.** If someone types a line while the target is busy, it can be the next command, or the password that a program is about to ask for. The log gets it only once a shell has shown it again after its prompt, as bash and zsh do. Otherwise the log says `[REDACTED: may be the answer to a question]`, and there is an alert. This also happens to text typed into a program that shows no question, such as `cat > notes.txt`, to lines typed early in `dash`, which does not show them again, and to lines typed early while a command writes to the same row. Lines that are pasted together are logged as soon as each has a prompt to its left. If a rule matches such a line, its alert comes within three seconds. If a shell shows the line after that, the log gets it as a second entry.
- **Shells without a line editor**, such as `dash`, which is `sh` on Ubuntu. If several lines are pasted there, the shell shows its prompt behind the next line instead of before it. The first time in each paste, the log leaves that line out, with an alert. After that, each line of the paste waits for the prompt, for half a second at most, so that it can be logged. Rules check every line before it runs.
- **Scripts that are piped into `ssh`.** `ssh <ticket>@<server> < script.sh` runs the script to its end. The first line waits for the prompt, for 3 seconds at most, so that it can be logged. The other lines arrive early, so the two points above apply to them. If the last line has no line break, Sliprail adds one if the line has several words or a path, or ends a block or the shell, as `done` and `exit` do. It first makes sure that the client is still there, because a command that a lost connection has cut short must not run. A single word can also be keys for a question, so it gets Enter only while it stands at a shell or a question. An answer that arrives together with the command that asks for it may not be entered, nor an answer of a single key at a label such as `Choice: `. So end the script with a line break.
- **Unusual prompts.** Sliprail knows a shell by a prompt that ends in a sign such as `$`, `#`, `>` or `%`, or by the marks that zsh and bash 5.1 send when they read a line. Any script that asks with `read -e` sends those marks too. So for a line that was typed early, the marks count only at a prompt that has been used before, or at one that ends in such a sign and is more than a name and `>`. Without any of this, Sliprail has to learn the prompt from the first two different commands. Without any prompt at all, the log leaves the commands out, with alerts.
- **Questions that look like a prompt.** If a script asks for a secret with only an arrow, such as `> ` or `vault> `, that looks like the prompt of a database client. What someone types there, once it is on the screen, is logged as a command. Scripts should hide what is typed for a secret, for example with `read -s`. Then it never gets into the log. The same goes for output that ends in `$`, `#` or `>` without a line break: what someone types right after it counts as a command. The other way round, if the prompt of a server or database is like a question for a secret, such as `secret>` or `key>`, the log leaves out what is typed there, with alerts.
- **Alerts about what the log leaves out.** Of several lines in a row, the first raises an alert, and then the 4th, the 16th, the 64th, and so on. They have medium severity, and high from the 16th.
- **Text that cannot be read.** If it is not clear what a command was, the log says `[could not be read from the screen]`. If you have a rule that blocks commands, this also raises an alert, so that someone can check the recording.
- **Editors and pagers.** Inside a full-screen program such as `vim` or `less`, only lines that start with `:` or `!` are logged and checked. The text of the file is not. If a shell opens the line being typed in an editor, the log says that the command could not be read. Commands inside `tmux` and `screen` are logged and checked too. Sliprail finds them by their prompt, so if nobody has used that prompt before in the session, the log can say once that lines could not be read. The same happens with lines that are typed there before the prompt is back. The rules still see them, but it is too late to block them, so a match raises an alert.
- **Commands over several lines.** While the shell or the database client waits for the rest of a command, rules also see the lines before. Inside `tmux`, a target that pauses before each line can leave it unclear which lines belong together. A match then raises an alert, but does not block. If the shell collects pasted text, as zsh and bash 5.1 do, every line is checked before any of them runs, inside `tmux` too. Otherwise each line is checked before it runs. Inside `tmux`, nothing shows for certain which kind of shell it is. So if someone drops a paste with Ctrl-C, or the session ends before Enter, the entry of its first line ends with `[may have run]`. A pattern matches across lines only if it allows for a line break, as `\s+` does. `.*` does not.
- **Text that was typed and then changed.** If only the shell knows how a key changed the line, the line on the screen counts. A rule that matches only the earlier text raises an alert, but does not end the session.
- **Lines that change after Enter.** If a slow target shows the end of a line only after Enter, or a shell replaces a short form with a full command, the log gets a second entry that ends with `[this is what ran, as the screen showed after Enter]`. By then the command has started, so a rule that matches this entry raises an alert and cannot block the command.
- **Text that another program may have taken.** If someone types while a pager or another program ends, it is not always clear which of them got the keys. The log leaves the text out, but the rules check it together with the next command, and a match raises an alert. Text that an editor has already accepted does not count.
- **Keys that may run a line.** Some keys run the line in one shell and only edit it in another, such as Escape and then `a`, Ctrl-X Ctrl-E, or `v` in vi mode. Rules check the line on the screen as soon as such a key is pressed. The log gets the line once the shell shows that it has run. If the target is too busy to answer before the next line is entered, and nothing shows what became of the first one, its entry ends with `[may have run]`. What is then written in an editor is not checked.
- **Another program that writes into the line.** A background job can write to the screen while someone edits a line. After a key such as Up, only the screen shows the line, so Sliprail cannot tell which part the shell will run. If the line changes more than a second after the shell has answered the last key, the entry ends with `[another program may have written a part of this]`. Rules check the line with and without the other text. If you have a rule that blocks commands, there is also an alert.
- **Text that only looks typed.** Suggestions, a prompt at the right edge, and old output on the same row are not part of the command. Sliprail tells them apart by their place and colour. Inside `tmux`, that is not always possible for text to the right of the cursor, after two spaces. Then the entry ends with `[may go on to the right]`, and the rules check that text too.
- **Control characters** are spelled out, for example `^[` for Escape, so that a command cannot hide text from a reviewer.

The recording always has everything that was on the screen, including text that the log leaves out.

Enter waits for the target to show the line. You will rarely notice, but it can take two seconds if nothing is shown, or three if the shell does not react to Tab or Up.
