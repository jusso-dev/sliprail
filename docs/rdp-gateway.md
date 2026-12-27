# Remote desktop

People can open a Windows desktop in the browser. Sliprail signs in to it for them, so they never see the password, and records the session.

Sliprail does not draw the desktop itself. That is the job of **guacd**, the connection service from [Apache Guacamole](https://guacamole.apache.org/), which you run beside Sliprail.

## What to expect

| | Remote desktop |
| --- | --- |
| Approval, time limit, kill switch, idle limit | The same as for SSH |
| Recording | The whole session, which you can play back in the console. Sliprail does not start a session that guacd is not recording. guacd writes the file, so Sliprail can encrypt it only when the session ends. |
| Copy and paste | Allowed for Tier 1 and Tier 2 targets. Blocked in both directions for Tier 0, and the first attempt in a session is logged. |
| Copying files, shared drives | Off for every target |
| Command log and command rules | None. A desktop has no commands to read, so the recording is the only record of what someone did. |
| Sign-in notice | Not shown by Sliprail. Set a logon message on the Windows host through Group Policy. |
| `SLIPRAIL_MAX_RECORDING_BYTES` | Does not apply. Watch the disk, because long sessions make large files. A recording over 400 MB is too large for the browser to play, but you can download it. |

## Set it up

You need guacd 1.5 or later with RDP support, which most Linux distributions and the `guacamole/guacd` container image provide.

### 1. Run guacd where only Sliprail can reach it

guacd has no sign-in of its own, and Sliprail sends it the password for each desktop without encryption. Run it on the same host, listening on `127.0.0.1:4822`, or on a private network that nothing else uses.

Do not run guacd as the `sliprail` user. It handles data from the desktops, and that user can read the vault key.

### 2. Share the recordings folder

guacd writes the recording, so it needs the same folder as Sliprail, at the same path. If it cannot write there, or if Sliprail cannot read the result, people see "This session could not be recorded, so it was not started."

These commands suit an install from the [deployment guide](deployment.md). Replace `guacd` in the second line with the user that guacd runs as, which `systemctl show -p User guacd` prints.

```sh
sudo groupadd --system sliprail-recordings
sudo usermod -aG sliprail-recordings guacd
sudo usermod -aG sliprail-recordings sliprail

# guacd may pass through the data folder, but cannot list it.
sudo chgrp sliprail-recordings /var/lib/sliprail /var/lib/sliprail/recordings
sudo chmod 0710 /var/lib/sliprail

# guacd may add recordings, but cannot read or delete Sliprail's own.
sudo chmod 3770 /var/lib/sliprail/recordings
sudo systemctl restart guacd sliprail
```

### 3. Tell Sliprail where guacd is

```env
SLIPRAIL_GUACD_ADDR=127.0.0.1:4822
```

Restart Sliprail.

### 4. Give the Windows host a certificate that guacd trusts

Sliprail tells guacd to check the host's certificate and to use Network Level Authentication. Windows creates its own remote desktop certificate by default, and guacd refuses it. Issue one from your certificate authority instead, and add that authority to the trusted certificates on the guacd host.

### 5. Add the target and try it

1. Under **Credentials**, add an **RDP password**, with the Active Directory domain if there is one. Enter the host under **Use only for these hosts**.
2. Under **Targets**, add the host with the protocol **RDP** and choose that credential.
3. Request access, have it approved, and select **Open desktop**.
4. Close the session, then find it under **Sessions** and select **Play recording**.

Sliprail's own tests use a stand-in for guacd. Do step 4 with your version of guacd before you rely on it.

## Play a recording elsewhere

A download is a `.guac` file. The `guacenc` tool, which comes with guacd, turns it into a video:

```sh
guacenc -s 1280x800 sliprail-session-<id>.guac
```

## If it does not work

| What you see | What to check |
| --- | --- |
| "Remote desktop is not set up on this server" | `SLIPRAIL_GUACD_ADDR` is missing, or Sliprail has not restarted since you set it |
| "Sliprail could not reach guacd" | guacd is running, and `SLIPRAIL_GUACD_ADDR` is right |
| "guacd refused the connection" | guacd has RDP support. On Debian and Ubuntu, that is the `libguac-client-rdp0` package. |
| "This session could not be recorded, so it was not started" | The shared folder in step 2 |
| The session opens, then ends at once | The host's certificate in step 4, the password, and whether guacd can reach the host on port 3389. guacd's own log has the detail. |

For a session that did not start, the audit log has more detail under `session.failed`.

## Use a gateway of your own

If your organisation already has a remote desktop gateway, it can fetch passwords from Sliprail. This needs development work: Sliprail does not include such a gateway, and the standard Windows Remote Desktop Gateway cannot do it.

1. Set `SLIPRAIL_RDP_GATEWAY_SECRET` to a long random value, and give the same value to your gateway.
2. With approved access, an operator selects **Get .rdp file**. The file holds the host's address and a ticket, but no password.
3. Your gateway sends the ticket to `POST /api/v1/rdp/internal/redeem`, with the secret in the `X-Sliprail-Gateway-Secret` header.
4. Sliprail checks that the access is still valid, then returns the username and password. Each ticket works once.

Sliprail does not see or record these sessions, and ending one in Sliprail does not cut the connection. Your gateway must do both. For the request and response formats, see the [API description](openapi.yaml).
