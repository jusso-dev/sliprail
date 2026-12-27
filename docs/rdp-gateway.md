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
| `SLIPRAIL_MAX_RECORDING_BYTES` | Does not apply. Watch the disk, because a desktop that changes all the time can write about 100 MB a minute. A recording over 400 MB is too large for the browser to play, but you can download it. |

## Set it up

You need guacd 1.5 or later with RDP support. These steps use its container image, `guacamole/guacd`. Some Linux distributions have a package too, but it can be too old, and Ubuntu 26.04 has none.

Steps 1 to 3 are for an install with systemd from the [deployment guide](deployment.md). **With Docker Compose**, do this instead. It needs Docker Engine 26 and Docker Compose 2.26 or later. Add a line to `.env`:

```env
COMPOSE_FILE=docker-compose.yml:docker-compose.rdp.yml
```

Then start the services again, and go on with step 4:

```sh
docker compose up --build -d --wait
```

The second file starts guacd. guacd gets only the recordings folder, not the database or the vault key, and only Sliprail can reach it.

### 1. Share the recordings folder

guacd writes the recording, so it needs the recordings folder of Sliprail, at the same path. Give guacd a user of its own. It handles data from the desktops, and the `sliprail` user can read the vault key.

```sh
sudo groupadd --system sliprail-recordings
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --gid sliprail-recordings guacd
sudo usermod -aG sliprail-recordings sliprail

# guacd may add recordings, but cannot read or delete the ones that Sliprail has encrypted.
sudo chgrp sliprail-recordings /var/lib/sliprail/recordings
sudo chmod 3770 /var/lib/sliprail/recordings
```

### 2. Run guacd where only Sliprail can reach it

guacd has no sign-in of its own, and Sliprail sends it the password for each desktop without encryption. So let it listen only on `127.0.0.1`, or on a private network that nothing else uses.

```sh
sudo docker run -d --name guacd --restart unless-stopped \
  --user "$(id -u guacd):$(id -g guacd)" -e HOME=/tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:4822:4822 \
  -v /var/lib/sliprail/recordings:/var/lib/sliprail/recordings \
  -v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro \
  guacamole/guacd:1.6.0
```

If guacd runs as a service of your distribution instead, leave out `useradd` in step 1, add its user to the group with `usermod -aG`, and let it pass through the data folder with `sudo chgrp sliprail-recordings /var/lib/sliprail && sudo chmod 0710 /var/lib/sliprail`.

### 3. Tell Sliprail where guacd is

Add this to `/etc/sliprail/sliprail.env`:

```env
SLIPRAIL_GUACD_ADDR=127.0.0.1:4822
```

Then restart Sliprail, which also gives it the new group:

```sh
sudo systemctl restart sliprail
```

### 4. Give the Windows host a certificate that guacd trusts

Sliprail tells guacd to check the host's certificate and to use Network Level Authentication. Windows creates its own remote desktop certificate by default, and guacd refuses it. Issue one from your certificate authority instead, for server authentication and for the name that you enter as the target's host.

**With Active Directory Certificate Services**, one group policy does this for all hosts: **Server authentication certificate template**, under Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security. Give the template the same name and display name, or the hosts [renew their certificates twice a day](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/remote-desktop-server-certificates-renewed).

**For a single host**, import the certificate with its private key into the **Personal** store of the computer (`certlm.msc`). Then tell Remote Desktop to use it. Run this as an administrator in Windows PowerShell, because PowerShell 7 does not have the second command:

```powershell
Get-ChildItem Cert:\LocalMachine\My | Format-List Subject, DnsNameList, NotAfter, Thumbprint

Get-WmiObject -class "Win32_TSGeneralSetting" -Namespace root\cimv2\terminalservices |
  Set-WmiInstance -Arguments @{SSLCertificateSHA1Hash="<thumbprint>"}
```

That command is from [Microsoft's guide](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/remote-desktop-listener-certificate-configurations), which also has the way for older versions of Windows.

Then add your authority to the trusted certificates of the Sliprail server. On Debian and Ubuntu:

```sh
sudo cp your-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
sudo docker restart guacd
```

The last command ends open desktops. With Docker Compose, it is `docker compose restart guacd sliprail`, which ends every open session.

Red Hat Enterprise Linux and Fedora keep the authorities elsewhere. Copy yours to `/etc/pki/ca-trust/source/anchors/`, and run `sudo update-ca-trust`. Then start guacd again with this in place of the last `-v` line of step 2:

```sh
  -v /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem:/etc/ssl/certs/ca-certificates.crt:ro
```

With Docker Compose, add `SLIPRAIL_CA_BUNDLE=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` to `.env` instead.

### 5. Add the target and try it

1. Under **Credentials**, add an **RDP password**, with the Active Directory domain if there is one. Enter the host under **Use only for these hosts**.
2. Under **Targets**, add the host with the protocol **RDP** and choose that credential.
3. Open the menu of the target and select **Test the connection**. This checks that guacd runs, that the host offers Network Level Authentication, and that this server trusts its certificate for that name. If not, it says what to do. It does not test the password, because a sign-in could end the session of someone who uses the same account.
4. Request access, have it approved, and select **Open desktop**.
5. Close the session, then find it under **Sessions** and select **Play recording**.

Sliprail is tested with guacd 1.6.0 and the desktop server of FreeRDP, not with Windows itself. So do step 4 with your own hosts before you rely on it.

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
| "guacd refused the connection" | guacd has RDP support. With a package, that can be a second one, such as `libguac-client-rdp0`. |
| "This session could not be recorded, so it was not started" | The shared folder in step 1, and that guacd has it at the same path |
| "The certificate of the server is not trusted" | **Test the connection** in the menu of the target says why. Then step 4. |
| "The server did not accept the username or the password" | The credential, and its Active Directory domain |
| "The server did not accept the connection", "did not answer" or "was not found" | The target's host and port, and that guacd can reach them. A firewall can let Sliprail through but not guacd. |
| The desktop no longer moves | The host may have stopped. guacd 1.6.0 does not always notice. End the session, then open the desktop again. |

The audit log has more detail under `session.failed`, with the error from guacd in its own words. `docker logs guacd`, or `docker compose logs guacd`, has the rest.

## Use a gateway of your own

If your organisation already has a remote desktop gateway, it can fetch passwords from Sliprail. This needs development work: Sliprail does not include such a gateway, and the standard Windows Remote Desktop Gateway cannot do it.

1. Set `SLIPRAIL_RDP_GATEWAY_SECRET` to a long random value, and give the same value to your gateway.
2. With approved access, an operator selects **Get .rdp file**. The file holds the host's address and a ticket, but no password.
3. Your gateway sends the ticket to `POST /api/v1/rdp/internal/redeem`, with the secret in the `X-Sliprail-Gateway-Secret` header.
4. Sliprail checks that the access is still valid, then returns the username and password. Each ticket works once.

Sliprail does not see or record these sessions, and ending one in Sliprail does not cut the connection. Your gateway must do both. For the request and response formats, see the [API description](openapi.yaml).
