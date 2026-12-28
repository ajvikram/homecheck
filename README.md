# Homecheck

Finds devices on your home network that a botnet could take over, names them, and shows what it saw.

One small program. No account, no cloud, no extra hardware. It opens a page in your browser and takes about 10 seconds.

![The result page, with made-up devices. Each network is a house and each device is a window. A red window marks a TV box that lets anyone take it over, and the card beside it says what was seen and what to do.](docs/example.png)

*An example with made-up devices.*

## Run it

Download the file for your computer, unzip it and open `homecheck`.

| Computer | Download |
|---|---|
| Mac | [homecheck-mac.zip](https://github.com/ajvikram/homecheck/releases/latest/download/homecheck-mac.zip) |
| Windows | [homecheck-windows.zip](https://github.com/ajvikram/homecheck/releases/latest/download/homecheck-windows.zip) |
| Linux, Intel or AMD | [homecheck-linux-amd64.tar.gz](https://github.com/ajvikram/homecheck/releases/latest/download/homecheck-linux-amd64.tar.gz) |
| Linux, ARM | [homecheck-linux-arm64.tar.gz](https://github.com/ajvikram/homecheck/releases/latest/download/homecheck-linux-arm64.tar.gz) |

**The first time, your computer will warn you.** The program isn't signed with a paid Apple or Microsoft account, so neither knows who made it.

- **Mac:** open it once and close the warning. Then go to System Settings, Privacy & Security, scroll down to Security and choose Open Anyway.
- **Windows:** choose More info, then Run anyway.

If you'd rather not trust a download, you can check it or build it yourself. GitHub builds every download from the code here, and this proves yours is one of them:

```
gh attestation verify homecheck-mac.zip --repo ajvikram/homecheck
```

With [Go](https://go.dev/dl/) 1.26 or later, this builds it on your own computer:

```
go install github.com/ajvikram/homecheck@latest
```

Click a window to see what a device is and to give it a name you know. The List view shows every device with its address.

`homecheck -text` prints the result in the terminal instead of opening a page. Its exit code is 2 when something needs you now.

Only check a network that is yours, or where you have permission.

## Two Wi-Fi networks or a mesh

A mesh such as Google Wifi or Nest often makes its own network behind the main router. Devices behind it can't be seen from the main one.

Join the mesh Wi-Fi and run the check there. From that side it can also check the devices on your main router, after asking you. Both results stay on the page.

## What it checks

| Check | Why |
|---|---|
| Android debugging that lets strangers in, on every address | The way the [Kimwolf botnet](https://krebsonsecurity.com/2026/01/the-kimwolf-botnet-is-stalking-your-local-network/) hijacks TV boxes |
| Whether that box's name matches ones already hijacked | [Synthient's public list](https://github.com/synthient/public-research), read only when an open box is found |
| Telnet logins | An old way in that home botnets still try |
| Cameras running Hipcam software | Many no-name cameras use it, and it has published flaws |
| Doors the router has opened to the internet (UPnP) | Malware can open them. So can games and VPNs |
| Whether your network sends you to fake sites | A hijacked router does this |
| Devices that weren't there last time | So you can spot a stranger |

It never guesses passwords, never runs anything on a device and never changes a setting.

## What it can't tell you

It never says you are safe. It can't see other devices' traffic, so a quiet infection with no open door can be missed. It can't look inside phones and computers.

A finding is a weak spot, not proof of a break-in. Each one says what was seen, and what else could explain it.

macOS 27 hides its device list from apps, so a few silent devices can be missing from the list. Every address is still tested for open doors.

It has been used on real networks on macOS only. On Linux and Windows, only the automatic tests have been run, and each download is started once to see that its page opens.

## What leaves your computer

- Address lookups and a connection to three well-known sites, for the fake-site check.
- A request to GitHub for Synthient's list, only when an open box is found.
- One trace of the route to 1.1.1.1, to see whether there is a second router.

Results stay in a file on your computer.

## Build and test

```
go build -trimpath .
go test ./...
```

It uses only Go's standard library.

## Licence

MIT
