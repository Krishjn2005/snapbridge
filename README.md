# SnapBridge

Local-first screenshot access between a laptop and phone.

## Run
Requires Node.js 20+. No npm dependencies.

```powershell
node server.mjs "C:\Users\YOUR_NAME\Pictures\Screenshots"
```

Connect both devices to trusted private Wi-Fi, open the printed LAN URL on your phone and enter the six-digit terminal PIN. The gallery updates every three seconds.

## Features
PIN pairing, read-only screenshot gallery, session cookies, mobile-friendly preview.

## Security and limitations
HTTP is unencrypted; never expose this server to the internet or forward its port. Sessions expire after 24 hours or server restart. Windows Firewall may require private-network access. The source is a reconstructed starter, not a copy of the earlier laptop prototype. No cloud sync or native app.

## Roadmap
QR pairing, thumbnails, real-time notifications and session revocation.
