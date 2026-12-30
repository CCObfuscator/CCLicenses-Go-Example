package main

import "time"

// Values of YOUR application: console > Applications > Integration.
//
// Keep them compiled into the program. In an editable file (json, yaml, .env...) anyone could replace
// the address and the public key, and point the program to a fake server.
// None of them is secret. Never add your seller key here.
var (
	apiURL    = "https://YOUR-LICENSES-HOST/api/v1/"
	appName   = "YOUR_APP_NAME"
	ownerID   = "YOUR_OWNER_ID"
	publicKey = "YOUR_PUBLIC_KEY" // 64 hex characters

	// Sent when connecting. "Minimum client build" in App settings can reject old versions.
	version = "1.0.0"

	// Optional TLS pins: base64 SHA-256 of a public key in the certificate chain. Leave it empty to
	// use normal certificate checks. If you use it, always add a second backup pin (see README).
	tlsPins = []string{}

	// How often the license is checked again. Must stay below 120 seconds.
	checkEvery = 60 * time.Second
)
