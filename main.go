// licensed-app --hash   prints the hash to approve in console > App settings > Program hash
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"example.com/licensed-app/cclicenses"
)

const keyFile = "license.key"

func main() { os.Exit(run()) }

func run() int {
	hash, err := cclicenses.ProgramHash()
	if err != nil {
		return fail(err)
	}
	if slices.Contains(os.Args, "--hash") {
		fmt.Println(hash)
		return 0
	}

	input := bufio.NewReader(os.Stdin)
	saved, _ := os.ReadFile(keyFile)
	key := strings.TrimSpace(string(saved))
	if key == "" {
		fmt.Print("License key: ")
		key, _ = input.ReadString('\n')
		key = strings.TrimSpace(key)
	}

	client, err := cclicenses.NewClient(apiURL, appName, ownerID, publicKey, tlsPins)
	if err != nil {
		return fail(err)
	}
	guard := &cclicenses.Guard{Client: client, Key: key, HWID: cclicenses.HardwareID(appName), Version: version, ProgramHash: hash, OnLost: func(reason string) {
		fmt.Fprintln(os.Stderr, "License stopped:", reason)
		os.Exit(1) // in a real program: save the user's work first
	}}
	if err := guard.Start(checkEvery); err != nil {
		return fail(err)
	}

	_ = os.WriteFile(keyFile, []byte(key), 0o600) // remember it only after it worked
	fmt.Println("License active until", guard.ExpiresAt().Format("2006-01-02 15:04"))

	// ---- Your program starts here ----
	// Tip: keep something it needs on the server, such as a variable or a file, and ask for it now:
	//   settings, err := client.Variable("settings")
	fmt.Println("Running. Press Enter to exit.")
	_, _ = input.ReadString('\n')

	guard.Stop()
	_ = client.Logout()
	return 0
}

func fail(err error) int {
	var denied *cclicenses.DeniedError
	var untrusted *cclicenses.UntrustedError
	var network *cclicenses.NetworkError
	switch {
	case errors.As(err, &denied):
		fmt.Fprintln(os.Stderr, "Access denied:", err)
	case errors.As(err, &untrusted):
		fmt.Fprintln(os.Stderr, "The license server cannot be trusted:", err)
	case errors.As(err, &network):
		fmt.Fprintln(os.Stderr, "Could not reach the license server:", err)
	default:
		fmt.Fprintln(os.Stderr, err)
	}
	return 1
}
