// Package cclicenses is a client for the CCLicenses API v1. It only uses the standard library.
package cclicenses

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DeniedError: the server answered, and the answer is no (wrong key, expired, banned, other computer...).
type DeniedError struct{ Message string }

// UntrustedError: the answer cannot be trusted. Treat it as an attack, never as a network problem.
type UntrustedError struct{ Message string }

// NetworkError: the server could not be reached.
type NetworkError struct{ Message string }

func (e *DeniedError) Error() string    { return e.Message }
func (e *UntrustedError) Error() string { return e.Message }
func (e *NetworkError) Error() string   { return e.Message }

// Answer has the fields of the answers that this client uses.
type Answer struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	OwnerID string `json:"ownerid"`
	Nonce   string `json:"n"`
	Session string `json:"sid"`
	URL     string `json:"url"`
	Info    struct {
		Username      string         `json:"username"`
		Subscriptions []Subscription `json:"subscriptions"`
	} `json:"info"`
}

// Subscription is one of the plans that the user has now.
type Subscription struct {
	Name   string `json:"subscription"`
	Key    string `json:"key"`
	Expiry string `json:"expiry"` // Unix time
	Level  string `json:"level"`
}

// Client creates an Ed25519 key pair for each session and signs every request with it; every answer
// must be signed with the key of your application.
type Client struct {
	url, appName, ownerID string
	serverKey             ed25519.PublicKey
	http                  *http.Client

	mu            sync.Mutex // each request uses the nonce of the previous answer
	sessionKey    ed25519.PrivateKey
	sessionPublic string
	sessionID     string
	nonce         string
	counter       int
}

// NewClient does not connect yet.
func NewClient(apiURL, appName, ownerID, publicKeyHex string, tlsPins []string) (*Client, error) {
	address, err := url.Parse(apiURL)
	if err != nil {
		return nil, err
	}
	if address.Scheme != "https" && address.Hostname() != "127.0.0.1" && address.Hostname() != "localhost" {
		return nil, errors.New("the API address must use https")
	}
	key, err := hex.DecodeString(publicKeyHex)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("set the 64-character public key of your application")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if len(tlsPins) > 0 {
		transport.TLSClientConfig = &tls.Config{VerifyConnection: func(state tls.ConnectionState) error { return checkPins(state, tlsPins) }}
	}
	return &Client{
		url: apiURL, appName: appName, ownerID: ownerID, serverKey: key,
		http: &http.Client{
			Timeout:       15 * time.Second,
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Hello opens a session. It does not grant access by itself: sign in afterwards.
func (c *Client) Hello(version, programHash string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	c.sessionKey, c.sessionPublic, c.counter = private, hex.EncodeToString(public), 0
	answer, err := c.post(url.Values{"type": {"hello"}, "cver": {version}, "chash": {programHash}})
	if err == nil {
		c.sessionID = answer.Session
	}
	return err
}

// License signs in with a license key. The first time, the key is activated for this computer.
func (c *Client) License(key, hwid string) (*Answer, error) {
	return c.call("license", url.Values{"key": {key}, "hwid": {hwid}})
}

// Register creates a user with a password, using a key nobody has used.
func (c *Client) Register(username, password, key, hwid string) (*Answer, error) {
	return c.call("register", url.Values{"username": {username}, "pass": {password}, "key": {key}, "hwid": {hwid}})
}

// Login signs in with a username and password. The code is only for users with two-factor.
func (c *Client) Login(username, password, hwid, code string) (*Answer, error) {
	return c.call("login", url.Values{"username": {username}, "pass": {password}, "hwid": {hwid}, "code": {code}})
}

// Check asks again if the license is still valid.
func (c *Client) Check() (*Answer, error) { return c.call("check", nil) }

// RegisterDevice counts this computer against "Devices per user".
func (c *Client) RegisterDevice() error { return c.do("device", nil) }

// Variable reads a value you created in console > Variables.
func (c *Client) Variable(id string) (string, error) {
	answer, err := c.call("var", url.Values{"varid": {id}})
	if err != nil {
		return "", err
	}
	return answer.Message, nil
}

// FileURL is the link to a file you added in console > Files. It works once and lasts 60 seconds.
func (c *Client) FileURL(id string) (string, error) {
	answer, err := c.call("file", url.Values{"fileid": {id}})
	if err != nil {
		return "", err
	}
	return answer.URL, nil
}

// Log writes a line in console > Logs.
func (c *Client) Log(message string) error { return c.do("log", url.Values{"message": {message}}) }

// Logout ends the session.
func (c *Client) Logout() error { return c.do("logout", nil) }

func (c *Client) do(kind string, fields url.Values) error {
	_, err := c.call(kind, fields)
	return err
}

func (c *Client) call(kind string, fields url.Values) (*Answer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessionID == "" {
		return nil, errors.New("call Hello first")
	}
	body := fields.Encode()
	c.counter++
	counter := strconv.Itoa(c.counter)
	// These six lines, in this order, are what the server verifies.
	digest := sha256.Sum256([]byte(body))
	message := strings.Join([]string{"CCL1", kind, c.sessionID, counter, c.nonce, hex.EncodeToString(digest[:])}, "\n")
	signature := hex.EncodeToString(ed25519.Sign(c.sessionKey, []byte(message)))
	return c.post(url.Values{"type": {kind}, "sid": {c.sessionID}, "ctr": {counter}, "n": {c.nonce}, "sig": {signature}, "p": {body}})
}

func (c *Client) post(form url.Values) (*Answer, error) {
	form.Set("app", c.appName)
	form.Set("ownerid", c.ownerID)
	form.Set("cpub", c.sessionPublic)
	request, err := http.NewRequest(http.MethodPost, c.url, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", "CCLicenses-Go/1.0")
	response, err := c.http.Do(request)
	if err != nil {
		var untrusted *UntrustedError
		if errors.As(err, &untrusted) {
			return nil, untrusted
		}
		return nil, &NetworkError{err.Error()}
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, &NetworkError{err.Error()}
	}
	timestamp, signature := response.Header.Get("x-signature-timestamp"), response.Header.Get("x-signature-ed25519")
	// An unsigned 5xx comes from a proxy or a server that is down: a connection problem, not an answer.
	if response.StatusCode >= 500 && signature == "" {
		return nil, &NetworkError{fmt.Sprintf("the license server is not available (%d)", response.StatusCode)}
	}
	if bytes.Equal(raw, []byte("CC_INVALID_APP")) {
		return nil, &DeniedError{"Application not found. Check appName and ownerID."}
	}

	// Verify the exact bytes received, before reading anything from them.
	if err := c.verify(timestamp, signature, raw); err != nil {
		return nil, err
	}
	var answer Answer
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, &UntrustedError{"The answer cannot be read."}
	}
	if answer.OwnerID != c.ownerID {
		return nil, &UntrustedError{"The answer belongs to another application."}
	}
	if answer.Nonce != "" {
		c.nonce = answer.Nonce
	}
	if !answer.Success {
		return nil, &DeniedError{answer.Message}
	}
	return &answer, nil
}

var tenDigits = regexp.MustCompile(`^\d{10}$`)

func (c *Client) verify(timestamp, signatureHex string, body []byte) error {
	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(signature) != ed25519.SignatureSize || !tenDigits.MatchString(timestamp) {
		return &UntrustedError{"The answer is not signed."}
	}
	// An old answer could have been recorded while the license was still valid.
	seconds, _ := strconv.ParseInt(timestamp, 10, 64)
	if age := time.Now().Unix() - seconds; age > 60 || age < -60 {
		return &UntrustedError{"The answer is too old. Check the date and time of this computer."}
	}
	if !ed25519.Verify(c.serverKey, slices.Concat([]byte(timestamp), body), signature) {
		return &UntrustedError{"The signature of the answer is not valid."}
	}
	return nil
}

// checkPins runs after the normal certificate checks. Same value as:
// openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
func checkPins(state tls.ConnectionState, pins []string) error {
	for _, chain := range state.VerifiedChains {
		for _, certificate := range chain {
			hash := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
			if slices.Contains(pins, base64.StdEncoding.EncodeToString(hash[:])) {
				return nil
			}
		}
	}
	return &UntrustedError{"The certificate of the server does not match the pinned keys."}
}
