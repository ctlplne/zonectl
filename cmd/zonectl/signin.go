// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// signIn lets a terminal use the organization sign-in. The person confirms it
// in a browser on this machine and brings the code back.
func signIn(name, file string, in io.Reader, out io.Writer) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"name": {name}, "challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	fmt.Fprintf(out, "Open this address in a browser on this machine and sign in:\n\nhttp://%s/login?%s\n\nCode from the page: ", endpoint, q.Encode())
	code, err := bufio.NewReader(io.LimitReader(in, 256)).ReadString('\n')
	if err != nil {
		return errors.New("no code entered")
	}
	body, _ := json.Marshal(map[string]string{"ID": strings.TrimSpace(code), "Verifier": verifier})
	client := http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Post("http://"+endpoint+"/v1/session", "application/json", bytes.NewReader(body))
	if err != nil {
		return errors.New("zonectl does not answer on this machine")
	}
	defer res.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return err
	}
	if res.StatusCode != 200 {
		var why string
		json.Unmarshal(reply, &why)
		return errors.New(why)
	}
	var s struct {
		Token, User string
		Expires     time.Time
	}
	if json.Unmarshal(reply, &s) != nil || s.Token == "" {
		return errors.New("unexpected answer")
	}
	// Replace an older token file in one step and never leave it readable.
	temp, err := os.CreateTemp(filepath.Dir(file), ".zonectl-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err = temp.WriteString(s.Token + "\n"); err == nil {
		err = temp.Chmod(0600)
	}
	if e := temp.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(temp.Name(), file)
	}
	if err == nil {
		fmt.Fprintf(out, "Signed in as %s until %s.\n", s.User, s.Expires.Local().Format(time.RFC1123))
	}
	return err
}
