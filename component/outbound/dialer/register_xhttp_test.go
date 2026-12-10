/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"testing"
	"time"

	_ "github.com/daeuniverse/outbound/dialer/v2ray"
	"github.com/daeuniverse/outbound/netproxy"
	_ "github.com/daeuniverse/outbound/protocol/vless"
	"github.com/sirupsen/logrus"
)

const xhttpTestExtra = `{"headers":{},"xmux":{"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","maxConnections":3}}`

const xhttpTestPacketExtra = `{"headers":{},"scMaxEachPostBytes":"4096-8192","scMinPostsIntervalMs":"1-2","xmux":{"hMaxRequestTimes":2,"maxConnections":2}}`

func xhttpTestURL(t *testing.T) *url.URL {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &url.URL{
		Scheme: "vless",
		User:   url.User("11111111-2222-3333-4444-555555555555"),
		Host:   "192.0.2.10:443",
		RawQuery: url.Values{
			"type": {"xhttp"}, "security": {"reality"}, "mode": {"stream-one"},
			"host": {"authority.example"}, "sni": {"cover.example"}, "fp": {"chrome"},
			"path": {"/xhttp%2Ftest?value=a+b&other=%26"}, "spx": {"/cover?value=a+b&other=%26"},
			"pbk": {base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}, "sid": {""},
			"extra": {xhttpTestExtra},
		}.Encode(),
		Fragment: "test-node",
	}
}

// Distinct underlay errors make a shared-dialer clone fallback observable even
// when CloneWithGlobalOptionContext copies the original Property.Link.
type xhttpTestUnderlay struct {
	t    *testing.T
	mark uint32
	err  error
}

func (d *xhttpTestUnderlay) DialContext(_ context.Context, network, address string) (netproxy.Conn, error) {
	d.t.Helper()
	magic, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		d.t.Fatal(err)
	}
	if magic.Network != "tcp" || magic.Mark != d.mark || address != "192.0.2.10:443" {
		d.t.Errorf("underlay got network=%+v address=%q, want TCP mark=%d to proxy", magic, address, d.mark)
	}
	return nil, d.err
}

func TestXHTTPRegistrationAndClonePreserveNode(t *testing.T) {
	for _, tc := range []struct{ name, security, policy, sid, mode, extra string }{
		{"adaptive", "reality", "", "", "stream-one", xhttpTestExtra},
		{"hybrid", "reality", "true", "", "stream-one", xhttpTestExtra},
		{"classical", "reality", "false", "", "stream-one", xhttpTestExtra},
		{"short-id", "reality", "true", "0123456789abcdef", "stream-one", xhttpTestExtra},
		{"auto-mode", "reality", "true", "", "auto", xhttpTestExtra},
		{"omitted-mode", "reality", "false", "", "", xhttpTestExtra},
		{"reality-stream-up", "reality", "true", "", "stream-up", xhttpTestExtra},
		{"reality-packet-up", "reality", "true", "", "packet-up", xhttpTestPacketExtra},
		{"tls-stream-one", "tls", "", "", "stream-one", xhttpTestExtra},
		{"tls-stream-up", "tls", "", "", "stream-up", xhttpTestExtra},
		{"tls-packet-up", "tls", "", "", "packet-up", xhttpTestPacketExtra},
		{"tls-auto-mode", "tls", "", "", "auto", xhttpTestPacketExtra},
		{"tls-omitted-mode", "tls", "", "", "", xhttpTestPacketExtra},
		{"stream-up-default-pool", "tls", "", "", "stream-up", ""},
		{"packet-up-default-pool", "tls", "", "", "packet-up", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := xhttpTestURL(t)
			q := u.Query()
			q.Set("security", tc.security)
			q.Set("sid", tc.sid)
			q.Del("extra")
			if tc.extra != "" {
				q.Set("extra", tc.extra)
			}
			q.Del("mode")
			if tc.mode != "" {
				q.Set("mode", tc.mode)
			}
			if tc.policy != "" {
				q.Set("support-x25519mlkem768", tc.policy)
			}
			if tc.security == "tls" {
				for _, key := range []string{"pbk", "sid", "spx"} {
					q.Del(key)
				}
			}
			u.RawQuery = q.Encode()
			originalError, cloneError := errors.New("original underlay"), errors.New("clone underlay")
			originalOption := &GlobalOption{Log: logrus.New(), SoMarkFromDae: 100,
				DirectDialer: &xhttpTestUnderlay{t: t, mark: 100, err: originalError}}
			cloneOption := &GlobalOption{Log: logrus.New(), SoMarkFromDae: 200,
				DirectDialer: &xhttpTestUnderlay{t: t, mark: 200, err: cloneError}}
			bare, err := NewFromLinkContext(context.Background(), originalOption, InstanceOption{DisableCheck: true}, u.String(), "test-sub")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = bare.Close() })
			named, err := NewFromLinkContext(context.Background(), originalOption, InstanceOption{DisableCheck: true}, "edge:"+u.String(), "test-sub")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = named.Close() })
			named.SetProviderTag("test-provider")
			clone := named.CloneWithGlobalOptionContext(context.Background(), cloneOption)
			t.Cleanup(func() { _ = clone.Close() })
			for _, d := range []*Dialer{bare, named, clone} {
				p := d.Property()
				got, err := url.Parse(p.Link)
				if err != nil {
					t.Fatal(err)
				}
				if got.Scheme != u.Scheme || got.Host != u.Host || got.User.String() != u.User.String() {
					t.Fatalf("export changed endpoint: %s", p.Link)
				}
				for key, values := range q {
					if actual, ok := got.Query()[key]; !ok || len(actual) != 1 || actual[0] != values[0] {
						t.Errorf("exported %s = %q, want %q", key, actual, values)
					}
				}
				if tc.policy == "" && got.Query().Has("support-x25519mlkem768") {
					t.Error("absent ML-KEM policy became explicit")
				}
				if tc.mode == "" && got.Query().Has("mode") {
					t.Error("absent mode became explicit")
				}
				if tc.extra == "" && got.Query().Has("extra") {
					t.Error("absent extra became explicit")
				}
				if got.Query().Get("flow") != "" || p.SubscriptionTag != "test-sub" {
					t.Fatalf("flow or subscription changed: %+v", p)
				}
				if p.Link != bare.Property().Link {
					t.Errorf("named node or clone changed canonical link: %s", p.Link)
				}
			}
			if clone.Property().Name != "edge" || clone.Property().ProviderTag != "test-provider" {
				t.Fatalf("clone lost node metadata: %+v", clone.Property())
			}
			assertDialError := func(d *Dialer, want error) {
				t.Helper()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				c, err := d.DialContext(ctx, "tcp", "198.51.100.20:443")
				if c != nil {
					_ = c.Close()
				}
				if !errors.Is(err, want) {
					t.Fatalf("DialContext error = %v, want %v", err, want)
				}
			}
			assertDialError(named, originalError)
			assertDialError(clone, cloneError)
			_ = clone.Close()
			assertDialError(clone, net.ErrClosed)
			assertDialError(named, originalError)
			secondClone := named.CloneWithGlobalOptionContext(context.Background(), cloneOption)
			t.Cleanup(func() { _ = secondClone.Close() })
			_ = named.Close()
			assertDialError(named, net.ErrClosed)
			assertDialError(secondClone, cloneError)
		})
	}
}
