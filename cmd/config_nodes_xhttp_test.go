/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/component/nativeapi"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/sirupsen/logrus"
)

func xhttpNodeTestURL(t *testing.T) *url.URL {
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
			"type": {"xhttp"}, "mode": {"stream-one"}, "security": {"reality"},
			"path": {"/xhttp?value=a+b&other=%26"}, "host": {"authority.example"},
			"sni": {"cover.example"}, "fp": {"chrome"}, "sid": {""}, "spx": {"/cover?value=a+b"},
			"pbk":   {base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())},
			"extra": {`{"headers":{},"xmux":{"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","maxConnections":3}}`},
		}.Encode(),
		Fragment: "test-node",
	}
}

// Read through the merger and config decoder used on reload, including the inline name.
func xhttpSavedNodeID(t *testing.T, main, name, link string) string {
	t.Helper()
	sections, _, err := config.NewMerger(main).Merge()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.New(sections)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range cfg.Node {
		if string(entry) != name+":"+link {
			continue
		}
		d, err := dialer.NewFromLinkContext(context.Background(), &dialer.GlobalOption{Log: logrus.New()}, dialer.InstanceOption{DisableCheck: true}, string(entry), "")
		if err != nil {
			t.Fatalf("saved node cannot load: %v", err)
		}
		defer func() { _ = d.Close() }()
		if d.Property().Name != name {
			t.Fatalf("runtime node name = %q, want %q", d.Property().Name, name)
		}
		return nodeIDOf(d.Property())
	}
	t.Fatalf("saved node %q did not survive config parsing", name)
	return ""
}

func TestXHTTPNodeIdentityThroughValidateCreateAndRelink(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			testXHTTPNodeIdentityThroughValidateCreateAndRelink(t, mode)
		})
	}
}

func testXHTTPNodeIdentityThroughValidateCreateAndRelink(t *testing.T, mode string) {
	t.Helper()
	base := xhttpNodeTestURL(t)
	q := base.Query()
	q.Set("mode", mode)
	base.RawQuery = q.Encode()
	baseID, err := validateNodeLink(context.Background(), logrus.New(), base.String())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{baseID: "original"}
	for _, change := range []struct{ name, key, value string }{
		{"stream-one", "mode", "stream-one"},
		{"stream-up", "mode", "stream-up"},
		{"packet-up", "mode", "packet-up"},
		{"public-key", "pbk", xhttpNodeTestURL(t).Query().Get("pbk")},
		{"short-id", "sid", "0123456789abcdef"},
		{"spider-path", "spx", "/another-cover"},
		{"mlkem-enabled", "support-x25519mlkem768", "true"},
		{"mlkem-disabled", "support-x25519mlkem768", "false"},
		{"reuse", "extra", `{"headers":{},"xmux":{"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","maxConnections":2}}`},
		{"reuse-default-connections", "extra", `{"xmux":{"hMaxReusableSecs":60}}`},
	} {
		if change.key == "mode" && change.value == mode {
			continue
		}
		t.Run(change.name, func(t *testing.T) {
			u := *base
			q := u.Query()
			q.Set(change.key, change.value)
			u.RawQuery = q.Encode()
			link := u.String()
			newID, err := validateNodeLink(context.Background(), logrus.New(), link)
			if err != nil {
				t.Fatal(err)
			}
			if previous, ok := seen[newID]; ok {
				t.Fatalf("%s collapsed into the %s node ID", change.name, previous)
			}
			seen[newID] = change.name
			main, _ := newManagedTree(t)
			ops := &fakeConfigOperations{}
			e := newFlowEditor(t, main, true, ops)
			accepted, err := e.CreateNode(context.Background(), nativeapi.NodeCreateRequest{Name: "edge", Link: base.String()}, emptyNodeIndex, nil)
			if err != nil {
				t.Fatal(err)
			}
			if accepted.OperationID == "" || ops.calls != 1 {
				t.Fatalf("create did not queue one operation: %+v, calls=%d", accepted, ops.calls)
			}
			if got := xhttpSavedNodeID(t, main, "edge", base.String()); got != baseID {
				t.Fatalf("created runtime ID = %q, validated ID = %q", got, baseID)
			}
			index := nodeIndexWith(map[string]nodeRef{baseID: {Name: "edge", ProviderID: inlineProviderID}})
			outcome, err := e.UpdateNode(context.Background(), nativeapi.NodeUpdateRequest{
				NodeID: baseID, Name: nodeStringPtr("edge-new"), Link: &link,
			}, index, func(id string) (any, error) { return id, nil })
			if err != nil {
				t.Fatal(err)
			}
			if outcome.Updated != 1 || outcome.Accepted.OperationID == "" || ops.calls != 2 || ops.resolver == nil {
				t.Fatalf("relink did not queue one update: %+v, calls=%d", outcome, ops.calls)
			}
			if got := xhttpSavedNodeID(t, main, "edge-new", link); got != newID {
				t.Fatalf("relinked runtime ID = %q, validated ID = %q", got, newID)
			}
			if got, err := ops.resolver(); err != nil || got != newID {
				t.Fatalf("relink result = %v, %v; want new ID %s", got, err, newID)
			}
		})
	}
}

func TestXHTTPInvalidNodeRejectedBeforeWriteOrReload(t *testing.T) {
	base := xhttpNodeTestURL(t)
	q := base.Query()
	q.Set("mode", "packet-up")
	base.RawQuery = q.Encode()
	for _, change := range []struct{ name, key, value string }{
		{"unknown-mode", "mode", "not-a-mode"},
		{"vision", "flow", "xtls-rprx-vision"},
		{"plaintext", "security", "none"},
		{"http1-only", "alpn", "http/1.1"},
		{"http3", "alpn", "h3"},
		{"header-type", "headerType", "http"},
		{"encryption", "encryption", "unsupported"},
		{"unknown-option", "downloadSettings", "{}"},
		{"invalid-host", "host", "bad host"},
		{"invalid-key", "pbk", "invalid"},
		{"invalid-short-id", "sid", "xyz"},
		{"empty-policy", "support-x25519mlkem768", ""},
		{"invalid-policy", "support-x25519mlkem768", "TRUE"},
		{"invalid-json", "extra", "{"},
		{"null-extra", "extra", "null"},
		{"download-settings", "extra", `{"downloadSettings":{}}`},
		{"custom-headers", "extra", `{"headers":{"X-Test":"ignored"}}`},
		{"unknown-xmux", "extra", `{"xmux":{"maxConcurrency":3}}`},
		{"zero-connections", "extra", `{"xmux":{"maxConnections":0}}`},
		{"fractional-connections", "extra", `{"xmux":{"maxConnections":1.5}}`},
		{"reversed-range", "extra", `{"xmux":{"hMaxRequestTimes":"900-600"}}`},
		{"negative-age", "extra", `{"xmux":{"hMaxReusableSecs":-1}}`},
		{"zero-start-post-size", "extra", `{"scMaxEachPostBytes":"0-8192"}`},
		{"reversed-post-size", "extra", `{"scMaxEachPostBytes":"8192-4096"}`},
		{"fractional-post-size", "extra", `{"scMaxEachPostBytes":4096.5}`},
		{"negative-post-interval", "extra", `{"scMinPostsIntervalMs":-1}`},
		{"reversed-post-interval", "extra", `{"scMinPostsIntervalMs":"30-10"}`},
		{"request-rotation-one-slot", "extra", `{"xmux":{"hMaxRequestTimes":2,"maxConnections":1}}`},
		{"age-rotation-one-slot", "extra", `{"xmux":{"hMaxReusableSecs":60,"maxConnections":1}}`},
		{"nonrotating-one-slot", "extra", `{"xmux":{"maxConnections":1}}`},
		{"duplicate-policy", "", "&support-x25519mlkem768=true&support-x25519mlkem768=false"},
		{"duplicate-path", "", "&path=%2Fanother"},
		{"invalid-escape", "", "&support-x25519mlkem768=%GG"},
	} {
		t.Run(change.name, func(t *testing.T) {
			u := *base
			if change.key == "" {
				u.RawQuery += change.value
			} else {
				q := u.Query()
				q.Set(change.key, change.value)
				u.RawQuery = q.Encode()
			}
			link := u.String()
			main, _ := newManagedTree(t)
			ops := &fakeConfigOperations{}
			e := newFlowEditor(t, main, true, ops)
			// An ordinary node must still be creatable and must survive a rejected relink.
			ordinaryID, err := validateNodeLink(context.Background(), logrus.New(), mockLink)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.CreateNode(context.Background(), nativeapi.NodeCreateRequest{Name: "ordinary", Link: mockLink}, emptyNodeIndex, nil); err != nil {
				t.Fatal(err)
			}
			target := flowSource(t, e, "config.d/node.dae")
			backup, err := os.ReadFile(target.abs + ".bak")
			if err != nil {
				t.Fatal(err)
			}
			ops.calls = 0
			if _, err := validateNodeLink(context.Background(), logrus.New(), link); err == nil {
				t.Fatal("validation accepted invalid XHTTP node")
			}
			_, createErr := e.CreateNode(context.Background(), nativeapi.NodeCreateRequest{Name: "invalid", Link: link}, emptyNodeIndex, nil)
			index := nodeIndexWith(map[string]nodeRef{ordinaryID: {Name: "ordinary", ProviderID: inlineProviderID}})
			_, updateErr := e.UpdateNode(context.Background(), nativeapi.NodeUpdateRequest{NodeID: ordinaryID, Link: &link}, index, nil)
			for _, err := range []error{createErr, updateErr} {
				apiErr := flowAPIError(t, err)
				if apiErr.Status != 422 || apiErr.Code != "unsupported_value" {
					t.Fatalf("got %d %s, want 422 unsupported_value", apiErr.Status, apiErr.Code)
				}
				if strings.Contains(apiErr.Message, base.User.String()) || strings.Contains(apiErr.Message, base.Query().Get("pbk")) {
					t.Fatal("validation error exposes node credentials")
				}
			}
			for path, want := range map[string][]byte{target.abs: target.raw, target.abs + ".bak": backup} {
				got, err := os.ReadFile(path)
				if err != nil || string(got) != string(want) {
					t.Fatalf("rejected node changed %s: %v", path, err)
				}
			}
			if ops.calls != 0 {
				t.Fatalf("rejected node queued %d operations", ops.calls)
			}
			if got := xhttpSavedNodeID(t, main, "ordinary", mockLink); got != ordinaryID {
				t.Fatalf("ordinary node ID changed: got %s want %s", got, ordinaryID)
			}
		})
	}
}
