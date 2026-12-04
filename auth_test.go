// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: Apache-2.0

package tscaddy

import (
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
	"github.com/google/go-cmp/cmp"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func Test_userFromWhoIs(t *testing.T) {
	userNode := &tailcfg.Node{
		Name:         "laptop.example.ts.net.",
		ComputedName: "laptop",
		Hostinfo:     (&tailcfg.Hostinfo{Hostname: "laptop"}).View(),
	}
	taggedNode := &tailcfg.Node{
		Name:         "ci.example.ts.net.",
		ComputedName: "ci",
		Tags:         []string{"tag:ci", "tag:server"},
		Hostinfo:     (&tailcfg.Hostinfo{Hostname: "ci"}).View(),
	}
	profile := &tailcfg.UserProfile{
		LoginName:     "alice@example.com",
		DisplayName:   "Alice",
		ProfilePicURL: "https://example.com/alice.png",
	}
	taggedProfile := &tailcfg.UserProfile{
		LoginName:   "tagged-devices",
		DisplayName: "Tagged Devices",
	}

	tests := map[string]struct {
		info        *apitype.WhoIsResponse
		allowTagged bool
		want        caddyauth.User
		wantOK      bool
		wantErr     bool
	}{
		"user node": {
			info:   &apitype.WhoIsResponse{Node: userNode, UserProfile: profile},
			wantOK: true,
			want: caddyauth.User{
				ID: "alice@example.com",
				Metadata: map[string]string{
					"tailscale_login":           "alice",
					"tailscale_user":            "alice@example.com",
					"tailscale_name":            "Alice",
					"tailscale_profile_picture": "https://example.com/alice.png",
					"tailscale_tailnet":         "example.ts.net",
					"tailscale_node":            "laptop.example.ts.net",
					"tailscale_tags":            "",
				},
			},
		},
		"tagged node rejected by default": {
			info:    &apitype.WhoIsResponse{Node: taggedNode, UserProfile: taggedProfile},
			wantErr: true,
		},
		"tagged node allowed": {
			info:        &apitype.WhoIsResponse{Node: taggedNode, UserProfile: taggedProfile},
			allowTagged: true,
			wantOK:      true,
			want: caddyauth.User{
				ID: "ci.example.ts.net",
				Metadata: map[string]string{
					"tailscale_login":           "",
					"tailscale_user":            "",
					"tailscale_name":            "",
					"tailscale_profile_picture": "",
					"tailscale_tailnet":         "example.ts.net",
					"tailscale_node":            "ci.example.ts.net",
					"tailscale_tags":            "tag:ci,tag:server",
				},
			},
		},
		"missing node": {
			info:    &apitype.WhoIsResponse{UserProfile: profile},
			wantErr: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, ok, err := userFromWhoIs(tt.info, tt.allowTagged)
			if (err != nil) != tt.wantErr {
				t.Fatalf("userFromWhoIs() error = %v, wantErr %v", err, tt.wantErr)
			}
			if ok != tt.wantOK {
				t.Errorf("userFromWhoIs() ok = %v, want %v", ok, tt.wantOK)
			}
			if tt.wantErr {
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("userFromWhoIs() diff(-want +got):\n%s", diff)
			}
		})
	}
}

func Test_parseAuthConfig(t *testing.T) {
	tests := map[string]struct {
		input   string
		want    Auth
		wantErr bool
	}{
		"no options": {
			input: `tailscale_auth`,
			want:  Auth{},
		},
		"empty block": {
			input: `tailscale_auth {
			}`,
			want: Auth{},
		},
		"allow_tagged": {
			input: `tailscale_auth {
				allow_tagged
			}`,
			want: Auth{AllowTagged: true},
		},
		"allow_tagged with argument": {
			input: `tailscale_auth {
				allow_tagged yes
			}`,
			wantErr: true,
		},
		"unknown option": {
			input: `tailscale_auth {
				bogus
			}`,
			wantErr: true,
		},
		"directive argument": {
			input:   `tailscale_auth foo`,
			wantErr: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h := httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser(tt.input)}
			handler, err := parseAuthConfig(h)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseAuthConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			authn, ok := handler.(caddyauth.Authentication)
			if !ok {
				t.Fatalf("parseAuthConfig() returned %T, want caddyauth.Authentication", handler)
			}
			var got Auth
			if err := json.Unmarshal(authn.ProvidersRaw["tailscale"], &got); err != nil {
				t.Fatalf("unmarshal provider config: %v", err)
			}
			if got.AllowTagged != tt.want.AllowTagged {
				t.Errorf("AllowTagged = %v, want %v", got.AllowTagged, tt.want.AllowTagged)
			}
		})
	}
}
