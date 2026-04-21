// Copyright Envoy AI Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package controller

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	aigv1a1 "github.com/envoyproxy/ai-gateway/api/v1alpha1"
)

// TestBuildOAuthProtectedResourceMetadataJSON_OAuthProxy verifies that when OAuthProxy
// is configured, the advertised authorization_server is the gateway (so clients
// discover the gateway's synthesized AS metadata), not the upstream issuer.
func TestBuildOAuthProtectedResourceMetadataJSON_OAuthProxy(t *testing.T) {
	tests := []struct {
		name                     string
		oauth                    *aigv1a1.MCPRouteOAuth
		wantAuthorizationServers []interface{}
	}{
		{
			name: "default: advertises upstream issuer",
			oauth: &aigv1a1.MCPRouteOAuth{
				Issuer: "https://okta.example.com/oauth2/default",
				ProtectedResourceMetadata: aigv1a1.ProtectedResourceMetadata{
					Resource: "https://mcp-gateway.example.com/mcp",
				},
			},
			wantAuthorizationServers: []interface{}{"https://okta.example.com/oauth2/default"},
		},
		{
			name: "oauth proxy: advertises gateway base URL",
			oauth: &aigv1a1.MCPRouteOAuth{
				Issuer: "https://okta.example.com/oauth2/default",
				ProtectedResourceMetadata: aigv1a1.ProtectedResourceMetadata{
					Resource: "https://mcp-gateway.example.com/mcp",
				},
				OAuthProxy: &aigv1a1.MCPOAuthProxy{
					ClientID: "0oa_fake_static_client",
					BaseURL:  "https://mcp-gateway.example.com",
				},
			},
			wantAuthorizationServers: []interface{}{"https://mcp-gateway.example.com"},
		},
		{
			name: "oauth proxy: trailing slash in base URL is stripped",
			oauth: &aigv1a1.MCPRouteOAuth{
				Issuer: "https://okta.example.com/oauth2/default",
				ProtectedResourceMetadata: aigv1a1.ProtectedResourceMetadata{
					Resource: "https://mcp-gateway.example.com/mcp",
				},
				OAuthProxy: &aigv1a1.MCPOAuthProxy{
					ClientID: "0oa_fake_static_client",
					BaseURL:  "https://mcp-gateway.example.com/",
				},
			},
			wantAuthorizationServers: []interface{}{"https://mcp-gateway.example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jsonStr := buildOAuthProtectedResourceMetadataJSON(tt.oauth)

			var decoded map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(jsonStr), &decoded))

			require.Equal(t, tt.wantAuthorizationServers, decoded["authorization_servers"])
			require.Equal(t, tt.oauth.ProtectedResourceMetadata.Resource, decoded["resource"])
		})
	}
}

// TestBuildRegistrationEndpointURL checks that the registration_endpoint URL we synthesize
// matches the suffix pattern used by the well-known filter routes, so the HTTPRoute match
// and the advertised URL stay in lockstep.
func TestBuildRegistrationEndpointURL(t *testing.T) {
	tests := []struct {
		name        string
		proxy       *aigv1a1.MCPOAuthProxy
		servingPath string
		want        string
	}{
		{
			name:        "default serving path",
			proxy:       &aigv1a1.MCPOAuthProxy{BaseURL: "https://mcp-gateway.example.com", ClientID: "x"},
			servingPath: "/mcp",
			want:        "https://mcp-gateway.example.com/oauth/register/mcp",
		},
		{
			name:        "custom serving path",
			proxy:       &aigv1a1.MCPOAuthProxy{BaseURL: "https://mcp-gateway.example.com", ClientID: "x"},
			servingPath: "/internal/mcp",
			want:        "https://mcp-gateway.example.com/oauth/register/internal/mcp",
		},
		{
			name:        "trailing slash stripped from base and serving path",
			proxy:       &aigv1a1.MCPOAuthProxy{BaseURL: "https://mcp-gateway.example.com/", ClientID: "x"},
			servingPath: "/mcp/",
			want:        "https://mcp-gateway.example.com/oauth/register/mcp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, buildRegistrationEndpointURL(tt.proxy, tt.servingPath))
		})
	}
}

// TestBuildOAuthRegistrationResponseJSON spot-checks the RFC 7591 Client Information Response
// body served from POST /oauth/register when the gateway is acting as a DCR proxy.
func TestBuildOAuthRegistrationResponseJSON(t *testing.T) {
	proxy := &aigv1a1.MCPOAuthProxy{
		ClientID: "0oa_fake_static_client",
		BaseURL:  "https://mcp-gateway.example.com",
	}

	var decoded map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(buildOAuthRegistrationResponseJSON(proxy)), &decoded))

	require.Equal(t, "0oa_fake_static_client", decoded["client_id"])
	require.Equal(t, "none", decoded["token_endpoint_auth_method"])
	require.Contains(t, decoded["grant_types"], "authorization_code")
	require.Contains(t, decoded["grant_types"], "refresh_token")
	require.Contains(t, decoded["response_types"], "code")

	// redirect_uris is intentionally NOT echoed — upstream AS enforces its pre-registered allowlist.
	_, hasRedirectURIs := decoded["redirect_uris"]
	require.False(t, hasRedirectURIs, "redirect_uris should not be echoed; upstream AS enforces its own allowlist")
}
