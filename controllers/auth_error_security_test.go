// Copyright 2026 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controllers

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/casdoor/casdoor/form"
)

func TestUnknownAuthenticationTypeMessageExcludesCredentials(t *testing.T) {
	authForm := &form.AuthForm{
		Type:         ResponseTypeCode,
		SigninMethod: "Password",
		Organization: "werkblick-demo",
		Application:  "schedule",
		Username:     "sensitive-user",
		Password:     "sensitive-password",
		Passcode:     "123456",
		RecoveryCode: "sensitive-recovery-code",
		ClientSecret: "sensitive-client-secret",
		Code:         "sensitive-authorization-code",
		CodeVerifier: "sensitive-code-verifier",
		SamlResponse: "sensitive-saml-response",
	}

	message := unknownAuthenticationTypeMessage("en", authForm)
	for _, secret := range []string{
		authForm.Username,
		authForm.Password,
		authForm.Passcode,
		authForm.RecoveryCode,
		authForm.ClientSecret,
		authForm.Code,
		authForm.CodeVerifier,
		authForm.SamlResponse,
	} {
		if strings.Contains(message, secret) {
			t.Fatalf("unknown authentication type message leaks a credential: %q", message)
		}
	}

	jsonStart := strings.IndexByte(message, '{')
	if jsonStart == -1 {
		t.Fatalf("unknown authentication type message has no diagnostic summary: %q", message)
	}
	var summary map[string]string
	if err := json.Unmarshal([]byte(message[jsonStart:]), &summary); err != nil {
		t.Fatalf("parse diagnostic summary: %v", err)
	}
	expected := map[string]string{
		"type":         authForm.Type,
		"signinMethod": authForm.SigninMethod,
		"organization": authForm.Organization,
		"application":  authForm.Application,
	}
	if len(summary) != len(expected) {
		t.Fatalf("diagnostic summary contains unexpected AuthForm fields: %#v", summary)
	}
	for key, value := range expected {
		if summary[key] != value {
			t.Fatalf("diagnostic summary field %q = %q, want %q", key, summary[key], value)
		}
	}
}
