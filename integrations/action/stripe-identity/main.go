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

package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/casdoor/casdoor-integrations/sdk"
)

func init() {
	sdk.RegisterIdv(&verifier{})
}

// verifier checks the identity of a user with Stripe Identity: the user photographs an identity document and takes a
// selfie on Stripe's page, then the document number, if the key can read it, and the name, where it can be compared,
// must be what the user entered in Casdoor. The provider's client secret is a restricted key with write access to
// Identity verification sessions and access to sensitive verification results, or a secret key, which cannot read the
// document number.
// https://docs.stripe.com/identity/verification-sessions
type verifier struct{}

const apiBase = "https://api.stripe.com/v1"

var documentTypes = map[string]string{
	"ID card":        "id_card",
	"Passport":       "passport",
	"Driver license": "driving_license",
}

type session struct {
	Id        string            `json:"id"`
	Status    string            `json:"status"`
	Url       string            `json:"url"`
	Metadata  map[string]string `json:"metadata"`
	LastError *struct {
		Code   string `json:"code"`
		Reason string `json:"reason"`
	} `json:"last_error"`
	LastVerificationReport *struct {
		Document *struct {
			FirstName string `json:"first_name"`
			LastName  string `json:"last_name"`
			Number    string `json:"number"`
			Type      string `json:"type"`
		} `json:"document"`
	} `json:"last_verification_report"`
}

func (v *verifier) Verify(config *sdk.Config, req *sdk.IdvRequest) (*sdk.IdvResult, error) {
	if config.ClientSecret == "" {
		return nil, fmt.Errorf("fill in a Stripe secret key as the client secret")
	}
	if req.SessionId == "" {
		return start(config, req)
	}
	return check(config, req)
}

func start(config *sdk.Config, req *sdk.IdvRequest) (*sdk.IdvResult, error) {
	if req.ReturnUrl == "" {
		return nil, fmt.Errorf("Stripe Identity needs a Casdoor version that sends the user to Stripe's page")
	}
	form := url.Values{}
	form.Set("type", "document")
	form.Set("options[document][require_matching_selfie]", "true")
	form.Set("options[document][require_live_capture]", "true")
	if typ, ok := documentTypes[req.IdCardType]; ok {
		form.Set("options[document][allowed_types][]", typ)
	}
	form.Set("metadata[casdoor_user]", req.UserId)
	form.Set("return_url", req.ReturnUrl)

	s := &session{}
	err := call(config, "POST", "/identity/verification_sessions", form, s)
	if err != nil {
		return nil, err
	}
	return &sdk.IdvResult{RedirectUrl: s.Url, SessionId: s.Id}, nil
}

func getSession(config *sdk.Config, id string, withNumber bool) (*session, error) {
	query := url.Values{}
	query.Add("expand[]", "last_verification_report")
	if withNumber {
		query.Add("expand[]", "last_verification_report.document.number")
	}
	s := &session{}
	err := call(config, "GET", "/identity/verification_sessions/"+url.PathEscape(id)+"?"+query.Encode(), nil, s)
	return s, err
}

func check(config *sdk.Config, req *sdk.IdvRequest) (*sdk.IdvResult, error) {
	// only a restricted key allowed to access sensitive verification results can read the document number
	s, err := getSession(config, req.SessionId, true)
	if err != nil && strings.Contains(err.Error(), "sensitive verification results") {
		s, err = getSession(config, req.SessionId, false)
	}
	if err != nil {
		return nil, err
	}
	// a session started for someone else cannot verify this user
	if s.Metadata["casdoor_user"] != req.UserId {
		return &sdk.IdvResult{Ok: false, Reason: "this verification belongs to another user"}, nil
	}

	switch s.Status {
	case "processing":
		return &sdk.IdvResult{Pending: true, SessionId: s.Id}, nil
	case "canceled":
		return &sdk.IdvResult{Ok: false, Reason: "the verification was canceled"}, nil
	case "requires_input":
		if s.LastError != nil && s.LastError.Reason != "" {
			return &sdk.IdvResult{Ok: false, Reason: s.LastError.Reason}, nil
		}
		return &sdk.IdvResult{Ok: false, Reason: "the verification on Stripe was not finished"}, nil
	case "verified":
	default:
		return nil, fmt.Errorf("Stripe Identity: unknown status %s of %s", s.Status, s.Id)
	}

	if s.LastVerificationReport == nil || s.LastVerificationReport.Document == nil {
		return nil, fmt.Errorf("Stripe Identity did not return the document of %s", s.Id)
	}
	doc := s.LastVerificationReport.Document
	if doc.Number != "" && normalizeNumber(doc.Number) != normalizeNumber(req.IdCard) {
		return &sdk.IdvResult{Ok: false, Reason: "the document number does not match the ID number entered"}, nil
	}
	comparable := isLatin(req.RealName) && isLatin(doc.FirstName+doc.LastName)
	if comparable && !namesMatch(req.RealName, doc.FirstName, doc.LastName) {
		return &sdk.IdvResult{Ok: false, Reason: "the name on the document does not match the real name entered"}, nil
	}
	// without the number, the name is all that ties the document to the user
	if doc.Number == "" && !comparable {
		return nil, fmt.Errorf("Stripe Identity: the key cannot read the document number, which is needed for a name in another script, use a restricted key that can access sensitive verification results")
	}
	return &sdk.IdvResult{Ok: true}, nil
}

func normalizeNumber(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isLatin(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) && !unicode.In(r, unicode.Latin) {
			return false
		}
	}
	return true
}

// namesMatch compares the real name with the name on the document in either order
func namesMatch(realName string, firstName string, lastName string) bool {
	name := normalizeName(realName)
	first, last := normalizeName(firstName), normalizeName(lastName)
	return name == first+last || name == last+first
}

func call(config *sdk.Config, method string, path string, form url.Values, out interface{}) error {
	headers := map[string]string{"Authorization": "Bearer " + config.ClientSecret}
	var body []byte
	if form != nil {
		body = []byte(form.Encode())
		headers["Content-Type"] = "application/x-www-form-urlencoded"
	}
	resp, err := sdk.Fetch(&sdk.Request{Method: method, Url: apiBase + path, Headers: headers, Body: body})
	if err != nil {
		return err
	}
	if resp.Status != 200 {
		var res struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(resp.Body, &res) == nil && res.Error.Message != "" {
			return fmt.Errorf("Stripe Identity: %s", res.Error.Message)
		}
		return fmt.Errorf("Stripe Identity returned %d: %s", resp.Status, strings.TrimSpace(string(resp.Body)))
	}
	return json.Unmarshal(resp.Body, out)
}

func main() {}
