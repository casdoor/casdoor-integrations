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

// ArabyBot sends verification codes on WhatsApp through the ArabyBot send API, one request per phone number.
package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/casdoor/casdoor-integrations/sdk"
)

const apiUrl = "https://app.arabybot.com/api/v1/messages/template"

type arabybot struct{}

type message struct {
	To        string   `json:"to"`
	Template  string   `json:"template"`
	Language  string   `json:"language,omitempty"`
	Variables []string `json:"variables"`
	From      string   `json:"from,omitempty"`
}

type sendResponse struct {
	Success   bool   `json:"success"`
	ErrorCode string `json:"error_code"`
	MessageEn string `json:"message_en"`
}

// getTemplate splits a template code such as "login_code:ar" into the name of the WhatsApp template and its language.
func getTemplate(config *sdk.Config) (string, string, error) {
	name, language, _ := strings.Cut(strings.TrimSpace(config.TemplateCode), ":")
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", fmt.Errorf("fill in the template code with the name of an approved WhatsApp template, such as login_code or login_code:ar")
	}
	return name, strings.TrimSpace(language), nil
}

func getDigits(phoneNumber string) string {
	return strings.NewReplacer("+", "", " ", "", "-", "", "(", "", ")", "").Replace(strings.TrimSpace(phoneNumber))
}

func send(config *sdk.Config, msg *message) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	resp, err := sdk.Fetch(&sdk.Request{
		Method: "POST",
		Url:    apiUrl,
		Headers: map[string]string{
			"Authorization": "Bearer " + strings.TrimSpace(config.ClientSecret),
			"Content-Type":  "application/json",
			"Accept":        "application/json",
		},
		Body: body,
	})
	if err != nil {
		return err
	}

	res := &sendResponse{}
	err = json.Unmarshal(resp.Body, res)
	if err != nil {
		return fmt.Errorf("ArabyBot returned HTTP %d and an invalid response", resp.Status)
	}
	// UNCERTAIN: WhatsApp got the request but its answer was lost, so the user may well have the code already;
	// an error here would make Casdoor drop a code that works
	if res.Success || res.ErrorCode == "UNCERTAIN" {
		return nil
	}
	return fmt.Errorf("ArabyBot did not send the message: %s (%s)", res.MessageEn, res.ErrorCode)
}

func (arabybot) SendSms(config *sdk.Config, req *sdk.SendSmsReq) error {
	if strings.TrimSpace(config.ClientSecret) == "" {
		return fmt.Errorf("fill in the client secret with the send key from the Developer tools page of ArabyBot")
	}
	template, language, err := getTemplate(config)
	if err != nil {
		return err
	}
	if req.Params["code"] == "" {
		return fmt.Errorf("no verification code to send")
	}
	if len(req.PhoneNumbers) == 0 {
		return fmt.Errorf("no phone number to send to")
	}

	for _, phoneNumber := range req.PhoneNumbers {
		err = send(config, &message{
			To:        getDigits(phoneNumber),
			Template:  template,
			Language:  language,
			Variables: []string{req.Params["code"]},
			From:      getDigits(config.SignName),
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func init() {
	sdk.RegisterSms(arabybot{})
}

func main() {}
