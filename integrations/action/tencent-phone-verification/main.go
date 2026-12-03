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

// Vonage sends SMS through the Vonage SMS API, one request per phone number.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/casdoor/casdoor-integrations/sdk"
)

func init() {
	sdk.RegisterIdv(&verifier{})
}

// verifier checks an ID card number, name and phone number with PhoneVerification of Tencent Cloud's Face
// Verification (faceid): whether the carrier has the phone registered under that ID card and name. The provider's
// client ID and client secret are the SecretId and SecretKey of a Tencent Cloud API key.
// https://cloud.tencent.com/document/product/1007/39765
type verifier struct{}

const (
	service = "faceid"
	host    = "faceid.tencentcloudapi.com"
	version = "2018-03-01"
)

// Results that answer the question. The other ones (-11 service busy, -12 daily limit reached) mean the check could
// not be made.
var mismatchReasons = map[string]string{
	"-4":  "手机号、姓名和身份证号不一致",
	"-6":  "手机号不合法",
	"-7":  "身份证号有误",
	"-8":  "姓名校验不通过",
	"-9":  "运营商没有这个手机号的记录",
	"-13": "暂不支持这个号段的手机号",
}

func (v *verifier) Verify(config *sdk.Config, req *sdk.IdvRequest) (*sdk.IdvResult, error) {
	if req.IdCardType != "" && req.IdCardType != "ID card" {
		return &sdk.IdvResult{Ok: false, Reason: "只能核验中国居民身份证"}, nil
	}
	idCard := strings.ToUpper(strings.TrimSpace(req.IdCard))
	realName := strings.TrimSpace(req.RealName)
	// a mainland China number without the country code
	phone := strings.TrimSpace(req.Phone)
	for _, prefix := range []string{"+86", "86-", "-"} {
		phone = strings.TrimPrefix(phone, prefix)
	}
	if idCard == "" || realName == "" || phone == "" {
		return &sdk.IdvResult{Ok: false, Reason: "请填写身份证号、真实姓名和手机号"}, nil
	}

	var resp struct {
		Result      string `json:"Result"`
		Description string `json:"Description"`
	}
	err := callTencentCloud(config, "PhoneVerification", map[string]string{"IdCard": idCard, "Name": realName, "Phone": phone}, &resp)
	if err != nil {
		return nil, err
	}
	if resp.Result == "0" {
		return &sdk.IdvResult{Ok: true}, nil
	}
	if reason, ok := mismatchReasons[resp.Result]; ok {
		return &sdk.IdvResult{Ok: false, Reason: reason}, nil
	}
	return nil, fmt.Errorf("Tencent Cloud PhoneVerification: %s %s", resp.Result, resp.Description)
}

func hmacSha256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// callTencentCloud sends a Tencent Cloud API 3.0 request signed with TC3-HMAC-SHA256.
// https://cloud.tencent.com/document/api/1007/31324
func callTencentCloud(config *sdk.Config, action string, params interface{}, out interface{}) error {
	if config.ClientId == "" || config.ClientSecret == "" {
		return fmt.Errorf("fill in the SecretId of the Tencent Cloud API key as the client ID and the SecretKey as the client secret")
	}
	body, err := json.Marshal(params)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	timestamp := strconv.FormatInt(now.Unix(), 10)
	date := now.Format("2006-01-02")
	contentType := "application/json; charset=utf-8"
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := strings.Join([]string{
		"POST",
		"/",
		"",
		"content-type:" + contentType + "\nhost:" + host + "\nx-tc-action:" + strings.ToLower(action) + "\n",
		signedHeaders,
		sha256Hex(body),
	}, "\n")
	scope := date + "/" + service + "/tc3_request"
	stringToSign := "TC3-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n" + sha256Hex([]byte(canonicalRequest))
	secretDate := hmacSha256([]byte("TC3"+config.ClientSecret), date)
	secretService := hmacSha256(secretDate, service)
	secretSigning := hmacSha256(secretService, "tc3_request")
	signature := hex.EncodeToString(hmacSha256(secretSigning, stringToSign))

	resp, err := sdk.Fetch(&sdk.Request{
		Method: "POST",
		Url:    "https://" + host + "/",
		Headers: map[string]string{
			"Authorization":  fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", config.ClientId, scope, signedHeaders, signature),
			"Content-Type":   contentType,
			"X-TC-Action":    action,
			"X-TC-Timestamp": timestamp,
			"X-TC-Version":   version,
		},
		Body: body,
	})
	if err != nil {
		return err
	}

	var res struct {
		Response json.RawMessage `json:"Response"`
	}
	err = json.Unmarshal(resp.Body, &res)
	if err != nil || len(res.Response) == 0 {
		return fmt.Errorf("Tencent Cloud %s answers %d: %s", action, resp.Status, string(resp.Body))
	}
	var apiErr struct {
		Error *struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
		RequestId string `json:"RequestId"`
	}
	err = json.Unmarshal(res.Response, &apiErr)
	if err != nil {
		return err
	}
	if apiErr.Error != nil {
		return fmt.Errorf("Tencent Cloud %s: %s %s (RequestId %s)", action, apiErr.Error.Code, apiErr.Error.Message, apiErr.RequestId)
	}
	return json.Unmarshal(res.Response, out)
}

func main() {}
