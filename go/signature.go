package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func main() {
	baseURL := "https://domain.com"
	path := "api/v1/order"
	token := "YOUR_API_TOKEN"
	secret := "YOUR_API_SECRET"
	method := "POST" // Change to GET for read endpoints.

	// For GET METHOD, keep payload empty and body hash of empty string. For POST/PUT/PATCH, use actual payload and hash.
	payload := map[string]string{
		"account_id":    "12345678",
		"additional_id": "1020",
		"product_slug":  "mlbb",
		"product_code":  "870",
	} // Set to nil for GET.

	bodyBytes := []byte{}
	if hasBodyMethod(method) && payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			panic(err)
		}
		bodyBytes = encoded
	}
	body := string(bodyBytes)

	timestamp := fmt.Sprintf("%d", time.Now().Unix())
	nonce, err := randomHex(16)
	if err != nil {
		panic(err)
	}

	bodySHA := sha256.Sum256([]byte(body))
	bodyHash := hex.EncodeToString(bodySHA[:])

	canonical := strings.Join([]string{
		method,
		path,
		timestamp,
		nonce,
		bodyHash,
	}, "\n")

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	signature := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	url := strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(path, "/")
	var bodyReader io.Reader
	if len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		panic(err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("SHA-Timestamp", timestamp)
	req.Header.Set("SHA-Nonce", nonce)
	req.Header.Set("SHA-Signature", signature)
	if len(bodyBytes) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	fmt.Printf("HTTP %d\n", resp.StatusCode)
	fmt.Println(string(respBody))
}

func randomHex(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func hasBodyMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}
