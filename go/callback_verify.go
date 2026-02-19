package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	secret         = "YOUR_CALLBACK_SECRET"
	maxSkewSeconds = int64(900)
	defaultPort    = ":8081"
)

func main() {
	http.HandleFunc("/", verifyCallback)
	log.Printf("callback verify server listening on %s", defaultPort)
	if err := http.ListenAndServe(defaultPort, nil); err != nil {
		log.Fatal(err)
	}
}

func verifyCallback(w http.ResponseWriter, r *http.Request) {
	if strings.ToUpper(r.Method) != "POST" {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "Method not allowed"})
		return
	}

	path := strings.TrimLeft(r.URL.Path, "/")
	timestamp := r.Header.Get("SHA-Timestamp")
	nonce := r.Header.Get("SHA-Nonce")
	incomingSignature := r.Header.Get("SHA-Signature")

	if timestamp == "" || nonce == "" || incomingSignature == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "message": "Missing signature headers"})
		return
	}

	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "message": "Invalid signature timestamp"})
		return
	}

	if abs(time.Now().Unix()-ts) > maxSkewSeconds {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "message": "Signature timestamp expired"})
		return
	}

	rawBodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "Invalid request body"})
		return
	}
	rawBody := string(rawBodyBytes)

	// TODO: protect replay with nonce cache (Redis SETNX with TTL).

	hash := sha256.Sum256([]byte(rawBody))
	bodyHash := hex.EncodeToString(hash[:])
	canonical := strings.Join([]string{
		"POST",
		path,
		timestamp,
		nonce,
		bodyHash,
	}, "\n")

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	expectedSignature := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(expectedSignature), []byte(incomingSignature)) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "message": "Invalid callback signature"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "Callback verified"})
}

func writeJSON(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
