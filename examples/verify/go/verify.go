// Package verify checks deliveries from Hookwarden (Standard Webhooks). Standard library only.
// Use the RAW request body bytes (read r.Body before decoding JSON).
package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func Hookwarden(h http.Header, rawBody []byte, secret string, now time.Time, tolerance time.Duration) bool {
	id, ts, sigs := h.Get("webhook-id"), h.Get("webhook-timestamp"), h.Get("webhook-signature")
	if id == "" || ts == "" || sigs == "" {
		return false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || math.Abs(float64(now.Unix()-sec)) > tolerance.Seconds() {
		return false // malformed or outside the replay window
	}
	key := []byte(secret)
	if strings.HasPrefix(secret, "whsec_") {
		if key, err = base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_")); err != nil {
			return false
		}
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(rawBody)
	expected := mac.Sum(nil)
	for _, part := range strings.Split(sigs, " ") {
		if !strings.HasPrefix(part, "v1,") {
			continue
		}
		got, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(part, "v1,"))
		if err == nil && hmac.Equal(got, expected) {
			return true
		}
	}
	return false
}
